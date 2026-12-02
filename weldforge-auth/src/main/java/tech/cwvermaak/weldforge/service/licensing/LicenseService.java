package tech.cwvermaak.weldforge.service.licensing;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tech.cwvermaak.weldforge.model.AuditEvent;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.User;
import tech.cwvermaak.weldforge.model.licensing.LicensePool;
import tech.cwvermaak.weldforge.model.licensing.Product;
import tech.cwvermaak.weldforge.model.licensing.SeatAssignment;
import tech.cwvermaak.weldforge.repository.LicensePoolRepository;
import tech.cwvermaak.weldforge.repository.ProductRepository;
import tech.cwvermaak.weldforge.repository.SeatAssignmentRepository;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.UserRepository;
import tech.cwvermaak.weldforge.service.audit.AuditEventTypes;
import tech.cwvermaak.weldforge.service.audit.AuditService;

import java.time.LocalDateTime;
import java.util.List;

/**
 * The per-seat licensing core (WF-59): a licensing manager buys/tops up a pool
 * of seats of a product, and assigns/unassigns seats to named users. Seat
 * accounting is kept correct under concurrency by the atomic claim on
 * {@link LicensePoolRepository#claimSeat} plus the partial-unique index on live
 * seat assignments — a racing double-assign makes the second INSERT fail and
 * rolls that whole transaction back, so the counter is never leaked.
 *
 * <p>Entitlement resolution and the token claim are WF-60; this service owns
 * pools, seat assignments and the counter only.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class LicenseService {

    private final LicensePoolRepository poolRepository;
    private final SeatAssignmentRepository seatRepository;
    private final ProductRepository productRepository;
    private final TenantRepository tenantRepository;
    private final UserRepository userRepository;
    private final AuditService auditService;
    private final EntitlementService entitlementService;

    /**
     * Create a pool for (tenant, product), or top up the tenant's existing
     * active pool for that product by {@code seats}.
     */
    @Transactional
    public LicensePool buyOrTopUp(Long tenantId, String productCode, int seats,
                                  LocalDateTime validFrom, LocalDateTime validUntil, String actor) {
        if (seats <= 0) {
            throw new IllegalArgumentException("seats must be positive");
        }
        Product product = productRepository.findByProductCode(productCode)
                .orElseThrow(() -> new IllegalArgumentException("no such product: " + productCode));
        if (!product.isActive()) {
            throw new IllegalArgumentException("product is not active: " + productCode);
        }
        Tenant tenant = tenantRepository.findById(tenantId)
                .orElseThrow(() -> new IllegalArgumentException("no such tenant: " + tenantId));

        LicensePool pool = poolRepository.findByTenant_IdAndProductCode(tenantId, productCode).stream()
                .filter(p -> LicensePool.STATUS_ACTIVE.equals(p.getStatus()))
                .findFirst()
                .orElse(null);
        boolean created = pool == null;
        if (created) {
            pool = LicensePool.builder()
                    .tenant(tenant)
                    .productCode(productCode)
                    .seatsTotal(seats)
                    .seatsUsed(0)
                    .status(LicensePool.STATUS_ACTIVE)
                    .validFrom(validFrom)
                    .validUntil(validUntil)
                    .build();
        } else {
            pool.setSeatsTotal(pool.getSeatsTotal() + seats);
            if (validUntil != null) {
                pool.setValidUntil(validUntil);
            }
        }
        LicensePool saved = poolRepository.save(pool);

        auditService.log(AuditEvent.builder()
                .eventType(created ? AuditEventTypes.LICENSE_POOL_CREATED : AuditEventTypes.LICENSE_POOL_TOPPED_UP)
                .actorEmail(actor)
                .targetType(AuditEventTypes.TARGET_LICENSE_POOL)
                .targetId(String.valueOf(saved.getId()))
                .outcome(AuditEvent.Outcome.SUCCESS)
                .metadata(AuditService.meta(
                        "tenantId", String.valueOf(tenantId),
                        "productCode", productCode,
                        "seatsAdded", String.valueOf(seats),
                        "seatsTotal", String.valueOf(saved.getSeatsTotal()))));
        return saved;
    }

    /**
     * Assign one seat of a pool to a user. Atomic: refuses with
     * {@link SeatPoolExhaustedException} when the pool is full and with
     * {@link SeatAlreadyAssignedException} when the user already holds a live
     * seat in it.
     */
    @Transactional
    public SeatAssignment assignSeat(Long tenantId, Long poolId, Long userId, String actor) {
        LicensePool pool = poolRepository.findByIdAndTenant_Id(poolId, tenantId)
                .orElseThrow(() -> new IllegalArgumentException("no such pool in this tenant: " + poolId));
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("no such user: " + userId));
        if (user.getTenant() == null || !user.getTenant().getId().equals(tenantId)) {
            throw new IllegalArgumentException("user " + userId + " is not in tenant " + tenantId);
        }
        // Reject an obvious duplicate up front. Under a race the partial-unique
        // index is the real guard: the second INSERT fails and this whole
        // transaction rolls back, so the claim increment is undone too.
        seatRepository.findByPool_IdAndUser_IdAndRevokedAtIsNull(poolId, userId).ifPresent(a -> {
            throw new SeatAlreadyAssignedException(poolId, userId);
        });

        int claimed = poolRepository.claimSeat(poolId);
        if (claimed == 0) {
            throw new SeatPoolExhaustedException(poolId);
        }

        SeatAssignment assignment = seatRepository.save(SeatAssignment.builder()
                .pool(pool)
                .tenant(pool.getTenant())
                .user(user)
                .assignedBy(actor)
                .build());

        // A live seat grants the product's entitlement (WF-60).
        entitlementService.grantFor(assignment);

        auditService.log(AuditEvent.builder()
                .eventType(AuditEventTypes.LICENSE_SEAT_ASSIGNED)
                .actorEmail(actor)
                .targetType(AuditEventTypes.TARGET_SEAT_ASSIGNMENT)
                .targetId(String.valueOf(assignment.getId()))
                .outcome(AuditEvent.Outcome.SUCCESS)
                .metadata(AuditService.meta(
                        "tenantId", String.valueOf(tenantId),
                        "poolId", String.valueOf(poolId),
                        "userId", String.valueOf(userId))));
        return assignment;
    }

    /**
     * Free a seat. Idempotent: an already-revoked assignment is a no-op. Sets
     * {@code revoked_at} (the row is kept) and decrements the pool counter.
     */
    @Transactional
    public void unassignSeat(Long tenantId, Long assignmentId, String actor) {
        SeatAssignment assignment = seatRepository.findById(assignmentId)
                .orElseThrow(() -> new IllegalArgumentException("no such seat assignment: " + assignmentId));
        if (assignment.getTenant() == null || !assignment.getTenant().getId().equals(tenantId)) {
            throw new IllegalArgumentException("assignment " + assignmentId + " is not in tenant " + tenantId);
        }
        if (assignment.getRevokedAt() != null) {
            return;
        }
        assignment.setRevokedAt(LocalDateTime.now());
        assignment.setRevokedBy(actor);
        seatRepository.save(assignment);
        poolRepository.releaseSeat(assignment.getPool().getId());

        auditService.log(AuditEvent.builder()
                .eventType(AuditEventTypes.LICENSE_SEAT_UNASSIGNED)
                .actorEmail(actor)
                .targetType(AuditEventTypes.TARGET_SEAT_ASSIGNMENT)
                .targetId(String.valueOf(assignment.getId()))
                .outcome(AuditEvent.Outcome.SUCCESS)
                .metadata(AuditService.meta(
                        "tenantId", String.valueOf(tenantId),
                        "poolId", String.valueOf(assignment.getPool().getId()),
                        "userId", String.valueOf(assignment.getUser().getId()))));
    }

    /** All license pools of a tenant (admin read, WF-62). */
    @Transactional(readOnly = true)
    public List<LicensePool> listPools(Long tenantId) {
        return poolRepository.findByTenant_Id(tenantId);
    }

    /** Live seat assignments of a pool, scoped to the tenant (admin read, WF-62). */
    @Transactional(readOnly = true)
    public List<SeatAssignment> listActiveAssignments(Long tenantId, Long poolId) {
        poolRepository.findByIdAndTenant_Id(poolId, tenantId)
                .orElseThrow(() -> new IllegalArgumentException("no such pool in this tenant: " + poolId));
        return seatRepository.findByPool_IdAndRevokedAtIsNull(poolId);
    }
}
