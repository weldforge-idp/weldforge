package tech.cwvermaak.weldforge.service.licensing;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tech.cwvermaak.weldforge.model.licensing.Entitlement;
import tech.cwvermaak.weldforge.model.licensing.Product;
import tech.cwvermaak.weldforge.model.licensing.SeatAssignment;
import tech.cwvermaak.weldforge.repository.EntitlementRepository;
import tech.cwvermaak.weldforge.repository.ProductRepository;
import tech.cwvermaak.weldforge.repository.SeatAssignmentRepository;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Resolves and emits entitlements (WF-60). A live {@link SeatAssignment} grants
 * an {@link Entitlement} (created by {@link #grantFor}); resolution walks a
 * user's live assignments and collects their entitlements, which are shaped by
 * {@link #toClaim} for the token claim and the {@code GET /entitlements}
 * introspection endpoint. A revoked assignment drops out automatically because
 * resolution only follows assignments with {@code revokedAt IS NULL}.
 */
@Service
@RequiredArgsConstructor
public class EntitlementService {

    private final SeatAssignmentRepository seatRepository;
    private final EntitlementRepository entitlementRepository;
    private final ProductRepository productRepository;

    /** Grant the entitlement for a freshly-created seat assignment. */
    @Transactional
    public Entitlement grantFor(SeatAssignment assignment) {
        String productCode = assignment.getPool().getProductCode();
        Product product = productRepository.findByProductCode(productCode)
                .orElseThrow(() -> new IllegalStateException("pool references unknown product: " + productCode));
        return entitlementRepository.save(Entitlement.builder()
                .assignment(assignment)
                .tenant(assignment.getTenant())
                .productCode(product.getProductCode())
                .appClientId(null) // all apps of the tenant
                .features(product.getFeatures())
                .build());
    }

    /**
     * The user's active entitlements in a tenant, optionally narrowed to one app
     * ({@code appClientId == null} returns all). An entitlement applies to an app
     * when it is unscoped (its own {@code appClientId} is null) or names that app.
     */
    @Transactional(readOnly = true)
    public List<Entitlement> resolveForUser(Long tenantId, Long userId, String appClientId) {
        List<Entitlement> result = new ArrayList<>();
        for (SeatAssignment a : seatRepository.findByUser_IdAndRevokedAtIsNull(userId)) {
            if (a.getTenant() == null || !a.getTenant().getId().equals(tenantId)) {
                continue;
            }
            for (Entitlement e : entitlementRepository.findByAssignment_Id(a.getId())) {
                if (appClientId == null || e.getAppClientId() == null || appClientId.equals(e.getAppClientId())) {
                    result.add(e);
                }
            }
        }
        return result;
    }

    /** Shape entitlements for the token claim / introspection response. */
    public List<Map<String, Object>> toClaim(List<Entitlement> entitlements) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Entitlement e : entitlements) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("product", e.getProductCode());
            if (e.getAppClientId() != null) {
                m.put("app", e.getAppClientId());
            }
            if (e.getFeatures() != null) {
                m.put("features", e.getFeatures());
            }
            out.add(m);
        }
        return out;
    }
}
