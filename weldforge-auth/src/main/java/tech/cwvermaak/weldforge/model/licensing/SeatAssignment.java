package tech.cwvermaak.weldforge.model.licensing;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.User;

import java.time.LocalDateTime;

/**
 * One seat of a {@link LicensePool} bound to one user. Unassigning sets
 * {@code revokedAt} (the seat is freed, the row kept for history), so a live
 * assignment is one with {@code revokedAt IS NULL}. A partial unique index on
 * {@code (pool, user) WHERE revoked_at IS NULL} enforces at most one live seat
 * per user per pool and backs the atomic claim (WF-59). {@code tenantId} is
 * denormalised for tenant-scoped queries. Part of WF-58.
 */
@Entity
@Table(name = "seat_assignments")
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class SeatAssignment {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "pool_id", nullable = false)
    private LicensePool pool;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "tenant_id", nullable = false)
    private Tenant tenant;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "assigned_by")
    private String assignedBy;

    @CreationTimestamp
    @Column(name = "assigned_at", nullable = false, updatable = false)
    private LocalDateTime assignedAt;

    @Column(name = "revoked_at")
    private LocalDateTime revokedAt;

    @Column(name = "revoked_by")
    private String revokedBy;
}
