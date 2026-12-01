package tech.cwvermaak.weldforge.model.licensing;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;
import tech.cwvermaak.weldforge.model.Tenant;

import java.time.LocalDateTime;

/**
 * A bulk purchase of seats of a {@link Product}, owned by a tenant. Seats are
 * drawn from the pool by {@link SeatAssignment}; {@code seatsUsed} is a guarded
 * counter maintained by the atomic claim (WF-59) and the DB CHECK keeps it in
 * {@code [0, seatsTotal]}. Part of the licensing data model (WF-58).
 */
@Entity
@Table(name = "license_pools")
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class LicensePool {

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_SUSPENDED = "SUSPENDED";
    public static final String STATUS_EXPIRED = "EXPIRED";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "tenant_id", nullable = false)
    private Tenant tenant;

    @Column(name = "product_code", nullable = false, length = 64)
    private String productCode;

    @Column(name = "seats_total", nullable = false)
    private int seatsTotal;

    @Column(name = "seats_used", nullable = false)
    @Builder.Default
    private int seatsUsed = 0;

    @Column(nullable = false, length = 16)
    @Builder.Default
    private String status = STATUS_ACTIVE;

    @Column(name = "valid_from")
    private LocalDateTime validFrom;

    @Column(name = "valid_until")
    private LocalDateTime validUntil;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;
}
