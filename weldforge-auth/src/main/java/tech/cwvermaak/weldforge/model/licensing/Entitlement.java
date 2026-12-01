package tech.cwvermaak.weldforge.model.licensing;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import tech.cwvermaak.weldforge.model.Tenant;

import java.time.LocalDateTime;
import java.util.Map;

/**
 * What a live {@link SeatAssignment} grants: a product's features, optionally
 * narrowed to a single app ({@code appClientId == null} means all apps of the
 * tenant). Resolved and emitted to apps as the {@code entitlements} token claim
 * / introspection endpoint (WF-60). Part of WF-58.
 */
@Entity
@Table(name = "entitlements")
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class Entitlement {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "assignment_id", nullable = false)
    private SeatAssignment assignment;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "tenant_id", nullable = false)
    private Tenant tenant;

    @Column(name = "product_code", nullable = false, length = 64)
    private String productCode;

    /** Null = this entitlement applies to all of the tenant's apps. */
    @Column(name = "app_client_id")
    private String appClientId;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "jsonb")
    private Map<String, Object> features;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;
}
