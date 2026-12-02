package tech.cwvermaak.weldforge.model;

import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;

/**
 * A tenant's opt-in to a platform-wide SMS provider (WF-39 / P3). One row per
 * tenant: a tenant uses at most one platform SMS account, and only when it has
 * no enabled Twilio config of its own. {@code monthlyQuota} is an optional
 * operator override; null means inherit the provider's default. A tenant admin
 * toggles only {@link #enabled}.
 */
@Entity
@Table(name = "tenant_platform_sms_optin",
       uniqueConstraints = @UniqueConstraint(columnNames = "tenant_id"))
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class TenantPlatformSmsOptIn {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @OneToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "tenant_id", nullable = false, unique = true)
    private Tenant tenant;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "platform_provider_id", nullable = false)
    private PlatformTwilioProvider platformProvider;

    @Column(nullable = false)
    @Builder.Default
    private Boolean enabled = true;

    /** Optional operator override of the provider's default cap; null = inherit. */
    @Column(name = "monthly_quota")
    private Integer monthlyQuota;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    @PrePersist
    void onCreate() {
        LocalDateTime now = LocalDateTime.now();
        if (createdAt == null) createdAt = now;
        updatedAt = now;
        if (enabled == null) enabled = true;
    }

    @PreUpdate
    void onUpdate() {
        updatedAt = LocalDateTime.now();
    }
}
