package tech.cwvermaak.weldforge.model;

import jakarta.persistence.*;
import lombok.*;
import tech.cwvermaak.weldforge.config.crypto.EncryptedStringConverter;

import java.time.LocalDateTime;

/**
 * An operator-owned Twilio account offered to any tenant as a platform-wide
 * SMS provider (WF-39 / P3). Unlike {@link TenantTwilioProvider} there is no
 * tenant FK: this is WeldForge's own account (the WF-43 cost decision), and its
 * secrets live in their own table so a tenant row can never expose them.
 *
 * <p>A tenant reaches this account only by opting in
 * ({@link TenantPlatformSmsOptIn}); the account's auth token is never returned
 * over any API. {@code defaultMonthlyQuota} is the per-tenant monthly send cap
 * applied to each opted-in tenant (counted independently); null means no cap.
 */
@Entity
@Table(name = "platform_twilio_providers")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class PlatformTwilioProvider {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** Operator-facing label, e.g. "WeldForge shared SMS". */
    @Column(nullable = false, length = 128)
    private String name;

    /** Twilio Account SID — AC... (public identifier, not sensitive). */
    @Column(name = "account_sid", nullable = false, length = 128)
    private String accountSid;

    /** Twilio Auth Token — AES-GCM encrypted at rest. Never logged or returned over API. */
    @Convert(converter = EncryptedStringConverter.class)
    @Column(name = "auth_token_enc", nullable = false, columnDefinition = "TEXT")
    private String authToken;

    /** E.164 number the platform SMS originates from. */
    @Column(name = "from_phone", nullable = false, length = 32)
    private String fromPhone;

    /** Optional Messaging Service SID for sender-pool routing. */
    @Column(name = "messaging_service_sid", length = 128)
    private String messagingServiceSid;

    /** Per-tenant monthly send cap for opted-in tenants; null = no cap. */
    @Column(name = "default_monthly_quota")
    private Integer defaultMonthlyQuota;

    @Column(nullable = false)
    @Builder.Default
    private Boolean enabled = true;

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
