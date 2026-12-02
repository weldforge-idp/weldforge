package tech.cwvermaak.weldforge.model;

import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;

/**
 * One home-realm-discovery rule (WF-40): an email domain this tenant routes
 * straight to a named provider on the sign-in page. First match by {@link #rank}
 * wins; absence of a match means "show the normal list".
 *
 * <p>This is routing, not authorization — deliberately separate from
 * {@code EmailDomainPolicy}, which decides who may enter. A routing rule must
 * never widen who is allowed in.
 */
@Entity
@Table(name = "tenant_signin_rules",
       uniqueConstraints = @UniqueConstraint(columnNames = {"tenant_id", "email_domain"}))
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class TenantSignInRule {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "tenant_id", nullable = false)
    private Tenant tenant;

    @Column(nullable = false)
    @Builder.Default
    private Integer rank = 0;

    /** The email domain, stored lower-cased (e.g. {@code contoso.com}). */
    @Column(name = "email_domain", nullable = false, length = 255)
    private String emailDomain;

    @Enumerated(EnumType.STRING)
    @Column(name = "target_kind", nullable = false, length = 16)
    private SignInTargetKind targetKind;

    /** The SAML providerKey, or the social provider type name, this domain routes to. */
    @Column(name = "target_ref", nullable = false, length = 128)
    private String targetRef;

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
        if (rank == null) rank = 0;
    }

    @PreUpdate
    void onUpdate() {
        updatedAt = LocalDateTime.now();
    }
}
