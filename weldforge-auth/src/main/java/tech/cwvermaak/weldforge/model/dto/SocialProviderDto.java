package tech.cwvermaak.weldforge.model.dto;

import lombok.*;
import tech.cwvermaak.weldforge.model.SocialProviderType;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class SocialProviderDto {
    private Long id;
    private Long tenantId;
    private SocialProviderType provider;
    private String displayName;
    private String clientId;
    /** Write-only: populated when creating/updating, never returned in GET responses. */
    private String clientSecret;
    /**
     * Read-only hint for the admin screen: the last 4 characters of the saved
     * secret, so the form shows "saved, ending in 4f2a" and a Replace button
     * rather than an empty field that reads as unset (WF-38). Never the full
     * value, and null on the public endpoint and when no secret is saved.
     */
    private String clientSecretHint;
    private String scopes;
    private Boolean enabled;
    /** Read-only: true when the credentials were refused and sign-in withholds it (WF-38). */
    private Boolean broken;
    /** Read-only: when Test connection last succeeded, or null. */
    private java.time.LocalDateTime lastVerifiedAt;
    /**
     * Space-separated RFC 8176 methods asserted for sessions from this
     * provider. Admin-only: redacted on the public pre-login endpoint, because
     * a login page has no business knowing what the server will assert.
     */
    private String assertedAmr;
    /** Required Google {@code hd} values. Admin-only, redacted as above. */
    private String requiredHd;
    /** Allowed Entra ID directory ids, MICROSOFT only. Admin-only, redacted as above. */
    private String allowedTids;
    /** Convenience for the login page: the registrationId Spring will route by. */
    private String registrationId;
}
