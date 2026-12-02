package tech.cwvermaak.weldforge.model.dto;

import lombok.*;

/**
 * Operator-facing DTO for a platform SMS account (WF-39 / P3). Like
 * {@link TwilioProviderDto}, {@code authToken} is write-only and never returned;
 * {@code authTokenSet} reports presence without revealing it. Managed only by a
 * super admin — this is never returned to a tenant.
 */
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class PlatformSmsProviderDto {

    private Long id;
    private String name;
    private String accountSid;

    /** Write-only. Never populated in GET responses. */
    private String authToken;

    private String fromPhone;
    private String messagingServiceSid;
    private Integer defaultMonthlyQuota;
    private Boolean enabled;

    /** Indicates whether an auth token has been set, without revealing it. */
    private Boolean authTokenSet;
}
