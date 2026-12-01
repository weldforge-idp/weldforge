package tech.cwvermaak.weldforge.model.dto.signup;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;

import java.time.LocalDateTime;

/**
 * The result of a self-service trial sign-up: the live tenant, where its first
 * admin signs in, and when the trial ends. No secret is returned — the admin
 * sets a password through the emailed link.
 */
@Getter
@Builder
@AllArgsConstructor
public class TrialSignupResponse {
    private String tenantSlug;
    private String adminEmail;
    /** Where the admin signs in once they've set a password from the emailed link. */
    private String signInUrl;
    private LocalDateTime trialEndsAt;
    private String message;
}
