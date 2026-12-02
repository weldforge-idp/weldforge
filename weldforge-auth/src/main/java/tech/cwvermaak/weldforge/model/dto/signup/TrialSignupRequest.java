package tech.cwvermaak.weldforge.model.dto.signup;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.Setter;

/**
 * Anonymous, self-service trial sign-up (no payment, no API key). Creates a live
 * tenant and its first admin immediately, so a prospect — or their AI agent —
 * can get a working tenant in one call. The slug is validated against the same
 * rules as the paid and admin paths; the admin sets a password through an emailed
 * link before the tenant can be used.
 */
@Getter
@Setter
public class TrialSignupRequest {

    @NotBlank
    @Size(max = 200)
    private String organisation;

    /** Becomes the tenant subdomain; validated against reserved/holdback/format rules. */
    @NotBlank
    @Size(max = 64)
    private String tenantSlug;

    @Size(max = 200)
    private String contactName;

    /** The first admin's email — the set-password link is sent here, and only this address may accept it. */
    @NotBlank
    @Email
    @Size(max = 320)
    private String contactEmail;

    /** Must be true — the trial is a contract. */
    @AssertTrue(message = "termsAccepted must be true")
    private boolean termsAccepted;
}
