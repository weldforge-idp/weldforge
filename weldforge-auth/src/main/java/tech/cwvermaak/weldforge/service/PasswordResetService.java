package tech.cwvermaak.weldforge.service;

import jakarta.persistence.EntityNotFoundException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tech.cwvermaak.weldforge.config.tenant.PublicHostProperties;
import tech.cwvermaak.weldforge.model.PasswordResetToken;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.User;
import tech.cwvermaak.weldforge.repository.PasswordResetTokenRepository;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.UserRepository;
import tech.cwvermaak.weldforge.service.audit.AuditEventTypes;
import tech.cwvermaak.weldforge.service.audit.AuditService;
import tech.cwvermaak.weldforge.service.mail.ActionEmail;
import tech.cwvermaak.weldforge.service.mail.MailService;
import tech.cwvermaak.weldforge.service.security.PasswordPolicyService;
import tech.cwvermaak.weldforge.service.security.RefreshTokenService;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.HexFormat;

@Service
@RequiredArgsConstructor
@Slf4j
public class PasswordResetService {

    private final UserRepository userRepository;
    private final TenantRepository tenantRepository;
    private final PasswordResetTokenRepository resetTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final PasswordPolicyService passwordPolicyService;
    private final AuditService auditService;
    private final RefreshTokenService refreshTokenService;
    private final MailService mailService;
    private final PublicHostProperties publicHost;

    private static final int TOKEN_BYTE_LENGTH = 32;
    private static final int EXPIRY_HOURS = 1;

    /** Backwards-compatible entry point — a reset with no in-flow return target. */
    @Transactional
    public void requestReset(String email) {
        requestReset(email, null);
    }

    /**
     * Request a password reset.
     *
     * @param email    account email; a non-existent address succeeds silently
     *                 (no user enumeration)
     * @param returnTo optional base64url-encoded URL the user should land on
     *                 after the reset completes — the sign-in screen carrying
     *                 the original OIDC continuation. Honoured only when the
     *                 tenant has return-to-caller enabled and the decoded URL
     *                 is on the auth server's own origin; otherwise dropped.
     */
    @Transactional
    public void requestReset(String email, String returnTo) {
        Tenant tenant = requestedTenant();

        // Per-tenant feature flag: when password recovery is disabled the
        // endpoint should look like it doesn't exist. 404 (via GlobalExceptionHandler)
        // is more honest than 200 here — the feature is off, not the user missing.
        if (Boolean.FALSE.equals(tenant.getPasswordRecoveryEnabled())) {
            throw new EntityNotFoundException("Password recovery is not available for this tenant");
        }

        User user = userRepository.findByTenantIdAndEmailIgnoreCase(tenant.getId(), email)
                .orElse(null);

        if (user == null) {
            // Silently succeed to avoid user enumeration — the caller gets the
            // same "a link has been sent" as a real account would.
            //
            // Logged, because it used to leave no trace at all. The audit event
            // is recorded further down, only once a user has been found, so a
            // reset asked for an address that has no account in THIS tenant
            // produced a reassuring message, no mail, and nothing on the server
            // to find. On 2026-10-11 that cost an afternoon: a tester asked for
            // resets at a tenant she had no account in, read "a reset link was
            // sent", and the missing mail was investigated as slow delivery.
            // Nothing about the outward response changes here; only that the
            // server can now answer "was one ever asked for?".
            log.info("password_reset_requested_for_unknown_account tenant={} email={}",
                    tenant.getSlug(), email);
            return;
        }

        // Cleanup any outstanding unused tokens for this user.
        resetTokenRepository.deleteByUserIdAndUsedFalse(user.getId());

        // Generate a cryptographically random token.
        String rawToken = generateToken();
        String tokenHash = sha256Hex(rawToken);

        PasswordResetToken resetToken = PasswordResetToken.builder()
                .tenant(tenant)
                .user(user)
                .tokenHash(tokenHash)
                .email(user.getEmail())
                .returnTo(resolveReturnTo(tenant, returnTo))
                .expiresAt(LocalDateTime.now().plusHours(EXPIRY_HOURS))
                .build();

        resetTokenRepository.save(resetToken);

        // Deliver the single-use token through the mail abstraction. The raw
        // token is never written to the application log — LoggingMailService
        // keeps the body (and therefore the token) at DEBUG only.
        String subject = "Reset your " + tenantLabel(tenant) + " password";
        String origin = publicHost.originForTenant(tenant.getSlug());
        if (origin == null || origin.isBlank()) {
            // No public-host config — fall back to a bare-token email.
            mailService.send(user.getEmail(), subject, buildTokenEmail(tenant, rawToken));
        } else {
            // Per-tenant subdomain — the password manager that captured the
            // sign-in URL for this tenant matches the reset link's host too.
            // See docs/auth-url-spec.md.
            String resetUrl = origin + "/reset-password?token=" + rawToken;
            mailService.send(user.getEmail(), subject,
                    buildResetTextBody(tenant, resetUrl),
                    buildResetHtmlBody(tenant, resetUrl));
        }

        auditService.recordUserAction(AuditEventTypes.AUTH_PASSWORD_RESET_REQUESTED, user,
                AuditEventTypes.TARGET_USER, String.valueOf(user.getId()), null);
    }

    /**
     * Complete a password reset.
     *
     * @return the validated, same-origin return target the SPA should send the
     *         user back to (the sign-in screen with the OIDC continuation), or
     *         null when there is none / the tenant has return-to-caller off.
     */
    /**
     * Backwards-compatible entry point for an ordinary password reset, where the
     * accepter's email is not re-presented. Delegates with no supplied address.
     */
    @Transactional
    public String resetPassword(String token, String newPassword) {
        return resetPassword(token, newPassword, null);
    }

    /**
     * Complete a password reset, or accept an invitation.
     *
     * @param suppliedEmail the address the accepter presents. For an invitation
     *        (a user with no password yet) it is REQUIRED and must equal the
     *        address the token was issued to — an invitation can only be accepted
     *        with the email it was sent to, so possession of a forwarded or leaked
     *        link is not enough on its own. For an ordinary reset it is optional,
     *        but is still checked when present.
     */
    @Transactional
    public String resetPassword(String token, String newPassword, String suppliedEmail) {
        String tokenHash = sha256Hex(token);

        PasswordResetToken resetToken = resetTokenRepository.findByTokenHash(tokenHash)
                .orElseThrow(() -> new IllegalArgumentException("Invalid or expired reset token"));

        if (resetToken.isUsed()) {
            throw new IllegalArgumentException("Invalid or expired reset token");
        }

        if (resetToken.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new IllegalArgumentException("Invalid or expired reset token");
        }

        // Resolved before validation, because the policy is the token owner's
        // tenant's, not the deployment baseline. There is no TenantContext on
        // this path — a reset is completed from an emailed link, which may be
        // opened anywhere — so the token is the only authority on which tenant
        // this is (docs/password-policy-spec.md).
        User user = resetToken.getUser();

        // A completed reset marks the address verified (below), so a token
        // mailed to an address the account no longer holds must not complete:
        // it would verify the new address on the strength of the old one.
        if (!MailedTokens.stillAddressedTo(resetToken.getEmail(), user)) {
            throw new IllegalArgumentException("Invalid or expired reset token");
        }

        // An invitation can only be accepted with the email it was sent to.
        // A user who has no password yet is accepting an invitation (or setting
        // a first password): the person must present the address the token was
        // issued to, so a forwarded or leaked invite link is not, by itself,
        // enough to claim the account — which may carry a pre-assigned role or
        // even super-admin. An ordinary reset (the account already has a
        // password) does not require it, but a mismatch is still refused.
        boolean acceptingInvitation = user.getPassword() == null;
        if (acceptingInvitation) {
            if (!emailMatchesToken(suppliedEmail, resetToken.getEmail())) {
                throw new IllegalArgumentException(
                        "This invitation can only be accepted with the email address it was sent to");
            }
        } else if (suppliedEmail != null && !suppliedEmail.isBlank()
                && !emailMatchesToken(suppliedEmail, resetToken.getEmail())) {
            throw new IllegalArgumentException(
                    "That email address does not match this reset link");
        }

        passwordPolicyService.validate(newPassword, user.getTenant());

        user.setPassword(passwordEncoder.encode(newPassword));
        user.setTokenVersion(user.getTokenVersion() + 1);
        // A completed reset proves account ownership — clear any failed-login
        // lockout so the user is not locked out of the password they just set.
        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);

        // ...and it proves the same thing an email-verification link proves,
        // more recently: this token was mailed to that address and nothing but
        // receiving it there can produce it. Not marking the address verified
        // left a person who had just demonstrated control of the mailbox doing
        // a second mail round to demonstrate it again, and relying parties
        // reading `email_verified` saw false for an address WeldForge had in
        // fact just reached.
        //
        // Only this path may do it. The two other places a password is set --
        // registration (AuthService) and a self-service change that requires
        // the current password (AuthService.changePassword) -- prove knowledge
        // of a password, not control of a mailbox, and must leave the flag
        // alone. Pinned by PasswordResetVerifiesEmailTest.
        user.setEmailVerified(true);
        userRepository.save(user);

        resetToken.setUsed(true);
        resetTokenRepository.save(resetToken);

        // A reset is the canonical account-recovery action: terminate every
        // existing session so a token thief is locked out. The token_version
        // bump above invalidates outstanding access tokens; this revokes the
        // refresh-token side, which token_version does not cover.
        int revoked = refreshTokenService.revokeAllForUser(user, "password_reset");

        auditService.recordUserAction(AuditEventTypes.AUTH_PASSWORD_RESET_COMPLETED, user,
                AuditEventTypes.TARGET_USER, String.valueOf(user.getId()),
                AuditService.meta("refresh_tokens_revoked", revoked));

        // Return target for the SPA. It was already same-origin validated when
        // the token was minted; re-check the tenant flag so an operator who
        // turns return-to-caller off mid-flight is honoured.
        return Boolean.TRUE.equals(resetToken.getTenant().getReturnToCallerEnabled())
                ? resetToken.getReturnTo()
                : null;
    }

    // ---- internals ---------------------------------------------------

    /** Case-insensitive, whitespace-tolerant match of the presented address to the token's. */
    private static boolean emailMatchesToken(String suppliedEmail, String tokenEmail) {
        if (suppliedEmail == null || suppliedEmail.isBlank() || tokenEmail == null) return false;
        return suppliedEmail.trim().equalsIgnoreCase(tokenEmail.trim());
    }

    private static String tenantLabel(Tenant tenant) {
        return tenant.getDisplayName() != null && !tenant.getDisplayName().isBlank()
                ? tenant.getDisplayName() : tenant.getName();
    }

    /** Plain-text body — also the fallback part of the multipart message. */
    private String buildResetTextBody(Tenant tenant, String resetUrl) {
        return "A password reset was requested for your " + tenantLabel(tenant) + " account.\n\n"
             + "Reset your password:\n" + resetUrl + "\n\n"
             + "This link expires in " + EXPIRY_HOURS + " hour(s). "
             + "If you did not request a reset, you can safely ignore this email.";
    }

    /** Bare-token email — fallback when no reset-page base URL is configured. */
    private String buildTokenEmail(Tenant tenant, String rawToken) {
        return "A password reset was requested for your " + tenantLabel(tenant) + " account.\n\n"
             + "Use this reset token to set a new password:\n\n" + rawToken + "\n\n"
             + "This token expires in " + EXPIRY_HOURS + " hour(s). "
             + "If you did not request a reset, you can safely ignore this email.";
    }

    /** HTML body — a branded "Reset password" button with the URL shown as a fallback. */
    private String buildResetHtmlBody(Tenant tenant, String resetUrl) {
        return ActionEmail.html(
                "Reset your " + tenantLabel(tenant) + " password",
                "A password reset was requested for your account. "
                        + "Click the button below to choose a new password.",
                "Reset password",
                resetUrl,
                ActionEmail.buttonColor(tenant.getBranding()),
                "This link expires in " + EXPIRY_HOURS + " hour(s). "
                        + "If you did not request a reset, you can safely ignore this email.");
    }

    /**
     * The tenant a forgot-password request names -- not a JWT's: a leftover
     * base-domain session cookie from another tenant must not decide whose
     * account is reset (B-TEN-7).
     */
    private Tenant requestedTenant() {
        String slug = tech.cwvermaak.weldforge.config.tenant.TenantResolverFilter.requestedTenantOrContext();
        if (slug == null || slug.isBlank()) {
            throw new IllegalStateException("No tenant in request context");
        }
        return tenantRepository.findBySlug(slug)
                .orElseThrow(() -> new EntityNotFoundException("Unknown tenant: " + slug));
    }

    /**
     * Validate an optional return-to URL supplied at forgot-password time.
     * It is kept only when the tenant has return-to-caller enabled and the
     * base64url-decoded target sits on the auth server's own origin — a reset
     * link must never be coercible into an open redirect. Anything malformed,
     * cross-origin, or arriving for a tenant with the feature off is dropped
     * (null), and the reset simply ends on the standalone confirmation screen.
     */
    private String resolveReturnTo(Tenant tenant, String returnTo) {
        if (returnTo == null || returnTo.isBlank()) return null;
        if (!Boolean.TRUE.equals(tenant.getReturnToCallerEnabled())) return null;
        String base = publicHost.originForTenant(tenant.getSlug());
        if (base == null || base.isBlank()) return null;
        try {
            String decoded = new String(
                    Base64.getUrlDecoder().decode(returnTo.trim()), StandardCharsets.UTF_8);
            // Allow same-host (the tenant subdomain itself — return-to-caller
            // from the in-tenant OIDC flow) or the apex base domain (the
            // hosted OIDC consent screen). Both share the configured public
            // base domain. Anything else is treated as off-site.
            URI target = URI.create(decoded);
            URI tenantOrigin = URI.create(base);
            URI apexOrigin = URI.create(publicHost.originForTenant(null));
            if (sameOrigin(target, tenantOrigin) || sameOrigin(target, apexOrigin)) {
                return returnTo.trim();
            }
            log.warn("Dropped cross-origin password-reset returnTo for tenant {}", tenant.getSlug());
        } catch (RuntimeException e) {
            log.warn("Dropped malformed password-reset returnTo for tenant {}", tenant.getSlug());
        }
        return null;
    }

    /** Scheme + host + (default-aware) port equality. */
    private static boolean sameOrigin(URI a, URI b) {
        return a.getScheme() != null && a.getScheme().equalsIgnoreCase(b.getScheme())
                && a.getHost() != null && a.getHost().equalsIgnoreCase(b.getHost())
                && effectivePort(a) == effectivePort(b);
    }

    private static int effectivePort(URI u) {
        if (u.getPort() != -1) return u.getPort();
        return "https".equalsIgnoreCase(u.getScheme()) ? 443 : 80;
    }

    /**
     * Persist a reset token tied to a freshly-created (invited) user.
     * Used by the admin-invite path so we can return the raw token to
     * the caller (regular {@link #requestReset} only logs it).
     */
    @Transactional
    public PasswordResetToken persistInviteToken(User user, String rawToken) {
        // Any outstanding unused tokens for this user should be wiped —
        // the freshly-issued one is authoritative.
        resetTokenRepository.deleteByUserIdAndUsedFalse(user.getId());
        PasswordResetToken token = PasswordResetToken.builder()
                .tenant(user.getTenant())
                .user(user)
                .tokenHash(sha256Hex(rawToken))
                .email(user.getEmail())
                // Invitation links can sit in an inbox a while — give them
                // a longer life than a self-service reset.
                .expiresAt(LocalDateTime.now().plusDays(7))
                .build();
        return resetTokenRepository.save(token);
    }

    /**
     * Admin-initiated, out-of-band password reset for an existing user — the
     * account-recovery path when email delivery is unavailable. Wipes any
     * pending tokens, mints a fresh single-use one (24h), and returns the raw
     * value so the admin can hand it to the user over a secure channel.
     */
    @Transactional
    public IssuedReset adminIssueReset(User user) {
        resetTokenRepository.deleteByUserIdAndUsedFalse(user.getId());
        String rawToken = generateToken();
        LocalDateTime expiresAt = LocalDateTime.now().plusHours(24);
        resetTokenRepository.save(PasswordResetToken.builder()
                .tenant(user.getTenant())
                .user(user)
                .tokenHash(sha256Hex(rawToken))
                .email(user.getEmail())
                .expiresAt(expiresAt)
                .build());
        auditService.recordUserAction(AuditEventTypes.AUTH_PASSWORD_RESET_REQUESTED, user,
                AuditEventTypes.TARGET_USER, String.valueOf(user.getId()),
                AuditService.meta("channel", "admin_out_of_band"));
        return new IssuedReset(rawToken, expiresAt);
    }

    /** Result of an admin-issued reset — the raw token and its expiry. */
    public record IssuedReset(String rawToken, LocalDateTime expiresAt) {}

    public static String generateToken() {
        byte[] bytes = new byte[TOKEN_BYTE_LENGTH];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
