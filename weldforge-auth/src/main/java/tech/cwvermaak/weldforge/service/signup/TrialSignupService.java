package tech.cwvermaak.weldforge.service.signup;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tech.cwvermaak.weldforge.config.tenant.PublicHostProperties;
import tech.cwvermaak.weldforge.model.AdminRole;
import tech.cwvermaak.weldforge.model.AuditEvent;
import tech.cwvermaak.weldforge.model.AuthProvider;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.User;
import tech.cwvermaak.weldforge.model.dto.signup.TrialSignupRequest;
import tech.cwvermaak.weldforge.model.dto.signup.TrialSignupResponse;
import tech.cwvermaak.weldforge.model.payment.Subscription;
import tech.cwvermaak.weldforge.model.payment.SubscriptionStatus;
import tech.cwvermaak.weldforge.repository.SubscriptionRepository;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.UserRepository;
import tech.cwvermaak.weldforge.service.PasswordResetService;
import tech.cwvermaak.weldforge.service.SlugWatchwordPolicy;
import tech.cwvermaak.weldforge.service.TenantSlugValidator;
import tech.cwvermaak.weldforge.service.audit.AuditEventTypes;
import tech.cwvermaak.weldforge.service.audit.AuditService;
import tech.cwvermaak.weldforge.service.mail.MailService;

import java.time.LocalDateTime;

/**
 * Self-service trial sign-up: creates a live tenant and its first admin in one
 * anonymous call, so a prospect (or their AI agent) can get a working tenant
 * without payment, a pre-existing super-admin, or an operator in the loop. The
 * admin sets a password through an emailed link before anything can be done,
 * which is the email-verification gate.
 *
 * <p>Deliberately separate from the paid {@code OrderService} state machine,
 * whose invariant is that a tenant is never created before payment. A trial has
 * no payment, so it does not belong on that path.
 *
 * <p>Abuse controls: the endpoint is per-IP rate limited (RateLimitingFilter),
 * terms must be accepted, the slug goes through the same validation + holdback +
 * watchword review as every other path, and the tenant is inert until the admin
 * proves control of the contact mailbox by setting a password.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class TrialSignupService {

    private final TenantRepository tenantRepository;
    private final UserRepository userRepository;
    private final SubscriptionRepository subscriptionRepository;
    private final TenantSlugValidator slugValidator;
    private final SlugWatchwordPolicy slugWatchwordPolicy;
    private final PasswordResetService passwordResetService;
    private final MailService mailService;
    private final AuditService auditService;
    private final PublicHostProperties publicHost;

    @Value("${app.signup.trial-days:14}")
    private int trialDays = 14;

    @Transactional
    public TrialSignupResponse signUp(TrialSignupRequest req) {
        if (!req.isTermsAccepted()) {
            throw new IllegalArgumentException("termsAccepted must be true");
        }
        String email = req.getContactEmail() == null ? null : req.getContactEmail().trim();
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("contactEmail is required");
        }

        // Same slug rules as the paid + admin paths (format, reserved labels,
        // holdback). Throws IllegalArgumentException -> 400 on a bad slug.
        String slug = slugValidator.validate(req.getTenantSlug());
        if (tenantRepository.existsBySlug(slug)) {
            throw new IllegalArgumentException("That tenant name is already taken: " + slug);
        }

        String org = req.getOrganisation() == null ? slug : req.getOrganisation().trim();

        Tenant tenant = new Tenant();
        tenant.setSlug(slug);
        tenant.setName(org);
        tenant.setDisplayName(org);
        tenant.setEnabled(true);
        Tenant saved = tenantRepository.save(tenant);
        // A self-service slug like "securebank" is flagged for super-admin review.
        slugWatchwordPolicy.flagIfWatchword(saved);

        // First admin: no password yet, email unverified. Accepting the emailed
        // link sets the password AND verifies the address (and, by the invitation
        // binding, can only be accepted with this same address).
        User admin = User.builder()
                .tenant(saved)
                .username(email)
                .email(email)
                .name(req.getContactName() != null && !req.getContactName().isBlank()
                        ? req.getContactName().trim() : null)
                .password(null)
                .provider(AuthProvider.LOCAL)
                .providerId(email)
                .emailVerified(false)
                .cellPhoneVerified(false)
                .superAdmin(false)
                .adminRole(AdminRole.TENANT_ADMIN)
                .active(true)
                .tokenVersion(0)
                .build();
        userRepository.save(admin);

        // Set-password link (the invite-accept flow).
        String rawToken = PasswordResetService.generateToken();
        passwordResetService.persistInviteToken(admin, rawToken);

        String origin = publicHost.originForTenant(slug);
        String setPasswordUrl = (origin == null ? "" : origin) + "/reset-password?token=" + rawToken;
        String signInUrl = (origin == null ? "" : origin) + "/login";

        LocalDateTime now = LocalDateTime.now();
        LocalDateTime trialEndsAt = now.plusDays(trialDays);
        // The trial is denoted by tier="trial" + a zero amount + the period end.
        // billing_cycle and status are constrained by DB CHECKs, so they carry
        // valid placeholder values (MONTHLY / ACTIVE); no money is involved.
        subscriptionRepository.save(Subscription.builder()
                .tenant(saved)
                .tier("trial")
                .status(SubscriptionStatus.ACTIVE)
                .billingCycle("MONTHLY")
                .currency("USD")
                .amountCents(0)
                .gateway(null)
                .currentPeriodStart(now)
                .currentPeriodEnd(trialEndsAt)
                .build());

        sendWelcome(email, org, setPasswordUrl, trialDays);

        // Deliberately NOT .tenant(saved): AuditService.log runs in a REQUIRES_NEW
        // transaction that cannot see this not-yet-committed tenant, so attaching
        // the entity would fail the audit_events tenant_id FK and poison the whole
        // sign-up. The tenant is fully traceable from targetId + the slug metadata.
        auditService.log(AuditEvent.builder()
                .eventType(AuditEventTypes.TENANT_TRIAL_SIGNUP)
                .actorEmail("system:trial-signup")
                .targetType(AuditEventTypes.TARGET_TENANT)
                .targetId(String.valueOf(saved.getId()))
                .outcome(AuditEvent.Outcome.SUCCESS)
                .metadata(AuditService.meta(
                        "slug", slug, "organisation", org, "contact", email,
                        "trial_days", String.valueOf(trialDays))));

        return TrialSignupResponse.builder()
                .tenantSlug(slug)
                .adminEmail(email)
                .signInUrl(signInUrl)
                .trialEndsAt(trialEndsAt)
                .message("Trial ready. We emailed " + email + " a link to set a password; "
                        + "set it, then sign in at " + signInUrl + ".")
                .build();
    }

    private void sendWelcome(String email, String org, String setPasswordUrl, int days) {
        String body = "Your WeldForge trial for " + org + " is ready.\n\n"
                + "Set your admin password to get started:\n" + setPasswordUrl + "\n\n"
                + "You must enter this email address (" + email + ") to accept the invitation.\n\n"
                + "The trial runs for " + days + " days. If you did not request this, you can ignore this email.";
        // SmtpMailService returns success by contract even on transport failure,
        // and the token is already persisted, so a failed send never rolls the
        // tenant back — the admin can request a fresh link from the sign-in page.
        mailService.send(email, "Set up your WeldForge trial", body);
    }
}
