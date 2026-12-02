package tech.cwvermaak.weldforge.service;

import io.micrometer.core.instrument.MeterRegistry;
import jakarta.persistence.EntityNotFoundException;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tech.cwvermaak.weldforge.config.tenant.TenantAccessor;
import tech.cwvermaak.weldforge.config.tenant.TenantContext;
import tech.cwvermaak.weldforge.model.PlatformTwilioProvider;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.TenantPlatformSmsOptIn;
import tech.cwvermaak.weldforge.model.User;
import tech.cwvermaak.weldforge.model.dto.PlatformSmsProviderDto;
import tech.cwvermaak.weldforge.model.dto.TenantPlatformSmsOptInRequest;
import tech.cwvermaak.weldforge.model.dto.TenantPlatformSmsStatusDto;
import tech.cwvermaak.weldforge.repository.*;
import tech.cwvermaak.weldforge.service.audit.AuditEventTypes;
import tech.cwvermaak.weldforge.service.audit.AuditService;

import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

/**
 * Platform-wide (operator-owned) SMS provider scope (WF-39 / P3).
 *
 * <p>Three concerns, cleanly gated:
 * <ul>
 *   <li><b>Operator</b> ({@code requireSuperAdmin}) manages the platform
 *       accounts — WeldForge's own Twilio (WF-43). Secrets are write-only.</li>
 *   <li><b>Tenant</b> ({@code requireTenantAdmin}) opts in/out and sees the
 *       account's name only — never the operator's secrets, never another
 *       tenant's config.</li>
 *   <li><b>Runtime</b> resolves whether a tenant's SMS should go through a
 *       platform account (only when it has no own enabled config and an enabled
 *       opt-in), enforces the per-tenant monthly quota with an atomic claim,
 *       and meters sends by tenant so cost is attributable.</li>
 * </ul>
 * A tenant that does not opt in is entirely unaffected — the live send path is
 * unchanged for it.
 */
@Service
@RequiredArgsConstructor
public class PlatformSmsService {

    private final TenantAccessor tenantAccessor;
    private final TenantRepository tenantRepository;
    private final UserRepository userRepository;
    private final PlatformTwilioProviderRepository platformRepository;
    private final TenantPlatformSmsOptInRepository optInRepository;
    private final TenantPlatformSmsUsageRepository usageRepository;
    private final AuditService auditService;
    private final MeterRegistry meterRegistry;

    /** Credentials chosen for a platform SMS send, plus the cap to enforce. */
    public record PlatformSmsSender(
            Long platformProviderId,
            String accountSid,
            String authToken,
            String fromPhone,
            String messagingServiceSid,
            Integer effectiveMonthlyQuota) {}

    // ================= Operator (super-admin) =================

    public List<PlatformSmsProviderDto> listPlatformProviders() {
        tenantAccessor.requireSuperAdmin();
        return platformRepository.findAllByOrderByNameAsc().stream()
                .map(PlatformSmsService::toDto)
                .toList();
    }

    @Transactional
    public PlatformSmsProviderDto createPlatformProvider(PlatformSmsProviderDto dto) {
        tenantAccessor.requireSuperAdmin();
        require(dto.getName(), "name");
        require(dto.getAccountSid(), "accountSid");
        require(dto.getAuthToken(), "authToken");
        require(dto.getFromPhone(), "fromPhone");
        if (dto.getDefaultMonthlyQuota() != null && dto.getDefaultMonthlyQuota() < 0) {
            throw new IllegalArgumentException("defaultMonthlyQuota must be >= 0");
        }

        PlatformTwilioProvider fresh = PlatformTwilioProvider.builder()
                .name(dto.getName().trim())
                .accountSid(dto.getAccountSid().trim())
                .authToken(dto.getAuthToken())
                .fromPhone(dto.getFromPhone().trim())
                .messagingServiceSid(trimToNull(dto.getMessagingServiceSid()))
                .defaultMonthlyQuota(dto.getDefaultMonthlyQuota())
                .enabled(dto.getEnabled() == null ? true : dto.getEnabled())
                .build();
        PlatformTwilioProvider saved = platformRepository.save(fresh);

        auditService.recordAdmin(AuditEventTypes.PLATFORM_SMS_PROVIDER_UPSERT, currentActor(),
                AuditEventTypes.TARGET_PLATFORM_SMS_PROVIDER, String.valueOf(saved.getId()),
                AuditService.meta(
                        "name", saved.getName(),
                        "account_sid", maskSid(saved.getAccountSid()),
                        "from_phone", saved.getFromPhone(),
                        "default_monthly_quota", String.valueOf(saved.getDefaultMonthlyQuota()),
                        "created", true));
        return toDto(saved);
    }

    @Transactional
    public PlatformSmsProviderDto updatePlatformProvider(Long id, PlatformSmsProviderDto dto) {
        tenantAccessor.requireSuperAdmin();
        PlatformTwilioProvider existing = platformRepository.findById(id)
                .orElseThrow(() -> new EntityNotFoundException("Platform SMS provider " + id + " not found"));

        if (dto.getName() != null && !dto.getName().isBlank()) existing.setName(dto.getName().trim());
        if (dto.getAccountSid() != null && !dto.getAccountSid().isBlank()) existing.setAccountSid(dto.getAccountSid().trim());
        if (dto.getAuthToken() != null && !dto.getAuthToken().isBlank()) existing.setAuthToken(dto.getAuthToken());
        if (dto.getFromPhone() != null && !dto.getFromPhone().isBlank()) existing.setFromPhone(dto.getFromPhone().trim());
        if (dto.getMessagingServiceSid() != null) existing.setMessagingServiceSid(trimToNull(dto.getMessagingServiceSid()));
        if (dto.getDefaultMonthlyQuota() != null) {
            if (dto.getDefaultMonthlyQuota() < 0) throw new IllegalArgumentException("defaultMonthlyQuota must be >= 0");
            existing.setDefaultMonthlyQuota(dto.getDefaultMonthlyQuota());
        }
        if (dto.getEnabled() != null) existing.setEnabled(dto.getEnabled());

        auditService.recordAdmin(AuditEventTypes.PLATFORM_SMS_PROVIDER_UPSERT, currentActor(),
                AuditEventTypes.TARGET_PLATFORM_SMS_PROVIDER, String.valueOf(existing.getId()),
                AuditService.meta(
                        "name", existing.getName(),
                        "account_sid", maskSid(existing.getAccountSid()),
                        "created", false));
        return toDto(existing);
    }

    @Transactional
    public void deletePlatformProvider(Long id) {
        tenantAccessor.requireSuperAdmin();
        PlatformTwilioProvider existing = platformRepository.findById(id)
                .orElseThrow(() -> new EntityNotFoundException("Platform SMS provider " + id + " not found"));
        long optedIn = optInRepository.countByPlatformProvider_Id(id);
        if (optedIn > 0) {
            throw new IllegalStateException(
                    "Cannot delete a platform SMS provider while " + optedIn + " tenant(s) are opted in");
        }
        platformRepository.delete(existing);
        auditService.recordAdmin(AuditEventTypes.PLATFORM_SMS_PROVIDER_DELETE, currentActor(),
                AuditEventTypes.TARGET_PLATFORM_SMS_PROVIDER, String.valueOf(id),
                AuditService.meta("name", existing.getName()));
    }

    // ================= Tenant (tenant-admin) =================

    public TenantPlatformSmsStatusDto status(Long tenantId) {
        tenantAccessor.requireAnyAdmin();
        Tenant tenant = requireTenant(tenantId);
        tenantAccessor.requireSameTenant(tenant.getId());
        return buildStatus(tenant);
    }

    @Transactional
    public TenantPlatformSmsStatusDto setOptIn(Long tenantId, TenantPlatformSmsOptInRequest req) {
        tenantAccessor.requireTenantAdmin();
        Tenant tenant = requireTenant(tenantId);
        tenantAccessor.requireSameTenant(tenant.getId());
        if (req == null || req.platformProviderId() == null) {
            throw new IllegalArgumentException("platformProviderId is required");
        }
        PlatformTwilioProvider provider = platformRepository.findById(req.platformProviderId())
                .orElseThrow(() -> new EntityNotFoundException(
                        "Platform SMS provider " + req.platformProviderId() + " not found"));
        if (!Boolean.TRUE.equals(provider.getEnabled()) && req.enabled()) {
            throw new IllegalStateException("Platform SMS provider is not available");
        }

        TenantPlatformSmsOptIn optIn = optInRepository.findByTenant_Id(tenantId).orElse(null);
        if (optIn == null) {
            optIn = TenantPlatformSmsOptIn.builder()
                    .tenant(tenant)
                    .platformProvider(provider)
                    .enabled(req.enabled())
                    .build();
        } else {
            optIn.setPlatformProvider(provider);
            optIn.setEnabled(req.enabled());
        }
        TenantPlatformSmsOptIn saved = optInRepository.save(optIn);

        auditService.recordAdmin(
                req.enabled() ? AuditEventTypes.TENANT_PLATFORM_SMS_OPTIN
                              : AuditEventTypes.TENANT_PLATFORM_SMS_OPTOUT,
                currentActor(), AuditEventTypes.TARGET_TENANT_PLATFORM_SMS_OPTIN,
                String.valueOf(saved.getId()),
                AuditService.meta(
                        "tenant", tenant.getSlug(),
                        "platform_provider", provider.getName(),
                        "enabled", String.valueOf(req.enabled())));
        return buildStatus(tenant);
    }

    // ================= Runtime (internal, no gate) =================

    /**
     * The platform SMS sender a tenant should use, if any. Present only when the
     * tenant has an enabled opt-in to an enabled platform provider. The caller
     * (TwilioService) consults this only after finding no own enabled config, so
     * a tenant's own Twilio always wins.
     */
    @Transactional(readOnly = true)
    public Optional<PlatformSmsSender> resolvePlatform(Long tenantId) {
        return optInRepository.findByTenant_IdAndEnabledTrue(tenantId)
                .map(TenantPlatformSmsOptIn::getPlatformProvider)
                .filter(p -> Boolean.TRUE.equals(p.getEnabled()))
                .map(p -> {
                    Integer quota = effectiveQuota(
                            optInRepository.findByTenant_Id(tenantId).map(TenantPlatformSmsOptIn::getMonthlyQuota).orElse(null),
                            p.getDefaultMonthlyQuota());
                    return new PlatformSmsSender(p.getId(), p.getAccountSid(), p.getAuthToken(),
                            p.getFromPhone(), p.getMessagingServiceSid(), quota);
                });
    }

    /**
     * Atomically claim one send against this tenant's monthly cap. Returns false
     * when the cap is reached. A null quota means no cap. Mirrors the licensing
     * seat claim: a single conditional UPDATE, no check-then-write race.
     */
    @Transactional
    public boolean claimQuota(Long tenantId, Integer quota) {
        String ym = currentYearMonth();
        usageRepository.ensureRow(tenantId, ym);
        return usageRepository.tryClaim(tenantId, ym, quota) > 0;
    }

    /** Give a claimed slot back — call when the send itself fails. */
    @Transactional
    public void releaseQuota(Long tenantId) {
        usageRepository.release(tenantId, currentYearMonth());
    }

    /** Count a platform send against the tenant, for attributable cost. */
    public void meterSent(String tenantSlug) {
        meterRegistry.counter("sso.sms.platform_sent", "tenant", tenantSlug == null ? "unknown" : tenantSlug)
                .increment();
    }

    // ================= Helpers =================

    private TenantPlatformSmsStatusDto buildStatus(Tenant tenant) {
        List<TenantPlatformSmsStatusDto.Available> available =
                platformRepository.findByEnabledTrueOrderByNameAsc().stream()
                        .map(p -> new TenantPlatformSmsStatusDto.Available(p.getId(), p.getName(), p.getEnabled()))
                        .toList();

        TenantPlatformSmsStatusDto.OptIn optInView = optInRepository.findByTenant_Id(tenant.getId())
                .map(o -> {
                    Integer quota = effectiveQuota(o.getMonthlyQuota(), o.getPlatformProvider().getDefaultMonthlyQuota());
                    Integer used = usageRepository.currentCount(tenant.getId(), currentYearMonth());
                    return new TenantPlatformSmsStatusDto.OptIn(
                            o.getPlatformProvider().getId(), o.getEnabled(), quota, used == null ? 0 : used);
                })
                .orElse(null);
        return new TenantPlatformSmsStatusDto(available, optInView);
    }

    private static Integer effectiveQuota(Integer override, Integer providerDefault) {
        return override != null ? override : providerDefault;
    }

    private static String currentYearMonth() {
        return YearMonth.now(ZoneOffset.UTC).toString(); // "YYYY-MM"
    }

    private Tenant requireTenant(Long tenantId) {
        return tenantRepository.findById(tenantId)
                .orElseThrow(() -> new EntityNotFoundException("Tenant " + tenantId + " not found"));
    }

    private User currentActor() {
        String tenantSlug = TenantContext.get();
        var auth = SecurityContextHolder.getContext().getAuthentication();
        if (tenantSlug == null || auth == null || !(auth.getPrincipal() instanceof String email)) return null;
        return userRepository.findByTenant_SlugAndEmailIgnoreCase(tenantSlug, email).orElse(null);
    }

    static PlatformSmsProviderDto toDto(PlatformTwilioProvider p) {
        return PlatformSmsProviderDto.builder()
                .id(p.getId())
                .name(p.getName())
                .accountSid(p.getAccountSid())
                // authToken intentionally omitted — write-only field
                .fromPhone(p.getFromPhone())
                .messagingServiceSid(p.getMessagingServiceSid())
                .defaultMonthlyQuota(p.getDefaultMonthlyQuota())
                .enabled(p.getEnabled())
                .authTokenSet(p.getAuthToken() != null && !p.getAuthToken().isBlank())
                .build();
    }

    private static String maskSid(String sid) {
        if (sid == null || sid.length() < 8) return "***";
        return sid.substring(0, 4) + "..." + sid.substring(sid.length() - 4);
    }

    private static void require(String v, String field) {
        if (v == null || v.isBlank()) throw new IllegalArgumentException(field + " is required");
    }

    private static String trimToNull(String s) {
        if (s == null) return null;
        String t = s.trim();
        return t.isEmpty() ? null : t;
    }
}
