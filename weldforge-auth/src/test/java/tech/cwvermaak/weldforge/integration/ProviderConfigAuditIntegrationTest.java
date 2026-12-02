package tech.cwvermaak.weldforge.integration;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tech.cwvermaak.weldforge.config.tenant.TenantContext;
import tech.cwvermaak.weldforge.model.AdminRole;
import tech.cwvermaak.weldforge.model.AuditEvent;
import tech.cwvermaak.weldforge.model.LdapProviderType;
import tech.cwvermaak.weldforge.model.SocialProviderType;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.dto.*;
import tech.cwvermaak.weldforge.repository.AuditEventRepository;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.service.PlatformSmsService;
import tech.cwvermaak.weldforge.service.TenantService;
import tech.cwvermaak.weldforge.service.TenantTwilioService;
import tech.cwvermaak.weldforge.service.audit.AuditEventTypes;
import tech.cwvermaak.weldforge.service.ldap.TenantLdapService;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * P6 (WF-42): every provider-config change is written to the audit trail, and
 * no secret ever lands in it — only hints. Drives the real provider services
 * against Postgres with a super-admin context, then asserts (a) each mutation
 * produced an audit event (completeness, including the newly-audited LDAP
 * test-connection) and (b) not one audit metadata value contains any of the
 * secrets that were submitted (redaction). This is the acceptance in a test:
 * a tenant's full provider-config history, with no secret in it.
 */
@SpringBootTest
@Testcontainers
@EnabledIfSystemProperty(named = "tests.integration", matches = "true")
@DisplayName("Provider-config audit (WF-42): completeness + secret redaction")
class ProviderConfigAuditIntegrationTest {

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("weldforge_test")
            .withUsername("test")
            .withPassword("test");

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("app.crypto.secret", () -> "ci-only-crypto-secret-0123456789abcdef");
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "validate");
        registry.add("app.security.password.breach-check.enabled", () -> "false");
    }

    @BeforeAll
    static void dockerOrSkip() {
        assumeTrue(System.getProperty("tests.integration", "false").equals("true"),
                "Set -Dtests.integration=true to enable Postgres integration tests");
    }

    @Autowired private TenantService tenantService;
    @Autowired private TenantTwilioService tenantTwilioService;
    @Autowired private TenantLdapService tenantLdapService;
    @Autowired private PlatformSmsService platformSmsService;
    @Autowired private AuditEventRepository auditEventRepository;
    @Autowired private TenantRepository tenantRepository;

    // Distinctive secrets — long enough that a last-4 hint cannot contain them.
    private static final String SOCIAL_SECRET   = "clientSecretAAA-must-never-appear-1111";
    private static final String TWILIO_SECRET   = "twilioAuthTokenBBB-must-never-appear-2222";
    private static final String LDAP_SECRET     = "ldapBindPwCCC-must-never-appear-3333";
    private static final String PLATFORM_SECRET = "platformAuthTokenDDD-must-never-appear-4444";

    @AfterEach
    void clearContext() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("every provider-config action is audited and no secret is recorded")
    void auditsEveryChange_withNoSecret() {
        Tenant tenant = tenantRepository.findBySlug("default").orElseThrow();
        TenantContext.set(tenant.getSlug(), tenant.getId(), AdminRole.SUPER_ADMIN);

        // 1. Social provider (secret: clientSecret). Created disabled: a new
        // provider cannot be enabled until a test-connection passes (WF-38),
        // and the upsert is audited either way.
        tenantService.upsertProvider(tenant.getId(), SocialProviderDto.builder()
                .provider(SocialProviderType.GOOGLE)
                .clientId("client-abc")
                .clientSecret(SOCIAL_SECRET)
                .scopes("openid email profile")
                .enabled(false)
                .build());

        // 2. Twilio provider (secret: authToken)
        tenantTwilioService.upsert(tenant.getId(), TwilioProviderDto.builder()
                .accountSid("ACtestaccountsid")
                .authToken(TWILIO_SECRET)
                .fromPhone("+15550000")
                .enabled(true)
                .build());

        // 3. LDAP provider (secret: bindPassword) + test-connection (the P6 gap)
        LdapProviderDto ldap = tenantLdapService.create(tenant.getId(), LdapProviderDto.builder()
                .name("corp-ad")
                .providerType(LdapProviderType.LDAP)
                .url("ldap://127.0.0.1:1")          // refused fast; testConnection returns false
                .bindDn("cn=svc,dc=corp")
                .bindPassword(LDAP_SECRET)
                .userBaseDn("ou=users,dc=corp")
                .connectTimeoutMs(500)
                .readTimeoutMs(500)
                .enabled(true)
                .build());
        boolean ok = tenantLdapService.testConnection(tenant.getId(), ldap.getId());
        assertThat(ok).isFalse(); // no real LDAP — still audited

        // 4. Platform SMS account (secret: authToken) + tenant opt-in
        PlatformSmsProviderDto platform = platformSmsService.createPlatformProvider(
                PlatformSmsProviderDto.builder()
                        .name("Shared SMS")
                        .accountSid("ACplatformsid")
                        .authToken(PLATFORM_SECRET)
                        .fromPhone("+15551111")
                        .enabled(true)
                        .build());
        platformSmsService.setOptIn(tenant.getId(),
                new TenantPlatformSmsOptInRequest(platform.getId(), true));

        List<AuditEvent> events = auditEventRepository.findAll();

        // (a) Completeness — each provider-config action left its event.
        Set<String> types = events.stream().map(AuditEvent::getEventType).collect(Collectors.toSet());
        assertThat(types).contains(
                AuditEventTypes.SOCIAL_PROVIDER_UPSERT,
                AuditEventTypes.TWILIO_PROVIDER_UPSERT,
                AuditEventTypes.LDAP_PROVIDER_UPSERT,
                AuditEventTypes.LDAP_PROVIDER_VERIFY,
                AuditEventTypes.PLATFORM_SMS_PROVIDER_UPSERT,
                AuditEventTypes.TENANT_PLATFORM_SMS_OPTIN);

        // (b) Redaction — no secret appears anywhere in any audit metadata.
        List<String> secrets = List.of(SOCIAL_SECRET, TWILIO_SECRET, LDAP_SECRET, PLATFORM_SECRET);
        for (AuditEvent e : events) {
            if (e.getMetadata() == null) continue;
            for (Object value : e.getMetadata().values()) {
                String s = String.valueOf(value);
                for (String secret : secrets) {
                    assertThat(s)
                            .as("audit event %s metadata must not leak a secret", e.getEventType())
                            .doesNotContain(secret);
                }
            }
        }
    }
}
