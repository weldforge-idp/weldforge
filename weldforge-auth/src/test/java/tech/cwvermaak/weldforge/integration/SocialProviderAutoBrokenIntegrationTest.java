package tech.cwvermaak.weldforge.integration;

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
import tech.cwvermaak.weldforge.model.SocialProviderType;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.TenantSocialProvider;
import tech.cwvermaak.weldforge.repository.AuditEventRepository;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.TenantSocialProviderRepository;
import tech.cwvermaak.weldforge.service.TenantService;
import tech.cwvermaak.weldforge.service.audit.AuditEventTypes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * WF-47 end-to-end at the service layer: a credential-failure signal marks the
 * provider broken, drops it from the public list, records exactly one audit
 * event, is idempotent against repeat failures, and is a quiet no-op for a
 * provider or tenant that is not there.
 */
@SpringBootTest
@Testcontainers
@EnabledIfSystemProperty(named = "tests.integration", matches = "true")
@DisplayName("Social provider auto-broken on login failure (WF-47)")
class SocialProviderAutoBrokenIntegrationTest {

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("weldforge_test").withUsername("test").withPassword("test");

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
    @Autowired private TenantSocialProviderRepository providerRepository;
    @Autowired private TenantRepository tenantRepository;
    @Autowired private AuditEventRepository auditEventRepository;

    private long autoBrokenEvents() {
        return auditEventRepository.findAll().stream()
                .filter(e -> AuditEventTypes.SOCIAL_PROVIDER_AUTO_BROKEN.equals(e.getEventType()))
                .count();
    }

    @Test
    @DisplayName("credential failure breaks the provider, drops it from the public list, audits once, is idempotent")
    void marksBroken_dropsFromList_idempotent() {
        Tenant tenant = tenantRepository.findBySlug("default").orElseThrow();
        TenantSocialProvider seeded = providerRepository.save(TenantSocialProvider.builder()
                .tenant(tenant).provider(SocialProviderType.GOOGLE)
                .clientId("client-id").clientSecret("client-secret")
                .scopes("openid email").enabled(true).broken(false)
                .build());

        // Present in the public list to begin with.
        assertThat(tenantService.listEnabledProvidersForSlug("default"))
                .anyMatch(p -> p.getProvider() == SocialProviderType.GOOGLE);

        tenantService.markSocialProviderBrokenFromLogin("default", SocialProviderType.GOOGLE, "invalid_client");

        TenantSocialProvider reloaded = providerRepository.findById(seeded.getId()).orElseThrow();
        assertThat(reloaded.getBroken()).isTrue();
        assertThat(reloaded.getLastVerifyError()).contains("invalid_client");
        // Dropped from the public sign-in list (broken providers are withheld).
        assertThat(tenantService.listEnabledProvidersForSlug("default"))
                .noneMatch(p -> p.getProvider() == SocialProviderType.GOOGLE);
        assertThat(autoBrokenEvents()).isEqualTo(1);

        // Idempotent: a second failure while already broken records nothing new.
        tenantService.markSocialProviderBrokenFromLogin("default", SocialProviderType.GOOGLE, "invalid_client");
        assertThat(autoBrokenEvents()).isEqualTo(1);

        // No-ops: a provider the tenant hasn't configured, and an unknown tenant.
        tenantService.markSocialProviderBrokenFromLogin("default", SocialProviderType.MICROSOFT, "invalid_client");
        tenantService.markSocialProviderBrokenFromLogin("no-such-tenant", SocialProviderType.GOOGLE, "invalid_client");
        assertThat(autoBrokenEvents()).isEqualTo(1);
    }
}
