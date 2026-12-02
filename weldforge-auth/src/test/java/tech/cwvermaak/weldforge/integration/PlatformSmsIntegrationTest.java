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
import tech.cwvermaak.weldforge.model.PlatformTwilioProvider;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.TenantPlatformSmsOptIn;
import tech.cwvermaak.weldforge.repository.PlatformTwilioProviderRepository;
import tech.cwvermaak.weldforge.repository.TenantPlatformSmsOptInRepository;
import tech.cwvermaak.weldforge.repository.TenantPlatformSmsUsageRepository;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.service.PlatformSmsService;

import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Real-Postgres test for platform-scope SMS (WF-39 / P3): the migration applies,
 * the platform account's auth token is encrypted at rest, a tenant reaches the
 * platform account only through an enabled opt-in, and the monthly quota is an
 * atomic, race-free claim.
 */
@SpringBootTest
@Testcontainers
@EnabledIfSystemProperty(named = "tests.integration", matches = "true")
@DisplayName("Platform SMS (WF-39): scope resolution, encrypted secret, atomic quota")
class PlatformSmsIntegrationTest {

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

    @Autowired private PlatformSmsService platformSmsService;
    @Autowired private PlatformTwilioProviderRepository platformRepository;
    @Autowired private TenantPlatformSmsOptInRepository optInRepository;
    @Autowired private TenantPlatformSmsUsageRepository usageRepository;
    @Autowired private TenantRepository tenantRepository;

    private static final String YM = YearMonth.now(ZoneOffset.UTC).toString();

    private Long tenantId() {
        return tenantRepository.findBySlug("default").orElseThrow().getId();
    }

    private PlatformTwilioProvider seedProvider(Integer quota) {
        return platformRepository.save(PlatformTwilioProvider.builder()
                .name("Shared SMS")
                .accountSid("ACintegration")
                .authToken("platform-plaintext-secret")
                .fromPhone("+15550001")
                .defaultMonthlyQuota(quota)
                .enabled(true)
                .build());
    }

    private TenantPlatformSmsOptIn seedOptIn(PlatformTwilioProvider provider, boolean enabled) {
        Tenant tenant = tenantRepository.findBySlug("default").orElseThrow();
        return optInRepository.save(TenantPlatformSmsOptIn.builder()
                .tenant(tenant)
                .platformProvider(provider)
                .enabled(enabled)
                .build());
    }

    @AfterEach
    void cleanup() {
        optInRepository.findByTenant_Id(tenantId()).ifPresent(optInRepository::delete);
        usageRepository.findById(new tech.cwvermaak.weldforge.model.TenantPlatformSmsUsage.Key(tenantId(), YM))
                .ifPresent(usageRepository::delete);
        platformRepository.findAllByOrderByNameAsc().forEach(platformRepository::delete);
    }

    @Test
    @DisplayName("the platform auth token is ciphertext on disk, never plaintext")
    void authToken_encryptedAtRest() {
        Long id = seedProvider(null).getId();
        try (var conn = POSTGRES.createConnection("");
             var stmt = conn.prepareStatement("select auth_token_enc from platform_twilio_providers where id = ?")) {
            stmt.setLong(1, id);
            try (var rs = stmt.executeQuery()) {
                assertThat(rs.next()).isTrue();
                String onDisk = rs.getString(1);
                assertThat(onDisk).isNotBlank();
                assertThat(onDisk).doesNotContain("platform-plaintext-secret");
            }
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    @DisplayName("a tenant reaches the platform account only through an enabled opt-in")
    void resolve_respectsOptInState() {
        PlatformTwilioProvider provider = seedProvider(10);

        // No opt-in yet.
        assertThat(platformSmsService.resolvePlatform(tenantId())).isEmpty();

        // Enabled opt-in → resolvable, carrying the provider's default quota.
        seedOptIn(provider, true);
        Optional<PlatformSmsService.PlatformSmsSender> sender = platformSmsService.resolvePlatform(tenantId());
        assertThat(sender).isPresent();
        assertThat(sender.get().accountSid()).isEqualTo("ACintegration");
        assertThat(sender.get().authToken()).isEqualTo("platform-plaintext-secret"); // decrypted in memory
        assertThat(sender.get().effectiveMonthlyQuota()).isEqualTo(10);

        // Disabled opt-in → not resolvable.
        TenantPlatformSmsOptIn optIn = optInRepository.findByTenant_Id(tenantId()).orElseThrow();
        optIn.setEnabled(false);
        optInRepository.save(optIn);
        assertThat(platformSmsService.resolvePlatform(tenantId())).isEmpty();
    }

    @Test
    @DisplayName("the monthly quota is an atomic claim; release gives a slot back")
    void quota_atomicClaimAndRelease() {
        PlatformTwilioProvider provider = seedProvider(2);
        seedOptIn(provider, true);
        Long tid = tenantId();

        assertThat(platformSmsService.claimQuota(tid, 2)).isTrue();
        assertThat(platformSmsService.claimQuota(tid, 2)).isTrue();
        assertThat(platformSmsService.claimQuota(tid, 2)).isFalse();   // cap reached
        assertThat(usageRepository.currentCount(tid, YM)).isEqualTo(2);

        platformSmsService.releaseQuota(tid);
        assertThat(usageRepository.currentCount(tid, YM)).isEqualTo(1);
        assertThat(platformSmsService.claimQuota(tid, 2)).isTrue();    // slot freed
        assertThat(usageRepository.currentCount(tid, YM)).isEqualTo(2);
    }

    @Test
    @DisplayName("a null quota means no cap")
    void quota_nullIsUnlimited() {
        PlatformTwilioProvider provider = seedProvider(null);
        seedOptIn(provider, true);
        Long tid = tenantId();

        for (int i = 0; i < 25; i++) {
            assertThat(platformSmsService.claimQuota(tid, null)).isTrue();
        }
        assertThat(usageRepository.currentCount(tid, YM)).isEqualTo(25);
    }
}
