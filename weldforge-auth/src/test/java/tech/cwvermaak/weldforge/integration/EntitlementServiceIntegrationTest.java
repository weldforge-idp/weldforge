package tech.cwvermaak.weldforge.integration;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.annotation.Transactional;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tech.cwvermaak.weldforge.model.AdminRole;
import tech.cwvermaak.weldforge.model.AuthProvider;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.User;
import tech.cwvermaak.weldforge.model.licensing.Entitlement;
import tech.cwvermaak.weldforge.model.licensing.LicensePool;
import tech.cwvermaak.weldforge.model.licensing.Product;
import tech.cwvermaak.weldforge.model.licensing.SeatAssignment;
import tech.cwvermaak.weldforge.repository.ProductRepository;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.UserRepository;
import tech.cwvermaak.weldforge.service.licensing.EntitlementService;
import tech.cwvermaak.weldforge.service.licensing.LicenseService;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Entitlement grant + resolve + claim shape, and that a revoked seat drops out (WF-60). */
@SpringBootTest
@Testcontainers
@EnabledIfSystemProperty(named = "tests.integration", matches = "true")
@DisplayName("Licensing: entitlement grant, resolve, revoke")
class EntitlementServiceIntegrationTest {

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

    @Autowired private LicenseService licenseService;
    @Autowired private EntitlementService entitlementService;
    @Autowired private ProductRepository productRepository;
    @Autowired private TenantRepository tenantRepository;
    @Autowired private UserRepository userRepository;

    private Tenant defaultTenant() {
        return tenantRepository.findBySlug("default").orElseThrow();
    }

    private Product seedProduct() {
        return productRepository.save(Product.builder()
                .productCode("uam-ent-" + UUID.randomUUID())
                .name("Entitlement SKU")
                .features(Map.of("maxProjects", 10, "sso", true))
                .active(true)
                .build());
    }

    private User seedUser(Tenant tenant) {
        String email = "ent-" + UUID.randomUUID() + "@lic.test";
        return userRepository.save(User.builder()
                .tenant(tenant).username(email).email(email).password(null)
                .provider(AuthProvider.LOCAL).providerId(email)
                .emailVerified(false).cellPhoneVerified(false).superAdmin(false)
                .adminRole(AdminRole.READ_ONLY).active(true).tokenVersion(0)
                .build());
    }

    @Test
    @Transactional
    @DisplayName("assigning a seat grants a resolvable entitlement with the product's features")
    void assign_grantsEntitlement() {
        Tenant tenant = defaultTenant();
        Product product = seedProduct();
        User user = seedUser(tenant);
        LicensePool pool = licenseService.buyOrTopUp(tenant.getId(), product.getProductCode(), 3, null, null, "test");

        SeatAssignment a = licenseService.assignSeat(tenant.getId(), pool.getId(), user.getId(), "test");

        List<Entitlement> ents = entitlementService.resolveForUser(tenant.getId(), user.getId(), null);
        assertThat(ents).hasSize(1);
        assertThat(ents.get(0).getProductCode()).isEqualTo(product.getProductCode());
        assertThat(ents.get(0).getFeatures()).containsEntry("maxProjects", 10);

        List<Map<String, Object>> claim = entitlementService.toClaim(ents);
        assertThat(claim).hasSize(1);
        assertThat(claim.get(0)).containsEntry("product", product.getProductCode());
        assertThat(claim.get(0)).containsKey("features");

        // Narrowing to a specific app still matches an unscoped (all-apps) entitlement.
        assertThat(entitlementService.resolveForUser(tenant.getId(), user.getId(), "some-app")).hasSize(1);

        licenseService.unassignSeat(tenant.getId(), a.getId(), "test");
        assertThat(entitlementService.resolveForUser(tenant.getId(), user.getId(), null)).isEmpty();
    }
}
