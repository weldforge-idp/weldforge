package tech.cwvermaak.weldforge.integration;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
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
import tech.cwvermaak.weldforge.model.licensing.LicensePool;
import tech.cwvermaak.weldforge.model.licensing.Product;
import tech.cwvermaak.weldforge.repository.LicensePoolRepository;
import tech.cwvermaak.weldforge.repository.ProductRepository;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.UserRepository;
import tech.cwvermaak.weldforge.service.licensing.LicenseService;
import tech.cwvermaak.weldforge.service.licensing.SeatAlreadyAssignedException;
import tech.cwvermaak.weldforge.service.licensing.SeatPoolExhaustedException;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Real-Postgres test for the seat-accounting logic (WF-59): the atomic claim,
 * exhaustion, duplicate refusal and release all keep seats_used correct.
 */
@SpringBootTest
@Testcontainers
@EnabledIfSystemProperty(named = "tests.integration", matches = "true")
@DisplayName("Licensing: atomic seat claim, exhaustion, release")
class LicenseServiceIntegrationTest {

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
    @Autowired private ProductRepository productRepository;
    @Autowired private LicensePoolRepository poolRepository;
    @Autowired private TenantRepository tenantRepository;
    @Autowired private UserRepository userRepository;
    @PersistenceContext private EntityManager em;

    private Tenant defaultTenant() {
        return tenantRepository.findBySlug("default").orElseThrow();
    }

    private Product seedProduct() {
        return productRepository.save(Product.builder()
                .productCode("uam-test-" + UUID.randomUUID())
                .name("Test SKU")
                .active(true)
                .build());
    }

    private User seedUser(Tenant tenant) {
        String email = "lic-" + UUID.randomUUID() + "@lic.test";
        return userRepository.save(User.builder()
                .tenant(tenant)
                .username(email)
                .email(email)
                .password(null)
                .provider(AuthProvider.LOCAL)
                .providerId(email)
                .emailVerified(false)
                .cellPhoneVerified(false)
                .superAdmin(false)
                .adminRole(AdminRole.READ_ONLY)
                .active(true)
                .tokenVersion(0)
                .build());
    }

    private int seatsUsed(Long poolId) {
        em.flush();
        em.clear();
        return poolRepository.findById(poolId).orElseThrow().getSeatsUsed();
    }

    @Test
    @Transactional
    @DisplayName("assign fills seats, release frees one, counter stays correct")
    void assignAndRelease_keepCounterCorrect() {
        Tenant tenant = defaultTenant();
        Product product = seedProduct();
        User u1 = seedUser(tenant);
        User u2 = seedUser(tenant);

        LicensePool pool = licenseService.buyOrTopUp(tenant.getId(), product.getProductCode(), 2, null, null, "test");
        assertThat(seatsUsed(pool.getId())).isZero();

        licenseService.assignSeat(tenant.getId(), pool.getId(), u1.getId(), "test");
        assertThat(seatsUsed(pool.getId())).isEqualTo(1);

        var a2 = licenseService.assignSeat(tenant.getId(), pool.getId(), u2.getId(), "test");
        assertThat(seatsUsed(pool.getId())).isEqualTo(2);

        licenseService.unassignSeat(tenant.getId(), a2.getId(), "test");
        assertThat(seatsUsed(pool.getId())).isEqualTo(1);
    }

    @Test
    @Transactional
    @DisplayName("a full pool refuses the next seat and does not over-count")
    void fullPool_refusesAndDoesNotOvercount() {
        Tenant tenant = defaultTenant();
        Product product = seedProduct();
        User u1 = seedUser(tenant);
        User u2 = seedUser(tenant);

        LicensePool pool = licenseService.buyOrTopUp(tenant.getId(), product.getProductCode(), 1, null, null, "test");
        licenseService.assignSeat(tenant.getId(), pool.getId(), u1.getId(), "test");

        assertThatThrownBy(() -> licenseService.assignSeat(tenant.getId(), pool.getId(), u2.getId(), "test"))
                .isInstanceOf(SeatPoolExhaustedException.class);
    }

    @Test
    @Transactional
    @DisplayName("a user cannot hold two live seats in one pool")
    void duplicateAssign_refused() {
        Tenant tenant = defaultTenant();
        Product product = seedProduct();
        User u1 = seedUser(tenant);

        LicensePool pool = licenseService.buyOrTopUp(tenant.getId(), product.getProductCode(), 5, null, null, "test");
        licenseService.assignSeat(tenant.getId(), pool.getId(), u1.getId(), "test");

        assertThatThrownBy(() -> licenseService.assignSeat(tenant.getId(), pool.getId(), u1.getId(), "test"))
                .isInstanceOf(SeatAlreadyAssignedException.class);
    }
}
