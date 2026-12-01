package tech.cwvermaak.weldforge.integration;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tech.cwvermaak.weldforge.model.AdminRole;
import tech.cwvermaak.weldforge.model.AuthProvider;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.User;
import tech.cwvermaak.weldforge.model.licensing.Product;
import tech.cwvermaak.weldforge.repository.ProductRepository;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.UserRepository;
import tech.cwvermaak.weldforge.service.JwtService;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** HTTP-layer test for the licensing admin API + the LICENSING_MANAGER guard (WF-62). */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
@EnabledIfSystemProperty(named = "tests.integration", matches = "true")
@DisplayName("Licensing admin API: LICENSING_MANAGER may manage seats; READ_ONLY is refused")
class LicensePoolAdminControllerIntegrationTest {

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

    @Autowired MockMvc mvc;
    @Autowired TenantRepository tenants;
    @Autowired UserRepository users;
    @Autowired ProductRepository products;
    @Autowired tech.cwvermaak.weldforge.repository.LicensePoolRepository pools;
    @Autowired JwtService jwtService;

    private Tenant homeTenant() {
        return tenants.findBySlug("default").orElseThrow();
    }

    private User user(AdminRole role) {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        return users.save(User.builder()
                .tenant(homeTenant())
                .username("lic-" + tag).email("lic-" + tag + "@test.example")
                .provider(AuthProvider.LOCAL).providerId("lic-" + tag)
                .active(true).superAdmin(false).adminRole(role).tokenVersion(0)
                .emailVerified(false).cellPhoneVerified(false)
                .build());
    }

    private String tokenFor(User u) {
        return jwtService.generateAccessToken(u.getEmail(), u.getTenant().getId(), u.getTenant().getSlug(),
                u.isSuperAdmin(), u.getTokenVersion(), null, null, u.getAdminRole().name(),
                "https://sso.weldforge.org/t/" + u.getTenant().getSlug(), List.of("pwd"), null);
    }

    private Product seedProduct() {
        return products.save(Product.builder()
                .productCode("uam-api-" + UUID.randomUUID()).name("API SKU").active(true).build());
    }

    @Test
    @DisplayName("a LICENSING_MANAGER can create a pool and assign a seat")
    void licensingManager_canBuyAndAssign() throws Exception {
        User manager = user(AdminRole.LICENSING_MANAGER);
        User assignee = user(AdminRole.NONE);
        Product product = seedProduct();
        String token = tokenFor(manager);

        mvc.perform(post("/api/admin/license-pools")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"productCode\":\"" + product.getProductCode() + "\",\"seats\":2}"))
                .andExpect(status().isOk());

        Long poolId = tenantPoolId(product.getProductCode());

        mvc.perform(post("/api/admin/license-pools/" + poolId + "/assignments")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"userId\":" + assignee.getId() + "}"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/admin/license-pools").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("a READ_ONLY admin is refused the licensing API")
    void readOnly_isForbidden() throws Exception {
        User readOnly = user(AdminRole.READ_ONLY);
        Product product = seedProduct();

        mvc.perform(post("/api/admin/license-pools")
                        .header("Authorization", "Bearer " + tokenFor(readOnly))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"productCode\":\"" + product.getProductCode() + "\",\"seats\":1}"))
                .andExpect(status().isForbidden());
    }

    private Long tenantPoolId(String productCode) {
        Long tid = tenants.findBySlug("default").orElseThrow().getId();
        return pools.findByTenant_IdAndProductCode(tid, productCode).get(0).getId();
    }
}
