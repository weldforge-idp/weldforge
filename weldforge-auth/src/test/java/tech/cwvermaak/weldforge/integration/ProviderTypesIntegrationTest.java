package tech.cwvermaak.weldforge.integration;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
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
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.UserRepository;
import tech.cwvermaak.weldforge.service.JwtService;

import java.util.List;
import java.util.UUID;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * WF-37, through the real filter chain: the provider-type catalogue is
 * admin-gated, returns the social descriptors as data, and a bad {@code kind}
 * is a 400 rather than a silent empty list.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
@EnabledIfSystemProperty(named = "tests.integration", matches = "true")
@DisplayName("GET /api/admin/provider-types: descriptor catalogue")
class ProviderTypesIntegrationTest {

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("weldforge_test")
            .withUsername("test")
            .withPassword("test");

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url",      POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("app.crypto.secret", () -> "ci-only-crypto-secret-0123456789abcdef");
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "validate");
        registry.add("app.security.password.breach-check.enabled", () -> "false");
    }

    @Autowired MockMvc mvc;
    @Autowired TenantRepository tenants;
    @Autowired UserRepository users;
    @Autowired JwtService jwtService;

    private String adminToken() {
        Tenant home = tenants.findBySlug("default").orElseThrow();
        String tag = UUID.randomUUID().toString().substring(0, 8);
        User u = users.save(User.builder()
                .tenant(home)
                .username("admin-" + tag)
                .email("admin-" + tag + "@test.example")
                .provider(AuthProvider.LOCAL)
                .providerId("admin-" + tag)
                .active(true)
                .superAdmin(true)
                .adminRole(AdminRole.SUPER_ADMIN)
                .build());
        return jwtService.generateAccessToken(u.getEmail(), home.getId(), home.getSlug(),
                true, u.getTokenVersion(), null, null, AdminRole.SUPER_ADMIN.name(),
                "https://sso.weldforge.org/t/" + home.getSlug(), List.of("pwd"), null);
    }

    @Test
    @DisplayName("no token is a 401 — the catalogue sits behind the admin gate")
    void requires_authentication() throws Exception {
        mvc.perform(get("/api/admin/provider-types").param("kind", "social-sign-in"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("social-sign-in returns a descriptor per type, with the secret marked write-only")
    void returns_social_descriptors() throws Exception {
        mvc.perform(get("/api/admin/provider-types")
                        .param("kind", "social-sign-in")
                        .header("Authorization", "Bearer " + adminToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(7))
                .andExpect(jsonPath("$[?(@.type=='google')].kind").value(org.hamcrest.Matchers.hasItem("social-sign-in")))
                .andExpect(jsonPath("$[?(@.type=='google')].fields[?(@.key=='clientSecret')].secret")
                        .value(org.hamcrest.Matchers.hasItem(true)))
                .andExpect(jsonPath("$[?(@.type=='google')].fields[?(@.key=='requiredHd')].showWhen")
                        .value(org.hamcrest.Matchers.hasItem("type == google")));
    }

    @Test
    @DisplayName("no response anywhere carries a secret value — only field metadata")
    void never_leaks_a_secret_value() throws Exception {
        String body = mvc.perform(get("/api/admin/provider-types")
                        .header("Authorization", "Bearer " + adminToken()))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        // The catalogue is pure metadata: it describes that a clientSecret field
        // exists and is secret, but never a value. No value key should appear.
        org.assertj.core.api.Assertions.assertThat(body).doesNotContain("\"value\"");
    }

    @Test
    @DisplayName("an unknown kind is a 400, not an empty list")
    void unknown_kind_is_bad_request() throws Exception {
        mvc.perform(get("/api/admin/provider-types")
                        .param("kind", "carrier-pigeon")
                        .header("Authorization", "Bearer " + adminToken()))
                .andExpect(status().isBadRequest());
    }
}
