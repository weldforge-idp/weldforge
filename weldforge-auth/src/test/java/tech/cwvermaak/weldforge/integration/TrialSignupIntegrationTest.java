package tech.cwvermaak.weldforge.integration;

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
import tech.cwvermaak.weldforge.model.User;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.UserRepository;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Self-service trial sign-up: an anonymous call provisions a live tenant and its
 * first admin, with no payment, no API key and no operator — the path Maryke's
 * agent could not find because it did not exist.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
@EnabledIfSystemProperty(named = "tests.integration", matches = "true")
@DisplayName("POST /api/public/signup: self-service trial")
class TrialSignupIntegrationTest {

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("weldforge_test").withUsername("test").withPassword("test");

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url",      POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("app.crypto.secret", () -> "ci-only-crypto-secret-0123456789abcdef");
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "validate");
        registry.add("app.security.password.breach-check.enabled", () -> "false");
        // Several sign-ups from one test IP; the per-IP REGISTER bucket would
        // otherwise 429 the later calls. (app.security.*, not app.*)
        registry.add("app.security.rate-limit.enabled", () -> "false");
    }

    @Autowired MockMvc mvc;
    @Autowired TenantRepository tenants;
    @Autowired UserRepository users;

    private static String body(String slug, String email, boolean terms) {
        return "{\"organisation\":\"Acme Trial\",\"tenantSlug\":\"" + slug + "\","
                + "\"contactName\":\"Alice\",\"contactEmail\":\"" + email + "\","
                + "\"termsAccepted\":" + terms + "}";
    }

    @Test
    @DisplayName("a valid sign-up provisions a tenant and a TENANT_ADMIN with no password, no API key needed")
    void provisions_tenant_and_admin() throws Exception {
        String slug = "trial-" + UUID.randomUUID().toString().substring(0, 8);
        String email = slug + "@trial.example";

        mvc.perform(post("/api/public/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(slug, email, true)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantSlug").value(slug))
                .andExpect(jsonPath("$.adminEmail").value(email))
                .andExpect(jsonPath("$.signInUrl").exists())
                .andExpect(jsonPath("$.trialEndsAt").exists());

        var tenant = tenants.findBySlug(slug).orElseThrow();
        assertThat(tenant.getEnabled()).isTrue();

        User admin = users.findByTenantIdAndEmailIgnoreCase(tenant.getId(), email).orElseThrow();
        assertThat(admin.getAdminRole()).isEqualTo(AdminRole.TENANT_ADMIN);
        assertThat(admin.getPassword()).as("no password yet — set via the emailed link").isNull();
        assertThat(admin.isEmailVerified()).isFalse();
    }

    @Test
    @DisplayName("the slug cannot be re-used — a second trial for the same name is refused")
    void duplicate_slug_refused() throws Exception {
        String slug = "trial-" + UUID.randomUUID().toString().substring(0, 8);
        mvc.perform(post("/api/public/signup").contentType(MediaType.APPLICATION_JSON)
                        .content(body(slug, slug + "@a.example", true)))
                .andExpect(status().isOk());

        mvc.perform(post("/api/public/signup").contentType(MediaType.APPLICATION_JSON)
                        .content(body(slug, slug + "@b.example", true)))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("terms must be accepted")
    void terms_required() throws Exception {
        String slug = "trial-" + UUID.randomUUID().toString().substring(0, 8);
        mvc.perform(post("/api/public/signup").contentType(MediaType.APPLICATION_JSON)
                        .content(body(slug, slug + "@a.example", false)))
                .andExpect(status().isBadRequest());
        assertThat(tenants.findBySlug(slug)).isEmpty();
    }

    @Test
    @DisplayName("no x-app-authorization is needed — it is a public, anonymous endpoint")
    void no_api_key_needed() throws Exception {
        String slug = "trial-" + UUID.randomUUID().toString().substring(0, 8);
        // Deliberately send a bogus app-authorization to prove it is neither
        // required nor checked here.
        mvc.perform(post("/api/public/signup")
                        .header("x-app-authorization", "wf_live_bogus")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body(slug, slug + "@a.example", true)))
                .andExpect(status().isOk());
    }
}
