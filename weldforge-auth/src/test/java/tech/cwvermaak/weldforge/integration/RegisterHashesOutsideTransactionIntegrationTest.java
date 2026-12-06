package tech.cwvermaak.weldforge.integration;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.UserRepository;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * WF-19 — registration must not hold a database connection while it hashes the
 * password. The whole method used to be one transaction, so the BCrypt hash ran
 * with a pooled connection pinned for its full ~hundreds of milliseconds, and
 * four concurrent sign-ups starved the pool (p95 12 s). This proves the
 * contract directly: when the password is hashed, no transaction is active, so
 * no connection is being held across the hash. Same guarantee login already
 * has (WF-17).
 *
 * <p>Spring Security 7 made {@link org.springframework.security.crypto.password.AbstractValidatingPasswordEncoder#encode}
 * (and {@code matches}) {@code final}, so Mockito can no longer spy them — a
 * {@code @MockitoSpyBean} stub of {@code encode} is a silent no-op and the
 * observed transaction state would stay null. Instead inject a recording
 * {@link PasswordEncoder} by composition (it delegates to a real bcrypt encoder
 * and implements the interface, so nothing is final), which captures whether a
 * transaction was active at the moment it hashed.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
@Import(RegisterHashesOutsideTransactionIntegrationTest.RecordingEncoderConfig.class)
@EnabledIfSystemProperty(named = "tests.integration", matches = "true")
@DisplayName("Registration hashes the password outside any transaction")
class RegisterHashesOutsideTransactionIntegrationTest {

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:18.1-alpine")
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
        registry.add("app.security.rate-limit.enabled", () -> "false");
    }

    private static final String PASSWORD = "correct horse battery staple";

    @Autowired MockMvc mvc;
    @Autowired TenantRepository tenants;
    @Autowired UserRepository users;
    @Autowired RecordingPasswordEncoder passwordEncoder;

    private Tenant tenant;
    private String tag;

    @BeforeEach
    void seed() {
        passwordEncoder.transactionActiveDuringEncode.set(null);
        tag = UUID.randomUUID().toString().substring(0, 8);
        tenant = tenants.saveAndFlush(Tenant.builder()
                .slug("reg-" + tag).name("reg-" + tag).displayName("reg-" + tag).build());
    }

    @Test
    @DisplayName("the BCrypt hash runs with no active transaction, and registration still works")
    void hashRunsWithoutActiveTransaction() throws Exception {
        String email = "signup-" + tag + "@test.example";
        mvc.perform(post("/api/auth/register")
                        .header("X-Tenant-Slug", tenant.getSlug())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"New Signup\",\"email\":\"" + email
                                 + "\",\"password\":\"" + PASSWORD + "\"}"))
                .andExpect(status().is2xxSuccessful());

        assertThat(passwordEncoder.transactionActiveDuringEncode.get())
                .as("the password hash must run, and must not run inside a transaction holding a connection")
                .isNotNull()
                .isFalse();
        assertThat(users.findByTenant_SlugAndEmailIgnoreCase(tenant.getSlug(), email)).isPresent();
    }

    @TestConfiguration
    static class RecordingEncoderConfig {
        @Bean
        @Primary
        RecordingPasswordEncoder recordingPasswordEncoder() {
            return new RecordingPasswordEncoder();
        }
    }

    /**
     * Delegates to a real bcrypt encoder (cost 12, as production) and records
     * whether an actual transaction was active when the hash ran. Implemented
     * by composition rather than by extending {@code BCryptPasswordEncoder},
     * whose {@code encode}/{@code matches} are {@code final} in Security 7.
     */
    static final class RecordingPasswordEncoder implements PasswordEncoder {
        final AtomicReference<Boolean> transactionActiveDuringEncode = new AtomicReference<>();
        private final PasswordEncoder delegate = new BCryptPasswordEncoder(12);

        @Override
        public String encode(CharSequence rawPassword) {
            transactionActiveDuringEncode.set(TransactionSynchronizationManager.isActualTransactionActive());
            return delegate.encode(rawPassword);
        }

        @Override
        public boolean matches(CharSequence rawPassword, String encodedPassword) {
            return delegate.matches(rawPassword, encodedPassword);
        }

        @Override
        public boolean upgradeEncoding(String encodedPassword) {
            return delegate.upgradeEncoding(encodedPassword);
        }
    }
}
