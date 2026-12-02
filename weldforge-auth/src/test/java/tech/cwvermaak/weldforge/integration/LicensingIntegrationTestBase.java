package tech.cwvermaak.weldforge.integration;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Shared singleton Postgres for the licensing integration tests (WF-62 fix).
 *
 * <p>A {@code @Container} per test class started one Postgres per class, and on
 * the CI runner the combined count exhausted DB connections (HikariPool
 * connection-refused across many ports). This base starts ONE container, once,
 * in a static initialiser (reaped by Ryuk at JVM exit — deliberately NOT
 * {@code @Container}, which ties the lifecycle to each class), and every
 * licensing integration test shares it. Because the datasource URL is then
 * identical across classes, Spring can also reuse one context for the
 * same-config classes.
 */
@EnabledIfSystemProperty(named = "tests.integration", matches = "true")
abstract class LicensingIntegrationTestBase {

    static final PostgreSQLContainer<?> POSTGRES =
            new PostgreSQLContainer<>("postgres:16-alpine")
                    .withDatabaseName("weldforge_test")
                    .withUsername("test")
                    .withPassword("test");

    static {
        // Only pay for the container when the integration tests are enabled.
        // When they are not, the classes are disabled and nothing reads the URL.
        if (System.getProperty("tests.integration", "false").equals("true")) {
            POSTGRES.start();
        }
    }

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
}
