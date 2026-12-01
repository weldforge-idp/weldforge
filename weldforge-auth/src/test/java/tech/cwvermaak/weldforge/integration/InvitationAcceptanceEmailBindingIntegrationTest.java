package tech.cwvermaak.weldforge.integration;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.annotation.Transactional;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tech.cwvermaak.weldforge.config.tenant.TenantContext;
import tech.cwvermaak.weldforge.model.AuthProvider;
import tech.cwvermaak.weldforge.model.PasswordResetToken;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.User;
import tech.cwvermaak.weldforge.repository.PasswordResetTokenRepository;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.repository.UserRepository;
import tech.cwvermaak.weldforge.service.PasswordResetService;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * An invitation can only be accepted with the email it was sent to. The accept
 * path is the reset endpoint, and an invited user is one with no password yet,
 * so acceptance must present the invited address — a forwarded or leaked link is
 * not enough on its own. An ordinary reset (the account already has a password)
 * is unchanged.
 */
@SpringBootTest
@Testcontainers
@EnabledIfSystemProperty(named = "tests.integration", matches = "true")
@DisplayName("Invitation acceptance is bound to the email the invite was sent to")
class InvitationAcceptanceEmailBindingIntegrationTest {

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

    @BeforeAll
    static void dockerOrSkip() {
        assumeTrue(System.getProperty("tests.integration", "false").equals("true"),
                "Set -Dtests.integration=true to enable Postgres integration tests");
    }

    @Autowired private TenantRepository tenantRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private PasswordResetTokenRepository resetTokenRepository;
    @Autowired private PasswordResetService passwordResetService;
    @Autowired private PasswordEncoder passwordEncoder;

    @BeforeEach
    void setTenantContext() {
        Tenant tenant = tenantRepository.findBySlug("default").orElseThrow();
        TenantContext.set("default", tenant.getId(), true);
    }

    private User invitedUser(String email) {
        Tenant tenant = tenantRepository.findBySlug("default").orElseThrow();
        return userRepository.save(User.builder()
                .tenant(tenant).username(email).email(email)
                .password(null) // the invited / no-password-yet state
                .provider(AuthProvider.LOCAL).providerId(email)
                .emailVerified(false).active(true).build());
    }

    private String inviteToken(User user) {
        String raw = PasswordResetService.generateToken();
        passwordResetService.persistInviteToken(user, raw);
        return raw;
    }

    @Test
    @Transactional
    @DisplayName("acceptance with a DIFFERENT email is refused, and no password is set")
    void wrongEmail_refused() {
        User user = invitedUser("invitee@contoso.com");
        String raw = inviteToken(user);

        assertThatThrownBy(() -> passwordResetService.resetPassword(raw, "NewPassword1!", "attacker@evil.com"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("email address it was sent to");

        assertThat(userRepository.findById(user.getId()).orElseThrow().getPassword())
                .as("no password was set by a refused acceptance").isNull();
    }

    @Test
    @Transactional
    @DisplayName("acceptance with NO email is refused (a link alone is not enough)")
    void noEmail_refused() {
        User user = invitedUser("invitee2@contoso.com");
        String raw = inviteToken(user);

        assertThatThrownBy(() -> passwordResetService.resetPassword(raw, "NewPassword1!"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(userRepository.findById(user.getId()).orElseThrow().getPassword()).isNull();
    }

    @Test
    @Transactional
    @DisplayName("acceptance with the invited email succeeds, case-insensitively, and sets the password")
    void correctEmail_accepts() {
        User user = invitedUser("invitee3@contoso.com");
        String raw = inviteToken(user);

        passwordResetService.resetPassword(raw, "NewPassword1!", "  Invitee3@Contoso.com ");

        User reloaded = userRepository.findById(user.getId()).orElseThrow();
        assertThat(passwordEncoder.matches("NewPassword1!", reloaded.getPassword())).isTrue();
        assertThat(reloaded.isEmailVerified()).isTrue();
    }

    @Test
    @Transactional
    @DisplayName("an ordinary reset (account already has a password) still works without an email")
    void ordinaryReset_unaffected() {
        Tenant tenant = tenantRepository.findBySlug("default").orElseThrow();
        User user = userRepository.save(User.builder()
                .tenant(tenant).username("has-pw").email("has-pw@contoso.com")
                .password(passwordEncoder.encode("Original1!"))
                .provider(AuthProvider.LOCAL).providerId("has-pw").active(true).build());
        String raw = PasswordResetService.generateToken();
        resetTokenRepository.save(PasswordResetToken.builder()
                .tenant(tenant).user(user).email(user.getEmail())
                .tokenHash(PasswordResetService.sha256Hex(raw))
                .expiresAt(java.time.LocalDateTime.now().plusHours(1)).build());

        passwordResetService.resetPassword(raw, "NewPassword1!"); // no email, back-compat

        assertThat(passwordEncoder.matches("NewPassword1!",
                userRepository.findById(user.getId()).orElseThrow().getPassword())).isTrue();
    }
}
