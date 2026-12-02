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
import tech.cwvermaak.weldforge.config.tenant.TenantContext;
import tech.cwvermaak.weldforge.model.AdminRole;
import tech.cwvermaak.weldforge.model.AuditEvent;
import tech.cwvermaak.weldforge.model.CrmProviderType;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.TenantSamlProvider;
import tech.cwvermaak.weldforge.model.dto.CrmProviderDto;
import tech.cwvermaak.weldforge.model.dto.SamlProviderDto;
import tech.cwvermaak.weldforge.repository.AuditEventRepository;
import tech.cwvermaak.weldforge.repository.TenantRepository;
import tech.cwvermaak.weldforge.service.TenantSamlService;
import tech.cwvermaak.weldforge.service.audit.AuditEventTypes;
import tech.cwvermaak.weldforge.service.crm.TenantCrmService;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * WF-49 (P6 completeness for the remaining kinds): extends the WF-42 proof to
 * CRM and SAML. Every CRM and SAML provider-config mutation is written to the
 * audit trail (create/update/delete), and no secret — the CRM API token — ever
 * appears in audit metadata. (CRM create/update/delete and SAML upsert/delete
 * were already audited in code; this verifies the whole provider-config history
 * is complete and secret-free for these kinds too.)
 */
@SpringBootTest
@Testcontainers
@EnabledIfSystemProperty(named = "tests.integration", matches = "true")
@DisplayName("Provider-config audit (WF-49): CRM + SAML completeness + redaction")
class ProviderConfigAuditCrmSamlIntegrationTest {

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

    @Autowired private TenantCrmService crmService;
    @Autowired private TenantSamlService samlService;
    @Autowired private TenantRepository tenantRepository;
    @Autowired private AuditEventRepository auditEventRepository;

    private static final String CRM_SECRET = "crmApiTokenMustNeverAppear-9999";

    @AfterEach
    void clearContext() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("CRM and SAML create/update/delete are all audited, with no secret recorded")
    void crmAndSaml_fullyAudited_noSecret() {
        Tenant tenant = tenantRepository.findBySlug("default").orElseThrow();
        TenantContext.set(tenant.getSlug(), tenant.getId(), AdminRole.SUPER_ADMIN);

        // CRM: create (with a secret API token), update, delete.
        CrmProviderDto crm = crmService.create(tenant.getId(), CrmProviderDto.builder()
                .name("Sales CRM")
                .providerType(CrmProviderType.SALESFORCE)
                .baseUrl("https://crm.example.test")
                .apiToken(CRM_SECRET)
                .fieldMappings(List.of(Map.of("source", "email", "target", "Email")))
                .matchKeys(List.of("Email"))
                .enabled(true)
                .build());
        crmService.update(tenant.getId(), crm.getId(), CrmProviderDto.builder()
                .name("Sales CRM (prod)")
                .providerType(CrmProviderType.SALESFORCE)
                .baseUrl("https://crm.example.test")
                .enabled(true)
                .build());
        crmService.delete(tenant.getId(), crm.getId());

        // SAML: upsert then delete.
        samlService.upsert(tenant.getId(), SamlProviderDto.builder()
                .providerKey("corp")
                .displayName("Corp IdP")
                .idpEntityId("https://idp.example.test/entity")
                .idpSsoUrl("https://idp.example.test/sso")
                .idpSigningCertificate("MIICfakecertificatecontentforthetest==")
                .enabled(true)
                .build());
        samlService.delete(tenant.getId(), "corp");

        List<AuditEvent> events = auditEventRepository.findAll();

        // Completeness: every CRM and SAML mutation left its audit event.
        Set<String> types = events.stream().map(AuditEvent::getEventType).collect(Collectors.toSet());
        assertThat(types).contains(
                AuditEventTypes.CRM_PROVIDER_UPSERT,
                AuditEventTypes.CRM_PROVIDER_DELETE,
                AuditEventTypes.SAML_PROVIDER_UPSERT,
                AuditEventTypes.SAML_PROVIDER_DELETE);

        // Redaction: the CRM API token never appears in any audit metadata.
        for (AuditEvent e : events) {
            if (e.getMetadata() == null) continue;
            for (Object value : e.getMetadata().values()) {
                assertThat(String.valueOf(value))
                        .as("audit event %s must not leak the CRM API token", e.getEventType())
                        .doesNotContain(CRM_SECRET);
            }
        }
    }
}
