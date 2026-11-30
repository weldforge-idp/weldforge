package tech.cwvermaak.weldforge.model.provider;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;
import java.util.Map;

/**
 * A single provider <em>type</em> declaring itself in code: its kind, its fields,
 * its capabilities and how it is verified. The admin portal draws the entire
 * configuration form for a type from this descriptor (WF-37), so adding a type
 * — a generic OIDC social provider, a new CRM — is backend code only.
 *
 * <p>A descriptor describes the <em>form</em> the tenant fills in, not the baked
 * endpoint metadata. The authorization/token URLs for a social type still live in
 * {@code DatabaseClientRegistrationRepository}; a tenant supplies only its own
 * keys, exactly as before.
 *
 * @param kind         which provider family this type belongs to
 * @param type         the stable id within the kind (e.g. {@code google})
 * @param name         the display name (e.g. {@code Google})
 * @param summary      one line shown under the name in the chooser
 * @param docsUrl      where the tenant finds its credentials for this type, or null
 * @param capabilities kind-specific flags the portal keys behaviour off, e.g.
 *                     {@code assertsAmr}, {@code hostedDomain}; never null, may be empty
 * @param fields       the inputs, in display order; never null
 * @param verify       what Test-connection does for this type
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ProviderDescriptor(
        ProviderKind kind,
        String type,
        String name,
        String summary,
        String docsUrl,
        Map<String, Object> capabilities,
        List<ProviderField> fields,
        ProviderVerify verify) {

    public ProviderDescriptor {
        capabilities = capabilities == null ? Map.of() : Map.copyOf(capabilities);
        fields = fields == null ? List.of() : List.copyOf(fields);
    }

    /** True if {@code capabilities[name]} is the boolean {@code true}. */
    public boolean capable(String name) {
        return Boolean.TRUE.equals(capabilities.get(name));
    }
}
