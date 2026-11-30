package tech.cwvermaak.weldforge.model.provider;

import com.fasterxml.jackson.annotation.JsonValue;

/**
 * The kinds of per-tenant provider WeldForge configures. One descriptor-driven
 * framework (WF-36) replaces five independently-built configuration surfaces;
 * the kind is how a {@link ProviderDescriptor} says which of those it belongs to.
 *
 * <p>The {@link #wire()} spelling is the stable, kebab-case id that travels on
 * the wire ({@code GET /api/admin/provider-types?kind=social-sign-in}) and in
 * the portal. The enum name is never serialised, so renaming a constant here
 * does not break a client.
 */
public enum ProviderKind {

    SOCIAL_SIGN_IN("social-sign-in"),
    SAML("saml"),
    LDAP("ldap"),
    CRM("crm"),
    SMS("sms");

    private final String wire;

    ProviderKind(String wire) {
        this.wire = wire;
    }

    @JsonValue
    public String wire() {
        return wire;
    }

    /**
     * Resolve a wire spelling back to a kind.
     *
     * @throws IllegalArgumentException if no kind uses that spelling — the
     *     admin endpoint maps this to a 400 rather than silently returning an
     *     empty list, so a typo in {@code ?kind=} is a visible error.
     */
    public static ProviderKind fromWire(String value) {
        if (value != null) {
            for (ProviderKind k : values()) {
                if (k.wire.equalsIgnoreCase(value)) return k;
            }
        }
        throw new IllegalArgumentException("Unknown provider kind: " + value);
    }
}
