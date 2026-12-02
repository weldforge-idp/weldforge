package tech.cwvermaak.weldforge.service.provider;

import org.springframework.stereotype.Component;
import tech.cwvermaak.weldforge.model.CrmProviderType;
import tech.cwvermaak.weldforge.model.LdapProviderType;
import tech.cwvermaak.weldforge.model.SocialProviderType;
import tech.cwvermaak.weldforge.model.provider.ProviderDescriptor;
import tech.cwvermaak.weldforge.model.provider.ProviderField;
import tech.cwvermaak.weldforge.model.provider.ProviderKind;
import tech.cwvermaak.weldforge.model.provider.ProviderVerify;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The code-side catalogue of provider types (WF-37). Every {@link ProviderDescriptor}
 * is built here once at startup; the admin portal reads it through
 * {@code GET /api/admin/provider-types} and draws each configuration form from it.
 *
 * <p>Adding a provider type is a change here and nowhere on the screen. This first
 * increment populates the <em>social sign-in</em> kind (the one with the most
 * per-type special cases, so the best exemplar); CRM, SMS, SAML and LDAP fold in
 * onto the same framework in later items of Sprint 9.
 *
 * <p>A descriptor describes the form, not the baked endpoints: the authorization
 * and token URLs still live in {@code DatabaseClientRegistrationRepository}, so a
 * tenant supplies only its own keys.
 */
@Component
public class ProviderDescriptorRegistry {

    private final List<ProviderDescriptor> descriptors;

    public ProviderDescriptorRegistry() {
        List<ProviderDescriptor> all = new ArrayList<>();
        for (SocialProviderType type : SocialProviderType.values()) {
            all.add(socialDescriptor(type));
        }
        all.add(smsTwilioDescriptor());
        for (CrmProviderType type : CrmProviderType.values()) {
            all.add(crmDescriptor(type));
        }
        all.add(samlDescriptor());
        for (LdapProviderType type : LdapProviderType.values()) {
            all.add(ldapDescriptor(type));
        }
        this.descriptors = List.copyOf(all);
    }

    /** Every descriptor, in registration order. */
    public List<ProviderDescriptor> all() {
        return descriptors;
    }

    /** The descriptors for one kind, in registration order. */
    public List<ProviderDescriptor> byKind(ProviderKind kind) {
        return descriptors.stream().filter(d -> d.kind() == kind).toList();
    }

    /** The descriptor for one type within a kind, if registered. */
    public Optional<ProviderDescriptor> find(ProviderKind kind, String type) {
        return descriptors.stream()
                .filter(d -> d.kind() == kind && d.type().equalsIgnoreCase(type))
                .findFirst();
    }

    // -- social sign-in -------------------------------------------------------

    private static ProviderDescriptor socialDescriptor(SocialProviderType type) {
        String id = type.name().toLowerCase();

        // Fields common to every social provider. Per-type extras are appended
        // below with showWhen guards, which is how Microsoft's directory ids and
        // Google's hosted domain stop being screen code.
        List<ProviderField> fields = new ArrayList<>(List.of(
                ProviderField.text("clientId", "Client ID").markRequired()
                        .help("The OAuth2 client identifier issued by " + displayName(type) + "."),
                ProviderField.text("clientSecret", "Client secret").markRequired().markSecret()
                        .help("Stored encrypted and never shown again. Use Replace to change it."),
                ProviderField.text("displayName", "Button label")
                        .help("Shown on the sign-in button. Defaults to the provider name."),
                ProviderField.text("scopes", "Scope overrides")
                        .help("Space- or comma-separated. Leave blank to use the provider's defaults."),
                ProviderField.bool("enabled", "Enabled")
                        .help("Offer this provider on the sign-in page."),
                ProviderField.text("assertedAmr", "Asserted authentication methods")
                        .help("Space-separated RFC 8176 methods asserted (not verified) for sessions from "
                                + "this provider: otp, sms, hwk, swk, mfa. Never pwd. The upstream returns no "
                                + "amr claim, so this is a trust decision about the provider, not an observation. "
                                + "Leave blank (the default) and sessions carry no amr — a relying party gating "
                                + "on a phishing-resistant factor will correctly refuse them.")));

        Map<String, Object> capabilities = new LinkedHashMap<>();
        capabilities.put("assertsAmr", true);

        if (type == SocialProviderType.GOOGLE) {
            capabilities.put("hostedDomain", true);
            fields.add(ProviderField.text("requiredHd", "Required hosted domain")
                    .showWhen("type == google")
                    .help("Google Workspace hd value(s) required of a sign-in. Two-factor is a property of a "
                            + "Google account, not of the provider, but it is enforceable for a Workspace domain "
                            + "where the user cannot switch it off — so asserting hwk or swk above requires a "
                            + "hosted domain here. Accounts with no hd (every personal Gmail) are then refused."));
        }
        if (type == SocialProviderType.MICROSOFT) {
            capabilities.put("directoryRestriction", true);
            fields.add(ProviderField.text("allowedTids", "Allowed directory IDs")
                    .showWhen("type == microsoft")
                    .help("Entra ID directory (tid) values this provider accepts, space-separated. "
                            + "Blank accepts any directory, as the multi-tenant /common endpoint does."));
        }

        return new ProviderDescriptor(
                ProviderKind.SOCIAL_SIGN_IN,
                id,
                displayName(type),
                summary(type),
                docsUrl(type),
                capabilities,
                fields,
                ProviderVerify.of("Fetches the provider's token endpoint and confirms the client id "
                        + "is accepted before the provider can be enabled."));
    }

    private static String displayName(SocialProviderType type) {
        return switch (type) {
            case GOOGLE -> "Google";
            case MICROSOFT -> "Microsoft";
            case GITHUB -> "GitHub";
            case FACEBOOK -> "Facebook";
            case APPLE -> "Apple";
            case LINKEDIN -> "LinkedIn";
            case TWITTER -> "Twitter / X";
            case HUAWEI -> "Huawei ID";
        };
    }

    private static String summary(SocialProviderType type) {
        return switch (type) {
            case GOOGLE -> "Sign in with a Google or Google Workspace account.";
            case MICROSOFT -> "Sign in with a Microsoft personal or Entra ID account.";
            case GITHUB -> "Sign in with a GitHub account.";
            case FACEBOOK -> "Sign in with a Facebook account.";
            case APPLE -> "Sign in with an Apple ID.";
            case LINKEDIN -> "Sign in with a LinkedIn account.";
            case TWITTER -> "Sign in with a Twitter / X account.";
            case HUAWEI -> "Sign in with a Huawei ID.";
        };
    }

    // -- SMS (Twilio) ---------------------------------------------------------
    // Each tenant configures its own account (decision 2026-11-30, WF-43); there
    // is no platform-wide SMS. These are the settings a tenant fills in.

    private static ProviderDescriptor smsTwilioDescriptor() {
        List<ProviderField> fields = List.of(
                ProviderField.text("accountSid", "Account SID").markRequired()
                        .help("Your own Twilio account SID. Each tenant uses its own account."),
                ProviderField.text("authToken", "Auth token").markRequired().markSecret()
                        .help("Stored encrypted and never shown again. Use Replace to change it."),
                ProviderField.text("fromPhone", "Sender number")
                        .help("E.164, e.g. +27600000000. Either this or a Messaging Service SID."),
                ProviderField.text("messagingServiceSid", "Messaging Service SID")
                        .help("Optional. Use instead of a single sender number."),
                ProviderField.bool("enabled", "Enabled"));
        return new ProviderDescriptor(ProviderKind.SMS, "twilio", "Twilio",
                "Send one-time codes by SMS through your own Twilio account.",
                "https://console.twilio.com/", Map.of(),
                fields, ProviderVerify.of("Reaches the Twilio API with the account SID and token."));
    }

    // -- CRM ------------------------------------------------------------------

    private static ProviderDescriptor crmDescriptor(CrmProviderType type) {
        List<ProviderField> fields = List.of(
                ProviderField.text("name", "Configuration name")
                        .help("A label for this CRM connection."),
                ProviderField.text("baseUrl", "Base URL")
                        .help("The instance or region URL, where the CRM needs one."),
                ProviderField.text("apiToken", "API token").markRequired().markSecret()
                        .help("Stored encrypted and never shown again. Use Replace to change it."),
                ProviderField.bool("dedupeEnabled", "Deduplicate by match keys")
                        .help("Update an existing record instead of creating a duplicate."),
                ProviderField.bool("enabled", "Enabled"));
        String name = switch (type) {
            case SALESFORCE -> "Salesforce";
            case HUBSPOT -> "HubSpot";
            case DYNAMICS -> "Microsoft Dynamics";
            case PIPEDRIVE -> "Pipedrive";
        };
        return new ProviderDescriptor(ProviderKind.CRM, type.name().toLowerCase(), name,
                "Push new users to " + name + ".", null,
                Map.of("upsert", true, "dedupeByEmail", true),
                fields, ProviderVerify.of("Reaches the CRM API with the configured token."));
    }

    // -- SAML upstream --------------------------------------------------------

    private static ProviderDescriptor samlDescriptor() {
        List<ProviderField> fields = List.of(
                ProviderField.text("providerKey", "Provider key").markRequired()
                        .help("Stable id within the tenant; part of the registration id."),
                ProviderField.text("displayName", "Display name"),
                ProviderField.text("idpEntityId", "IdP entity ID").markRequired(),
                ProviderField.text("idpSsoUrl", "IdP SSO URL").markRequired(),
                ProviderField.text("idpSloUrl", "IdP SLO URL"),
                ProviderField.select("ssoBinding", "SSO binding", List.of("POST", "REDIRECT")),
                ProviderField.textarea("idpSigningCertificate", "IdP signing certificate (PEM)")
                        .help("The IdP's public signing certificate. Leave blank on update to keep the existing one."),
                ProviderField.text("nameIdFormat", "NameID format"),
                ProviderField.text("emailAttribute", "Email attribute"),
                ProviderField.text("nameAttribute", "Name attribute"),
                ProviderField.bool("wantAssertionsSigned", "Require signed assertions"),
                ProviderField.bool("wantAuthnRequestSigned", "Sign AuthnRequests"),
                ProviderField.bool("enabled", "Enabled"));
        return new ProviderDescriptor(ProviderKind.SAML, "saml", "SAML 2.0 upstream",
                "Federate users from an enterprise SAML IdP (Okta, Entra ID, ADFS, Keycloak).",
                null, Map.of(),
                fields, ProviderVerify.UNSUPPORTED);
    }

    // -- LDAP -----------------------------------------------------------------

    private static ProviderDescriptor ldapDescriptor(LdapProviderType type) {
        List<ProviderField> fields = List.of(
                ProviderField.text("name", "Configuration name"),
                ProviderField.text("url", "LDAP URL").markRequired()
                        .help("ldaps://host:636"),
                ProviderField.text("bindDn", "Bind DN").markRequired(),
                ProviderField.text("bindPassword", "Bind password").markRequired().markSecret()
                        .help("Stored encrypted and never shown again. Use Replace to change it."),
                ProviderField.text("userBaseDn", "User base DN").markRequired(),
                ProviderField.text("userSearchFilter", "User search filter"),
                ProviderField.text("emailAttribute", "Email attribute"),
                ProviderField.text("nameAttribute", "Name attribute"),
                ProviderField.text("usernameAttribute", "Username attribute"),
                ProviderField.bool("startTls", "StartTLS"),
                new ProviderField("connectTimeoutMs", "Connect timeout (ms)",
                        tech.cwvermaak.weldforge.model.provider.ProviderFieldKind.NUMBER,
                        false, false, null, null, null, null),
                new ProviderField("readTimeoutMs", "Read timeout (ms)",
                        tech.cwvermaak.weldforge.model.provider.ProviderFieldKind.NUMBER,
                        false, false, null, null, null, null),
                ProviderField.bool("enabled", "Enabled"));
        String name = type == LdapProviderType.ACTIVE_DIRECTORY ? "Active Directory" : "LDAP";
        return new ProviderDescriptor(ProviderKind.LDAP, type.name().toLowerCase(), name,
                "Authenticate users against a " + name + " directory.", null, Map.of(),
                fields, ProviderVerify.of("Binds to the directory with the configured credentials."));
    }

    private static String docsUrl(SocialProviderType type) {
        return switch (type) {
            case GOOGLE -> "https://console.cloud.google.com/apis/credentials";
            case MICROSOFT -> "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade";
            case GITHUB -> "https://github.com/settings/developers";
            case FACEBOOK -> "https://developers.facebook.com/apps";
            case APPLE -> "https://developer.apple.com/account/resources/identifiers/list/serviceId";
            case LINKEDIN -> "https://www.linkedin.com/developers/apps";
            case TWITTER -> "https://developer.twitter.com/en/portal/dashboard";
            case HUAWEI -> "https://developer.huawei.com/consumer/en/console";
        };
    }
}
