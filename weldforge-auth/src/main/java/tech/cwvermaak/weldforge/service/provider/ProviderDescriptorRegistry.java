package tech.cwvermaak.weldforge.service.provider;

import org.springframework.stereotype.Component;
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
        };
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
        };
    }
}
