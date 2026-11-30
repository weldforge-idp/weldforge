package tech.cwvermaak.weldforge.model.provider;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * Describes what "Test connection" does for a provider type. In WF-37 this is
 * metadata only — it tells the portal whether to offer a Test-connection button
 * and what it will check. WF-38 wires the button to a real verify step and gates
 * enabling a provider on it passing.
 *
 * @param supported whether this type can be verified before use at all
 * @param summary   one line describing the check (e.g. "Fetches the provider's
 *                  OpenID discovery document and confirms the token endpoint")
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ProviderVerify(boolean supported, String summary) {

    public static final ProviderVerify UNSUPPORTED = new ProviderVerify(false, null);

    public static ProviderVerify of(String summary) {
        return new ProviderVerify(true, summary);
    }
}
