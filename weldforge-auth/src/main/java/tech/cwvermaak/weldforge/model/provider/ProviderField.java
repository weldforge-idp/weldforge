package tech.cwvermaak.weldforge.model.provider;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;

/**
 * One input a provider type asks a tenant admin to fill in. The admin portal
 * renders the whole form from a {@link ProviderDescriptor}'s field list, so a
 * per-type special case (Microsoft's directory ids, Google's hosted domain)
 * becomes a field with {@link #showWhen} and {@link #help} rather than code on
 * the screen.
 *
 * <p>Immutable. Build one with {@link #text}, {@link #select}, {@link #bool}
 * (the common starting points) and refine it with the fluent {@code with*}
 * methods, each of which returns a new instance:
 *
 * <pre>{@code
 * ProviderField.text("clientSecret", "Client secret").markRequired().markSecret()
 * }</pre>
 *
 * @param key      the property key on the provider DTO (e.g. {@code clientId})
 * @param label    the human label shown beside the input
 * @param kind     which control to render
 * @param secret   write-only: never echoed on read, shown as a hint + Replace (WF-38)
 * @param required whether the form may be saved without it
 * @param pattern  an optional client-side validation regex, or null
 * @param options  the choices for a {@link ProviderFieldKind#SELECT}, else null
 * @param help     optional help text ("Where to find your client id"), or null
 * @param showWhen an optional guard expression evaluated against the other
 *                 field values, e.g. {@code "type == microsoft"}; null means
 *                 always shown
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ProviderField(
        String key,
        String label,
        ProviderFieldKind kind,
        boolean secret,
        boolean required,
        String pattern,
        List<String> options,
        String help,
        String showWhen) {

    public static ProviderField text(String key, String label) {
        return new ProviderField(key, label, ProviderFieldKind.TEXT, false, false, null, null, null, null);
    }

    public static ProviderField textarea(String key, String label) {
        return new ProviderField(key, label, ProviderFieldKind.TEXTAREA, false, false, null, null, null, null);
    }

    public static ProviderField bool(String key, String label) {
        return new ProviderField(key, label, ProviderFieldKind.BOOLEAN, false, false, null, null, null, null);
    }

    public static ProviderField select(String key, String label, List<String> options) {
        return new ProviderField(key, label, ProviderFieldKind.SELECT, false, false, null, List.copyOf(options), null, null);
    }

    public ProviderField markRequired() {
        return new ProviderField(key, label, kind, secret, true, pattern, options, help, showWhen);
    }

    public ProviderField markSecret() {
        return new ProviderField(key, label, kind, true, required, pattern, options, help, showWhen);
    }

    public ProviderField pattern(String regex) {
        return new ProviderField(key, label, kind, secret, required, regex, options, help, showWhen);
    }

    public ProviderField help(String text) {
        return new ProviderField(key, label, kind, secret, required, pattern, options, text, showWhen);
    }

    public ProviderField showWhen(String expr) {
        return new ProviderField(key, label, kind, secret, required, pattern, options, help, expr);
    }
}
