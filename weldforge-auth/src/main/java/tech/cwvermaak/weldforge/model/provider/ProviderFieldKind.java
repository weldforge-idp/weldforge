package tech.cwvermaak.weldforge.model.provider;

import com.fasterxml.jackson.annotation.JsonValue;

/**
 * How the admin portal should render a {@link ProviderField}. The portal draws
 * every provider form from descriptors (WF-37), so this is the whole vocabulary
 * of input controls a provider type may ask for — a new type adds fields, never
 * screen code.
 */
public enum ProviderFieldKind {

    TEXT,
    SELECT,
    NUMBER,
    BOOLEAN,
    TEXTAREA,
    FILE;

    @JsonValue
    public String wire() {
        return name().toLowerCase();
    }
}
