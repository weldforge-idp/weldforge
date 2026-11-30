package tech.cwvermaak.weldforge.model;

/**
 * What a sign-in routing rule (WF-40, home-realm discovery) points at: a SAML
 * upstream (by its providerKey) or a social provider (by its type). The target
 * is named, not linked, so the login page resolves it against the providers it
 * already fetched publicly.
 */
public enum SignInTargetKind {
    SAML,
    SOCIAL
}
