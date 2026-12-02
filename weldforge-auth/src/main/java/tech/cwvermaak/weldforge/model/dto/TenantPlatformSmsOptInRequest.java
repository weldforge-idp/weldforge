package tech.cwvermaak.weldforge.model.dto;

/**
 * A tenant admin opting in to (or out of) a platform SMS account (WF-39 / P3).
 * The tenant chooses which platform account and whether it is enabled; it never
 * sets its own quota — cost stays operator-controlled (WF-43).
 */
public record TenantPlatformSmsOptInRequest(
        Long platformProviderId,
        boolean enabled) {}
