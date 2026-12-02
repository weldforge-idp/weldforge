package tech.cwvermaak.weldforge.model.dto;

import java.util.List;

/**
 * What a tenant admin sees for platform SMS (WF-39 / P3): the platform accounts
 * on offer (name only — never the operator's secrets) and the tenant's own
 * opt-in, if any. {@code optIn} is null when the tenant has not opted in.
 */
public record TenantPlatformSmsStatusDto(
        List<Available> available,
        OptIn optIn) {

    /** A platform SMS account on offer. No secret fields by design. */
    public record Available(Long providerId, String name, boolean enabled) {}

    /** The tenant's opt-in state and its effective monthly cap + usage. */
    public record OptIn(
            Long platformProviderId,
            boolean enabled,
            Integer effectiveMonthlyQuota,
            int usedThisMonth) {}
}
