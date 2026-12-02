package tech.cwvermaak.weldforge.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import tech.cwvermaak.weldforge.model.dto.TenantPlatformSmsOptInRequest;
import tech.cwvermaak.weldforge.model.dto.TenantPlatformSmsStatusDto;
import tech.cwvermaak.weldforge.service.PlatformSmsService;

/**
 * Tenant-admin view of platform-wide SMS (WF-39 / P3). A tenant admin sees the
 * platform accounts on offer (names only) and opts in or out for its own
 * tenant. Secrets and other tenants' config are never exposed. Authorisation is
 * enforced in {@link PlatformSmsService} (requireAnyAdmin / requireTenantAdmin
 * + requireSameTenant); {@code /api/admin/**} is authenticated in SecurityConfig.
 */
@RestController
@RequestMapping("/api/admin/tenants")
@RequiredArgsConstructor
public class TenantPlatformSmsAdminController {

    private final PlatformSmsService platformSmsService;

    @GetMapping("/{id}/platform-sms")
    public ResponseEntity<TenantPlatformSmsStatusDto> status(@PathVariable Long id) {
        return ResponseEntity.ok(platformSmsService.status(id));
    }

    @PutMapping("/{id}/platform-sms")
    public ResponseEntity<TenantPlatformSmsStatusDto> setOptIn(
            @PathVariable Long id,
            @RequestBody TenantPlatformSmsOptInRequest request) {
        return ResponseEntity.ok(platformSmsService.setOptIn(id, request));
    }
}
