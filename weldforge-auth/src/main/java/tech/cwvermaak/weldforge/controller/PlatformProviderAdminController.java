package tech.cwvermaak.weldforge.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import tech.cwvermaak.weldforge.model.dto.PlatformSmsProviderDto;
import tech.cwvermaak.weldforge.service.PlatformSmsService;

import java.util.List;

/**
 * Operator (super-admin) management of platform-wide provider accounts
 * (WF-39 / P3) — WeldForge's own Twilio for shared SMS. These accounts are
 * offered to any tenant that opts in, so they are operator-scoped, not
 * tenant-scoped. Authorisation (requireSuperAdmin) is enforced in
 * {@link PlatformSmsService}; auth-token fields are write-only.
 */
@RestController
@RequestMapping("/api/admin/platform-providers/sms")
@RequiredArgsConstructor
public class PlatformProviderAdminController {

    private final PlatformSmsService platformSmsService;

    @GetMapping
    public ResponseEntity<List<PlatformSmsProviderDto>> list() {
        return ResponseEntity.ok(platformSmsService.listPlatformProviders());
    }

    @PostMapping
    public ResponseEntity<PlatformSmsProviderDto> create(@RequestBody PlatformSmsProviderDto dto) {
        return ResponseEntity.ok(platformSmsService.createPlatformProvider(dto));
    }

    @PutMapping("/{providerId}")
    public ResponseEntity<PlatformSmsProviderDto> update(
            @PathVariable Long providerId,
            @RequestBody PlatformSmsProviderDto dto) {
        return ResponseEntity.ok(platformSmsService.updatePlatformProvider(providerId, dto));
    }

    @DeleteMapping("/{providerId}")
    public ResponseEntity<Void> delete(@PathVariable Long providerId) {
        platformSmsService.deletePlatformProvider(providerId);
        return ResponseEntity.noContent().build();
    }
}
