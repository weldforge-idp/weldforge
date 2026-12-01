package tech.cwvermaak.weldforge.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tech.cwvermaak.weldforge.config.tenant.TenantContext;
import tech.cwvermaak.weldforge.model.User;
import tech.cwvermaak.weldforge.repository.UserRepository;
import tech.cwvermaak.weldforge.service.licensing.EntitlementService;

import java.util.List;
import java.util.Map;

/**
 * Entitlement introspection (WF-60): the authenticated caller's active
 * entitlements for the current tenant, shaped as the token claim. Shares the
 * {@code /api/auth} prefix with {@code /api/auth/me}, so it is reached with the
 * same bearer authentication; an anonymous request is 401.
 */
@RestController
@RequestMapping("/api/auth/entitlements")
@RequiredArgsConstructor
public class EntitlementController {

    private final EntitlementService entitlementService;
    private final UserRepository userRepository;

    @GetMapping
    public ResponseEntity<List<Map<String, Object>>> myEntitlements(
            @AuthenticationPrincipal String email,
            @RequestParam(name = "app", required = false) String appClientId) {
        if (email == null || email.isBlank() || "anonymousUser".equals(email)) {
            return ResponseEntity.status(401).build();
        }
        String tenantSlug = TenantContext.get();
        User user = userRepository.findByTenant_SlugAndEmailIgnoreCase(tenantSlug, email).orElse(null);
        if (user == null || user.getTenant() == null) {
            return ResponseEntity.status(401).build();
        }
        List<Map<String, Object>> claim = entitlementService.toClaim(
                entitlementService.resolveForUser(user.getTenant().getId(), user.getId(), appClientId));
        return ResponseEntity.ok(claim);
    }
}
