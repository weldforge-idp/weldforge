package tech.cwvermaak.weldforge.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tech.cwvermaak.weldforge.model.provider.ProviderDescriptor;
import tech.cwvermaak.weldforge.model.provider.ProviderKind;
import tech.cwvermaak.weldforge.service.provider.ProviderDescriptorRegistry;

import java.util.List;

/**
 * Read-only catalogue of the provider types WeldForge supports and the fields
 * each one asks a tenant to fill in (WF-37). The admin portal draws every
 * provider configuration form from this, so adding a type is backend code only.
 *
 * <p>Pure metadata — the same for every tenant, no secret and no tenant data —
 * so it needs no tenant selector, only the {@code /api/admin/**} admin gate it
 * sits behind. An unknown {@code kind} is a 400 (via {@link ProviderKind#fromWire}),
 * not a silent empty list.
 */
@RestController
@RequestMapping("/api/admin/provider-types")
@RequiredArgsConstructor
public class ProviderTypeAdminController {

    private final ProviderDescriptorRegistry registry;

    @GetMapping
    public ResponseEntity<List<ProviderDescriptor>> list(
            @RequestParam(name = "kind", required = false) String kind) {
        if (kind == null || kind.isBlank()) {
            return ResponseEntity.ok(registry.all());
        }
        return ResponseEntity.ok(registry.byKind(ProviderKind.fromWire(kind)));
    }
}
