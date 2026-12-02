package tech.cwvermaak.weldforge.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import tech.cwvermaak.weldforge.config.tenant.TenantAccessor;
import tech.cwvermaak.weldforge.model.dto.licensing.AssignSeatRequest;
import tech.cwvermaak.weldforge.model.dto.licensing.BuySeatsRequest;
import tech.cwvermaak.weldforge.model.dto.licensing.LicensePoolResponse;
import tech.cwvermaak.weldforge.model.dto.licensing.SeatAssignmentResponse;
import tech.cwvermaak.weldforge.service.licensing.LicenseService;

import java.util.List;

/**
 * Admin API for license pools and seat assignments (WF-62). Every endpoint is
 * gated by {@link TenantAccessor#requireLicensingManager()} and acts in the
 * caller's resolved tenant, so a LICENSING_MANAGER can manage seats but reaches
 * nothing else on the admin surface, and cannot touch another tenant's pools.
 */
@RestController
@RequestMapping("/api/admin/license-pools")
@RequiredArgsConstructor
public class LicensePoolAdminController {

    private final LicenseService licenseService;
    private final TenantAccessor tenantAccessor;

    @GetMapping
    public ResponseEntity<List<LicensePoolResponse>> listPools() {
        tenantAccessor.requireLicensingManager();
        Long tid = tenantAccessor.requireTenantId();
        return ResponseEntity.ok(licenseService.listPools(tid).stream()
                .map(LicensePoolResponse::from).toList());
    }

    @PostMapping
    public ResponseEntity<LicensePoolResponse> buy(@RequestBody BuySeatsRequest req,
                                                   @AuthenticationPrincipal String actor) {
        tenantAccessor.requireLicensingManager();
        Long tid = tenantAccessor.requireTenantId();
        return ResponseEntity.ok(LicensePoolResponse.from(licenseService.buyOrTopUp(
                tid, req.productCode(), req.seats(), req.validFrom(), req.validUntil(), actor)));
    }

    @GetMapping("/{poolId}/assignments")
    public ResponseEntity<List<SeatAssignmentResponse>> listAssignments(@PathVariable Long poolId) {
        tenantAccessor.requireLicensingManager();
        Long tid = tenantAccessor.requireTenantId();
        return ResponseEntity.ok(licenseService.listActiveAssignments(tid, poolId).stream()
                .map(SeatAssignmentResponse::from).toList());
    }

    @PostMapping("/{poolId}/assignments")
    public ResponseEntity<SeatAssignmentResponse> assign(@PathVariable Long poolId,
                                                         @RequestBody AssignSeatRequest req,
                                                         @AuthenticationPrincipal String actor) {
        tenantAccessor.requireLicensingManager();
        Long tid = tenantAccessor.requireTenantId();
        return ResponseEntity.ok(SeatAssignmentResponse.from(
                licenseService.assignSeat(tid, poolId, req.userId(), actor)));
    }

    @DeleteMapping("/{poolId}/assignments/{assignmentId}")
    public ResponseEntity<Void> unassign(@PathVariable Long poolId,
                                         @PathVariable Long assignmentId,
                                         @AuthenticationPrincipal String actor) {
        tenantAccessor.requireLicensingManager();
        Long tid = tenantAccessor.requireTenantId();
        licenseService.unassignSeat(tid, assignmentId, actor);
        return ResponseEntity.noContent().build();
    }
}
