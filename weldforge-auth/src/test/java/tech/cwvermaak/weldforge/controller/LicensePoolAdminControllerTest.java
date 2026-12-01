package tech.cwvermaak.weldforge.controller;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.access.AccessDeniedException;
import tech.cwvermaak.weldforge.config.tenant.TenantAccessor;
import tech.cwvermaak.weldforge.model.dto.licensing.BuySeatsRequest;
import tech.cwvermaak.weldforge.model.licensing.LicensePool;
import tech.cwvermaak.weldforge.service.licensing.LicenseService;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit test for the licensing admin controller's contract (WF-62): every
 * endpoint must gate on {@link TenantAccessor#requireLicensingManager()} and
 * act in the resolved tenant, and a guard denial must propagate (Spring maps it
 * to 403) without touching the service. The guard's role matrix is covered by
 * AdminRoleTest and the service logic by the WF-59/WF-60 integration tests;
 * HTTP-layer e2e (JWT + tenant host) is a follow-up to run once the stack is
 * merged and runnable locally.
 */
class LicensePoolAdminControllerTest {

    private final LicenseService licenseService = mock(LicenseService.class);
    private final TenantAccessor tenantAccessor = mock(TenantAccessor.class);
    private final LicensePoolAdminController controller =
            new LicensePoolAdminController(licenseService, tenantAccessor);

    @Test
    @DisplayName("buy checks the licensing-manager guard and delegates in the resolved tenant")
    void buy_guardsThenDelegates() {
        when(tenantAccessor.requireTenantId()).thenReturn(7L);
        LicensePool pool = LicensePool.builder()
                .id(100L).productCode("uam-standard").seatsTotal(5).seatsUsed(0)
                .status(LicensePool.STATUS_ACTIVE).build();
        when(licenseService.buyOrTopUp(eq(7L), eq("uam-standard"), eq(5), any(), any(), eq("mgr@test")))
                .thenReturn(pool);

        var response = controller.buy(new BuySeatsRequest("uam-standard", 5, null, null), "mgr@test");

        verify(tenantAccessor).requireLicensingManager();
        verify(licenseService).buyOrTopUp(7L, "uam-standard", 5, null, null, "mgr@test");
        assertThat(response.getStatusCode().value()).isEqualTo(200);
        assertThat(response.getBody()).isNotNull();
        assertThat(response.getBody().id()).isEqualTo(100L);
        assertThat(response.getBody().seatsTotal()).isEqualTo(5);
    }

    @Test
    @DisplayName("a guard denial propagates and the service is never called")
    void guardDenial_propagatesAndSkipsService() {
        doThrow(new AccessDeniedException("not a licensing manager"))
                .when(tenantAccessor).requireLicensingManager();

        assertThatThrownBy(() -> controller.listPools())
                .isInstanceOf(AccessDeniedException.class);

        verifyNoInteractions(licenseService);
    }
}
