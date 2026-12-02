package tech.cwvermaak.weldforge.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Pins the admin-role capability matrix (WF-61). The LICENSING_MANAGER contract
 * is security-sensitive: it must manage licensing but reach nothing else.
 */
class AdminRoleTest {

    @Test
    @DisplayName("LICENSING_MANAGER manages licensing only — no general read or write")
    void licensingManager_isScopedToLicensing() {
        AdminRole r = AdminRole.LICENSING_MANAGER;
        assertThat(r.canManageLicensing()).isTrue();
        assertThat(r.canRead()).isFalse();
        assertThat(r.canWriteTenant()).isFalse();
    }

    @Test
    @DisplayName("TENANT_ADMIN and SUPER_ADMIN can also manage licensing")
    void broaderRoles_canManageLicensing() {
        assertThat(AdminRole.TENANT_ADMIN.canManageLicensing()).isTrue();
        assertThat(AdminRole.SUPER_ADMIN.canManageLicensing()).isTrue();
    }

    @Test
    @DisplayName("NONE and READ_ONLY cannot manage licensing")
    void nonLicensingRoles_cannotManageLicensing() {
        assertThat(AdminRole.NONE.canManageLicensing()).isFalse();
        assertThat(AdminRole.READ_ONLY.canManageLicensing()).isFalse();
    }

    @Test
    @DisplayName("read/write capabilities are unchanged for the existing roles")
    void existingRoles_unchanged() {
        assertThat(AdminRole.NONE.canRead()).isFalse();
        assertThat(AdminRole.READ_ONLY.canRead()).isTrue();
        assertThat(AdminRole.READ_ONLY.canWriteTenant()).isFalse();
        assertThat(AdminRole.TENANT_ADMIN.canWriteTenant()).isTrue();
        assertThat(AdminRole.SUPER_ADMIN.canWriteTenant()).isTrue();
    }
}
