package tech.cwvermaak.weldforge.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import tech.cwvermaak.weldforge.model.licensing.Entitlement;

import java.util.List;

public interface EntitlementRepository extends JpaRepository<Entitlement, Long> {

    List<Entitlement> findByAssignment_Id(Long assignmentId);

    /** Live entitlements for a tenant: those whose seat assignment is not revoked. */
    List<Entitlement> findByTenant_IdAndAssignment_RevokedAtIsNull(Long tenantId);
}
