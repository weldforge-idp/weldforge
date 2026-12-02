package tech.cwvermaak.weldforge.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import tech.cwvermaak.weldforge.model.TenantPlatformSmsOptIn;

import java.util.Optional;

/** Per-tenant opt-in to a platform SMS account (WF-39 / P3). */
public interface TenantPlatformSmsOptInRepository extends JpaRepository<TenantPlatformSmsOptIn, Long> {

    Optional<TenantPlatformSmsOptIn> findByTenant_Id(Long tenantId);

    Optional<TenantPlatformSmsOptIn> findByTenant_IdAndEnabledTrue(Long tenantId);

    long countByPlatformProvider_Id(Long platformProviderId);
}
