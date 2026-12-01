package tech.cwvermaak.weldforge.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import tech.cwvermaak.weldforge.model.licensing.LicensePool;

import java.util.List;
import java.util.Optional;

public interface LicensePoolRepository extends JpaRepository<LicensePool, Long> {

    List<LicensePool> findByTenant_Id(Long tenantId);

    List<LicensePool> findByTenant_IdAndProductCode(Long tenantId, String productCode);

    Optional<LicensePool> findByIdAndTenant_Id(Long id, Long tenantId);
}
