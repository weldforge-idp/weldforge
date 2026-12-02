package tech.cwvermaak.weldforge.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import tech.cwvermaak.weldforge.model.TenantSignInRule;

import java.util.List;
import java.util.Optional;

public interface TenantSignInRuleRepository extends JpaRepository<TenantSignInRule, Long> {

    List<TenantSignInRule> findByTenantIdOrderByRankAscIdAsc(Long tenantId);

    List<TenantSignInRule> findByTenant_SlugAndEnabledTrueOrderByRankAscIdAsc(String slug);

    Optional<TenantSignInRule> findByTenantIdAndEmailDomain(Long tenantId, String emailDomain);
}
