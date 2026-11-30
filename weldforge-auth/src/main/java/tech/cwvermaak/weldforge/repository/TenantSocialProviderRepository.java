package tech.cwvermaak.weldforge.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import tech.cwvermaak.weldforge.model.SocialProviderType;
import tech.cwvermaak.weldforge.model.TenantSocialProvider;

import java.util.List;
import java.util.Optional;

public interface TenantSocialProviderRepository
        extends JpaRepository<TenantSocialProvider, Long> {

    List<TenantSocialProvider> findByTenantId(Long tenantId);

    List<TenantSocialProvider> findByTenantIdAndEnabledTrue(Long tenantId);

    Optional<TenantSocialProvider> findByTenantIdAndProvider(Long tenantId, SocialProviderType provider);

    Optional<TenantSocialProvider> findByTenant_SlugAndProviderAndEnabledTrue(
            String tenantSlug, SocialProviderType provider);

    List<TenantSocialProvider> findByTenant_SlugAndEnabledTrue(String tenantSlug);

    /**
     * The providers a tenant actually offers on its public sign-in page: enabled
     * and not broken (WF-38). A broken provider is one whose credentials were
     * refused; offering it would fail the user at the provider instead.
     */
    List<TenantSocialProvider> findByTenantIdAndEnabledTrueAndBrokenFalse(Long tenantId);
}
