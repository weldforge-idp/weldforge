package tech.cwvermaak.weldforge.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import tech.cwvermaak.weldforge.model.PlatformTwilioProvider;

import java.util.List;

/** Operator-owned platform SMS accounts (WF-39 / P3). */
public interface PlatformTwilioProviderRepository extends JpaRepository<PlatformTwilioProvider, Long> {

    List<PlatformTwilioProvider> findAllByOrderByNameAsc();

    List<PlatformTwilioProvider> findByEnabledTrueOrderByNameAsc();
}
