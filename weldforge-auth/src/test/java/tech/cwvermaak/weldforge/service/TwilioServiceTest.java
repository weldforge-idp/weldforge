package tech.cwvermaak.weldforge.service;

import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import jakarta.persistence.EntityNotFoundException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tech.cwvermaak.weldforge.model.Tenant;
import tech.cwvermaak.weldforge.model.TenantTwilioProvider;
import tech.cwvermaak.weldforge.repository.TenantTwilioProviderRepository;
import tech.cwvermaak.weldforge.service.resilience.PlatformSmsQuotaExceededException;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

/**
 * Unit test for the WF-39 SMS sender resolution: the tenant's own enabled
 * config always wins; a platform account is consulted only when there is none;
 * and a spent monthly quota blocks a platform send before it is attempted.
 * The actual Twilio send (SDK glue) is out of scope here and covered by the
 * BDD/integration suites.
 */
class TwilioServiceTest {

    private final TenantTwilioProviderRepository repo = mock(TenantTwilioProviderRepository.class);
    private final PlatformSmsService platformSmsService = mock(PlatformSmsService.class);
    private final TwilioService service =
            new TwilioService(repo, platformSmsService, CircuitBreakerRegistry.ofDefaults());

    private Tenant tenant() {
        Tenant t = mock(Tenant.class);
        when(t.getId()).thenReturn(7L);
        lenient().when(t.getSlug()).thenReturn("acme");
        return t;
    }

    private PlatformSmsService.PlatformSmsSender platformSender(Integer quota) {
        return new PlatformSmsService.PlatformSmsSender(
                1L, "ACplatform", "platform-token", "+15550000", null, quota);
    }

    @Test
    @DisplayName("the tenant's own enabled config wins and the platform is never consulted")
    void ownConfigWins() {
        Tenant tenant = tenant();
        TenantTwilioProvider own = TenantTwilioProvider.builder()
                .accountSid("ACown").authToken("own-token").fromPhone("+15551111").enabled(true).build();
        when(repo.findByTenantIdAndEnabledTrue(7L)).thenReturn(Optional.of(own));

        Optional<TwilioService.SmsSource> src = service.resolveSmsSource(tenant);

        assertThat(src).isPresent();
        assertThat(src.get().platform()).isFalse();
        assertThat(src.get().accountSid()).isEqualTo("ACown");
        verifyNoInteractions(platformSmsService);
    }

    @Test
    @DisplayName("with no own config, an opted-in platform account is used, carrying its quota")
    void platformFallbackWhenNoOwn() {
        Tenant tenant = tenant();
        when(repo.findByTenantIdAndEnabledTrue(7L)).thenReturn(Optional.empty());
        when(platformSmsService.resolvePlatform(7L)).thenReturn(Optional.of(platformSender(5)));

        Optional<TwilioService.SmsSource> src = service.resolveSmsSource(tenant);

        assertThat(src).isPresent();
        assertThat(src.get().platform()).isTrue();
        assertThat(src.get().accountSid()).isEqualTo("ACplatform");
        assertThat(src.get().quota()).isEqualTo(5);
    }

    @Test
    @DisplayName("no own config and no opt-in resolves to nothing, and sendSms reports it as not-found")
    void noConfigAtAll() {
        Tenant tenant = tenant();
        when(repo.findByTenantIdAndEnabledTrue(7L)).thenReturn(Optional.empty());
        when(platformSmsService.resolvePlatform(7L)).thenReturn(Optional.empty());

        assertThat(service.resolveSmsSource(tenant)).isEmpty();

        assertThatThrownBy(() -> service.sendSms(tenant, "+15559999", "hi"))
                .isInstanceOf(EntityNotFoundException.class);
        verify(platformSmsService, never()).claimQuota(anyLong(), any());
    }

    @Test
    @DisplayName("a spent monthly quota blocks the platform send before it is attempted")
    void quotaExhaustedBlocksSend() {
        Tenant tenant = tenant();
        when(repo.findByTenantIdAndEnabledTrue(7L)).thenReturn(Optional.empty());
        when(platformSmsService.resolvePlatform(7L)).thenReturn(Optional.of(platformSender(2)));
        when(platformSmsService.claimQuota(7L, 2)).thenReturn(false);

        assertThatThrownBy(() -> service.sendSms(tenant, "+15559999", "hi"))
                .isInstanceOf(PlatformSmsQuotaExceededException.class);

        verify(platformSmsService).claimQuota(eq(7L), eq(2));
        verify(platformSmsService, never()).meterSent(any());
        verify(platformSmsService, never()).releaseQuota(anyLong());
    }
}
