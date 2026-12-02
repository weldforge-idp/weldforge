package tech.cwvermaak.weldforge.service.resilience;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

/**
 * A tenant has reached its monthly platform-SMS cap (WF-39 / P3). Distinct from
 * {@link ProviderUnavailableException}: the provider is healthy, the tenant's
 * budget for the month is simply spent, so the right answer is 429, not 503.
 */
@ResponseStatus(HttpStatus.TOO_MANY_REQUESTS)
public class PlatformSmsQuotaExceededException extends RuntimeException {
    public PlatformSmsQuotaExceededException(String message) {
        super(message);
    }
}
