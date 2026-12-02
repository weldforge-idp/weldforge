package tech.cwvermaak.weldforge.service.licensing;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

/** No free seat in the pool (seats_used == seats_total, or the pool is not active). */
@ResponseStatus(HttpStatus.CONFLICT)
public class SeatPoolExhaustedException extends RuntimeException {
    public SeatPoolExhaustedException(Long poolId) {
        super("license pool " + poolId + " has no free seat");
    }
}
