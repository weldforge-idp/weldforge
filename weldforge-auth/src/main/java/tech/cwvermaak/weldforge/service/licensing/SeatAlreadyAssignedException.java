package tech.cwvermaak.weldforge.service.licensing;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

/** The user already holds a live seat in this pool. */
@ResponseStatus(HttpStatus.CONFLICT)
public class SeatAlreadyAssignedException extends RuntimeException {
    public SeatAlreadyAssignedException(Long poolId, Long userId) {
        super("user " + userId + " already holds a live seat in pool " + poolId);
    }
}
