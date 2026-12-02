package tech.cwvermaak.weldforge.service.licensing;

/** The user already holds a live seat in this pool. */
public class SeatAlreadyAssignedException extends RuntimeException {
    public SeatAlreadyAssignedException(Long poolId, Long userId) {
        super("user " + userId + " already holds a live seat in pool " + poolId);
    }
}
