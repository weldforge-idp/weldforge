package tech.cwvermaak.weldforge.service.licensing;

/** No free seat in the pool (seats_used == seats_total, or the pool is not active). */
public class SeatPoolExhaustedException extends RuntimeException {
    public SeatPoolExhaustedException(Long poolId) {
        super("license pool " + poolId + " has no free seat");
    }
}
