package tech.cwvermaak.weldforge.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import tech.cwvermaak.weldforge.model.licensing.LicensePool;

import java.util.List;
import java.util.Optional;

public interface LicensePoolRepository extends JpaRepository<LicensePool, Long> {

    List<LicensePool> findByTenant_Id(Long tenantId);

    List<LicensePool> findByTenant_IdAndProductCode(Long tenantId, String productCode);

    Optional<LicensePool> findByIdAndTenant_Id(Long id, Long tenantId);

    /**
     * Atomic seat claim: increment seats_used by one, but only while the pool is
     * ACTIVE and has a free seat. The conditional predicate makes this safe
     * under READ COMMITTED — a concurrent claim blocks on the row lock and then
     * re-evaluates {@code seats_used < seats_total} against the committed value,
     * so the pool can never be over-allocated. Returns 1 when a seat was claimed,
     * 0 when the pool was full or not active (the caller refuses). Same
     * check-in-the-UPDATE pattern as the refresh-token single-use claim.
     */
    @Modifying
    @Query("update LicensePool p set p.seatsUsed = p.seatsUsed + 1 "
            + "where p.id = :poolId and p.status = 'ACTIVE' and p.seatsUsed < p.seatsTotal")
    int claimSeat(@Param("poolId") Long poolId);

    /**
     * Release a seat: decrement seats_used, floored at zero so a double-release
     * can never drive the counter negative. Returns the rows updated.
     */
    @Modifying
    @Query("update LicensePool p set p.seatsUsed = p.seatsUsed - 1 "
            + "where p.id = :poolId and p.seatsUsed > 0")
    int releaseSeat(@Param("poolId") Long poolId);
}
