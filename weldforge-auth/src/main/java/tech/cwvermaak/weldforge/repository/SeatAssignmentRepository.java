package tech.cwvermaak.weldforge.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import tech.cwvermaak.weldforge.model.licensing.SeatAssignment;

import java.util.List;
import java.util.Optional;

public interface SeatAssignmentRepository extends JpaRepository<SeatAssignment, Long> {

    List<SeatAssignment> findByPool_IdAndRevokedAtIsNull(Long poolId);

    long countByPool_IdAndRevokedAtIsNull(Long poolId);

    List<SeatAssignment> findByUser_IdAndRevokedAtIsNull(Long userId);

    Optional<SeatAssignment> findByPool_IdAndUser_IdAndRevokedAtIsNull(Long poolId, Long userId);
}
