package tech.cwvermaak.weldforge.model.dto.licensing;

import tech.cwvermaak.weldforge.model.licensing.SeatAssignment;

import java.time.LocalDateTime;

public record SeatAssignmentResponse(
        Long id,
        Long poolId,
        Long userId,
        String assignedBy,
        LocalDateTime assignedAt,
        LocalDateTime revokedAt) {

    public static SeatAssignmentResponse from(SeatAssignment a) {
        // getId() on a lazy pool/user proxy returns the FK without initialising it.
        return new SeatAssignmentResponse(
                a.getId(), a.getPool().getId(), a.getUser().getId(),
                a.getAssignedBy(), a.getAssignedAt(), a.getRevokedAt());
    }
}
