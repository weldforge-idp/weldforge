package tech.cwvermaak.weldforge.model.dto.licensing;

import java.time.LocalDateTime;

/** Buy or top up a license pool (WF-62). validFrom/validUntil optional. */
public record BuySeatsRequest(
        String productCode,
        int seats,
        LocalDateTime validFrom,
        LocalDateTime validUntil) {
}
