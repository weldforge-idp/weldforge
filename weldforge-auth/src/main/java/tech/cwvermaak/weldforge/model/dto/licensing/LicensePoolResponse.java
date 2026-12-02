package tech.cwvermaak.weldforge.model.dto.licensing;

import tech.cwvermaak.weldforge.model.licensing.LicensePool;

import java.time.LocalDateTime;

public record LicensePoolResponse(
        Long id,
        String productCode,
        int seatsTotal,
        int seatsUsed,
        String status,
        LocalDateTime validFrom,
        LocalDateTime validUntil) {

    public static LicensePoolResponse from(LicensePool p) {
        return new LicensePoolResponse(
                p.getId(), p.getProductCode(), p.getSeatsTotal(), p.getSeatsUsed(),
                p.getStatus(), p.getValidFrom(), p.getValidUntil());
    }
}
