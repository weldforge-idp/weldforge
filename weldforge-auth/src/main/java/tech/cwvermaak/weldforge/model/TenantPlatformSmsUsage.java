package tech.cwvermaak.weldforge.model;

import jakarta.persistence.*;
import lombok.*;

import java.io.Serializable;
import java.time.LocalDateTime;
import java.util.Objects;

/**
 * Durable monthly usage counter for platform-SMS quota enforcement (WF-39).
 * One row per (tenant, calendar month UTC). The count is advanced with an
 * atomic conditional UPDATE in {@code TenantPlatformSmsUsageRepository} so the
 * quota holds across restarts and replicas, mirroring the licensing seat-claim
 * pattern. The entity itself is read-mostly.
 */
@Entity
@Table(name = "tenant_platform_sms_usage")
@IdClass(TenantPlatformSmsUsage.Key.class)
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class TenantPlatformSmsUsage {

    @Id
    @Column(name = "tenant_id", nullable = false)
    private Long tenantId;

    /** 'YYYY-MM' in UTC. */
    @Id
    @Column(name = "year_month", nullable = false, length = 7)
    private String yearMonth;

    @Column(name = "sent_count", nullable = false)
    private int sentCount;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    /** Composite primary key for {@link TenantPlatformSmsUsage}. */
    @Getter
    @Setter
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Key implements Serializable {
        private Long tenantId;
        private String yearMonth;

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof Key key)) return false;
            return Objects.equals(tenantId, key.tenantId)
                    && Objects.equals(yearMonth, key.yearMonth);
        }

        @Override
        public int hashCode() {
            return Objects.hash(tenantId, yearMonth);
        }
    }
}
