package tech.cwvermaak.weldforge.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import tech.cwvermaak.weldforge.model.TenantPlatformSmsUsage;

/**
 * Monthly platform-SMS usage counter with an atomic quota claim (WF-39).
 *
 * <p>{@link #tryClaim} increments the month's count by one only while it is
 * below the quota, in a single conditional UPDATE — the same race-free pattern
 * as the licensing seat claim. A return of 0 means the quota is spent (or the
 * row is missing); callers call {@link #ensureRow} first. {@link #release}
 * gives the slot back when the send itself then fails.
 */
public interface TenantPlatformSmsUsageRepository extends JpaRepository<TenantPlatformSmsUsage, TenantPlatformSmsUsage.Key> {

    @Modifying
    @Query(value = """
            INSERT INTO tenant_platform_sms_usage (tenant_id, year_month, sent_count, updated_at)
            VALUES (:tenantId, :ym, 0, now())
            ON CONFLICT (tenant_id, year_month) DO NOTHING
            """, nativeQuery = true)
    int ensureRow(@Param("tenantId") Long tenantId, @Param("ym") String ym);

    @Modifying
    @Query(value = """
            UPDATE tenant_platform_sms_usage
               SET sent_count = sent_count + 1, updated_at = now()
             WHERE tenant_id = :tenantId AND year_month = :ym
               AND (CAST(:quota AS INTEGER) IS NULL OR sent_count < CAST(:quota AS INTEGER))
            """, nativeQuery = true)
    int tryClaim(@Param("tenantId") Long tenantId, @Param("ym") String ym, @Param("quota") Integer quota);

    @Modifying
    @Query(value = """
            UPDATE tenant_platform_sms_usage
               SET sent_count = GREATEST(sent_count - 1, 0), updated_at = now()
             WHERE tenant_id = :tenantId AND year_month = :ym
            """, nativeQuery = true)
    int release(@Param("tenantId") Long tenantId, @Param("ym") String ym);

    @Query(value = "SELECT sent_count FROM tenant_platform_sms_usage WHERE tenant_id = :tenantId AND year_month = :ym",
            nativeQuery = true)
    Integer currentCount(@Param("tenantId") Long tenantId, @Param("ym") String ym);
}
