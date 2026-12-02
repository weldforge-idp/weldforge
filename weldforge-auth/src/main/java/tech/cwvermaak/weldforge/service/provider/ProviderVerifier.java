package tech.cwvermaak.weldforge.service.provider;

import tech.cwvermaak.weldforge.model.TenantSocialProvider;

/**
 * Runs a provider type's "Test connection" (WF-38). A thin seam — like
 * {@code CrmClient} — so the behaviour (verify-before-enable, clear/set the
 * broken flag) can be tested without a live network call.
 */
public interface ProviderVerifier {

    /**
     * @param ok     whether the provider was reached and accepted the probe
     * @param detail what was reached (e.g. the issuer), shown to the admin on success
     * @param error  why it failed, shown to the admin and stored as last_verify_error;
     *               never a secret
     */
    record Outcome(boolean ok, String detail, String error) {
        public static Outcome reached(String detail) {
            return new Outcome(true, detail, null);
        }

        public static Outcome refused(String error) {
            return new Outcome(false, null, error);
        }
    }

    Outcome verify(TenantSocialProvider provider);
}
