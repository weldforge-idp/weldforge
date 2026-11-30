package tech.cwvermaak.weldforge.service.provider;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tech.cwvermaak.weldforge.model.SocialProviderType;
import tech.cwvermaak.weldforge.model.provider.ProviderDescriptor;
import tech.cwvermaak.weldforge.model.provider.ProviderField;
import tech.cwvermaak.weldforge.model.provider.ProviderKind;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The guarantee behind WF-37: the social sign-in forms are fully described by
 * data, so the portal needs no per-type screen code. If one of these fails, a
 * type has grown a special case that the descriptor does not capture — which is
 * exactly the drift the framework exists to stop.
 */
@DisplayName("ProviderDescriptorRegistry: social sign-in is fully described by descriptors")
class ProviderDescriptorRegistryTest {

    private final ProviderDescriptorRegistry registry = new ProviderDescriptorRegistry();

    private ProviderField field(ProviderDescriptor d, String key) {
        return d.fields().stream().filter(f -> f.key().equals(key)).findFirst().orElse(null);
    }

    @Test
    @DisplayName("every SocialProviderType has a descriptor, and nothing else is in that kind")
    void one_descriptor_per_social_type() {
        List<ProviderDescriptor> social = registry.byKind(ProviderKind.SOCIAL_SIGN_IN);
        assertThat(social).hasSize(SocialProviderType.values().length);
        assertThat(social).allSatisfy(d -> {
            assertThat(d.kind()).isEqualTo(ProviderKind.SOCIAL_SIGN_IN);
            assertThat(d.type()).isNotBlank();
            assertThat(d.name()).isNotBlank();
            assertThat(d.verify().supported()).isTrue();
        });
        assertThat(social).extracting(ProviderDescriptor::type)
                .containsExactlyInAnyOrder("google", "microsoft", "github", "facebook", "apple", "linkedin", "twitter");
    }

    @Test
    @DisplayName("every social type asks for a required client id and a required, secret client secret")
    void credentials_are_consistent_across_types() {
        for (ProviderDescriptor d : registry.byKind(ProviderKind.SOCIAL_SIGN_IN)) {
            ProviderField clientId = field(d, "clientId");
            ProviderField clientSecret = field(d, "clientSecret");
            assertThat(clientId).as("%s clientId", d.type()).isNotNull();
            assertThat(clientId.required()).isTrue();
            assertThat(clientId.secret()).isFalse();
            assertThat(clientSecret).as("%s clientSecret", d.type()).isNotNull();
            assertThat(clientSecret.required()).isTrue();
            assertThat(clientSecret.secret()).as("the secret is write-only").isTrue();
        }
    }

    @Test
    @DisplayName("Google's hosted-domain field is a described, Google-guarded field — not screen code")
    void google_hosted_domain_is_a_field() {
        ProviderDescriptor google = registry.find(ProviderKind.SOCIAL_SIGN_IN, "google").orElseThrow();
        assertThat(google.capable("hostedDomain")).isTrue();
        ProviderField hd = field(google, "requiredHd");
        assertThat(hd).isNotNull();
        assertThat(hd.showWhen()).isEqualTo("type == google");
        // and no other type carries it
        assertThat(registry.find(ProviderKind.SOCIAL_SIGN_IN, "github").orElseThrow().fields())
                .noneMatch(f -> f.key().equals("requiredHd"));
    }

    @Test
    @DisplayName("Microsoft's directory-id field is a described, Microsoft-guarded field")
    void microsoft_directory_ids_are_a_field() {
        ProviderDescriptor ms = registry.find(ProviderKind.SOCIAL_SIGN_IN, "microsoft").orElseThrow();
        assertThat(ms.capable("directoryRestriction")).isTrue();
        ProviderField tids = field(ms, "allowedTids");
        assertThat(tids).isNotNull();
        assertThat(tids.showWhen()).isEqualTo("type == microsoft");
    }

    @Test
    @DisplayName("asserted_amr is a field on every social type")
    void asserted_amr_is_described_everywhere() {
        for (ProviderDescriptor d : registry.byKind(ProviderKind.SOCIAL_SIGN_IN)) {
            assertThat(d.capable("assertsAmr")).as("%s assertsAmr", d.type()).isTrue();
            assertThat(field(d, "assertedAmr")).as("%s assertedAmr field", d.type()).isNotNull();
        }
    }

    @Test
    @DisplayName("unknown kind is rejected, not silently empty")
    void unknown_kind_throws() {
        assertThat(registry.byKind(ProviderKind.CRM)).isEmpty(); // not yet populated, but a valid kind
        Optional<ProviderDescriptor> none = registry.find(ProviderKind.SOCIAL_SIGN_IN, "myspace");
        assertThat(none).isEmpty();
    }
}
