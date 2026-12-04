package tech.cwvermaak.weldforge.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Spring Boot 4 defaults to Jackson 3: its {@code JacksonAutoConfiguration} now
 * publishes a Jackson 3 {@code JsonMapper} rather than a classic
 * {@code com.fasterxml.jackson.databind.ObjectMapper} (Jackson 2) bean. This
 * codebase is still Jackson 2 throughout (24 files; 8 of them inject an
 * {@code ObjectMapper}, e.g. {@code HttpCrmClient}), so after the Boot 4 bump
 * there was no bean to inject and those components failed to wire.
 *
 * <p>Bridge the gap by publishing the Jackson 2 {@code ObjectMapper} bean the
 * existing components expect, configured to match Boot 3's auto-configured
 * mapper (modules discovered on the classpath — notably JavaTimeModule — and
 * dates written as ISO-8601 strings, not numeric timestamps). A full
 * Jackson 2 &rarr; 3 migration is deliberately out of scope for the version bump.
 */
@Configuration
public class JacksonConfig {

    @Bean
    public ObjectMapper objectMapper() {
        return new ObjectMapper()
                .findAndRegisterModules()
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
    }
}
