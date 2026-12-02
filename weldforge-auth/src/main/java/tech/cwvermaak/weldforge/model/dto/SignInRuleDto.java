package tech.cwvermaak.weldforge.model.dto;

import lombok.*;
import tech.cwvermaak.weldforge.model.SignInTargetKind;

/**
 * Admin DTO for one home-realm routing rule (WF-40), and the shape the public
 * routing probe returns. No secret, no personal data — a rule is `domain →
 * provider` config.
 */
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class SignInRuleDto {
    private Long id;
    private Integer rank;
    private String emailDomain;
    private SignInTargetKind targetKind;
    private String targetRef;
    private Boolean enabled;
}
