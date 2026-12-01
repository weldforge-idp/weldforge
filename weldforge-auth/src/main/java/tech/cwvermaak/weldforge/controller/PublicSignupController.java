package tech.cwvermaak.weldforge.controller;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import tech.cwvermaak.weldforge.model.dto.signup.TrialSignupRequest;
import tech.cwvermaak.weldforge.model.dto.signup.TrialSignupResponse;
import tech.cwvermaak.weldforge.service.signup.TrialSignupService;

/**
 * Anonymous, browser- and agent-facing self-service trial sign-up. Like the
 * order funnel this takes no {@code x-app-authorization} header; unlike it, it
 * provisions a live tenant immediately (no payment, no operator). Per-IP rate
 * limited by {@code RateLimitingFilter}.
 */
@RestController
@RequestMapping("/api/public/signup")
@RequiredArgsConstructor
public class PublicSignupController {

    private final TrialSignupService trialSignupService;

    @PostMapping
    public ResponseEntity<TrialSignupResponse> signUp(@Valid @RequestBody TrialSignupRequest req) {
        return ResponseEntity.ok(trialSignupService.signUp(req));
    }
}
