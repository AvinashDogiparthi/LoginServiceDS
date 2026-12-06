package com.avinash.auth.service.web;

import com.avinash.auth.service.oauth.OAuthService;
import com.avinash.auth.service.token.TokenResponse;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth/oauth/{provider}")
public class OAuthController {

    private final OAuthService oauth;

    public OAuthController(OAuthService oauth) {
        this.oauth = oauth;
    }

    @GetMapping("/authorize")
    public ResponseEntity<Void> authorize(@PathVariable String provider) {
        return ResponseEntity.status(HttpStatus.FOUND).location(oauth.authorizationUrl(provider)).build();
    }

    // TODO(frontend): returns JSON for now; once a web app exists, redirect to it and hand tokens over via a one-time code.
    @GetMapping("/callback")
    public TokenResponse callback(@PathVariable String provider,
                                  @RequestParam String code,
                                  @RequestParam String state,
                                  HttpServletRequest http) {
        return oauth.callback(provider, code, state, http.getHeader(HttpHeaders.USER_AGENT), http.getRemoteAddr());
    }
}
