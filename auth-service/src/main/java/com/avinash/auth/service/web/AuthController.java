package com.avinash.auth.service.web;

import com.avinash.auth.sdk.AuthContext;
import com.avinash.auth.sdk.AuthPrincipal;
import com.avinash.auth.service.service.AuthService;
import com.avinash.auth.service.token.TokenResponse;
import com.avinash.auth.service.web.dto.LoginRequest;
import com.avinash.auth.service.web.dto.Requests;
import com.avinash.auth.service.web.dto.UserResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

// GAP: no per-IP rate limiting on these endpoints yet (only per-account lockout + per-email OTP cap). Add at gateway or via shared cache.
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthService auth;

    public AuthController(AuthService auth) {
        this.auth = auth;
    }

    @PostMapping("/signup")
    @ResponseStatus(HttpStatus.CREATED)
    public TokenResponse signup(@Valid @RequestBody Requests.Signup req, HttpServletRequest http) {
        return auth.signup(req, http.getHeader(HttpHeaders.USER_AGENT), http.getRemoteAddr());
    }

    @PostMapping("/login")
    public TokenResponse login(@Valid @RequestBody LoginRequest req, HttpServletRequest http) {
        return auth.login(req, http.getHeader(HttpHeaders.USER_AGENT), http.getRemoteAddr());
    }

    @PostMapping("/token/refresh")
    public TokenResponse refresh(@Valid @RequestBody Requests.Refresh req) {
        return auth.refresh(req.refreshToken());
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout() {
        auth.logout(AuthContext.require().sessionId());
    }

    @PostMapping("/logout-all")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logoutAll() {
        auth.logoutAll(AuthContext.require().userId());
    }

    @GetMapping("/me")
    public UserResponse me() {
        AuthPrincipal p = AuthContext.require();
        return UserResponse.from(auth.me(p.userId(), p.sessionId()));
    }

    @PostMapping("/otp/send")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void sendOtp(@Valid @RequestBody Requests.EmailOnly req) {
        auth.sendLoginOtp(req.email());
    }

    @PostMapping("/password/forgot")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void forgotPassword(@Valid @RequestBody Requests.EmailOnly req) {
        auth.forgotPassword(req.email());
    }

    @PostMapping("/password/reset")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void resetPassword(@Valid @RequestBody Requests.ResetPassword req) {
        auth.resetPassword(req);
    }
}
