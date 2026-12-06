package com.avinash.auth.sdk;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/**
 * Rejects requests without a valid Bearer access token (401), except for configured public paths.
 * On success, the {@link AuthPrincipal} is available via {@link AuthContext#current()}.
 * Note: does not check session revocation — a revoked session's access token stays valid until expiry (~15m).
 */
public class AuthFilter extends OncePerRequestFilter {

    private static final String BEARER = "Bearer ";

    private final JwtVerifier verifier;
    private final List<String> publicPaths;
    private final AntPathMatcher matcher = new AntPathMatcher();

    public AuthFilter(JwtVerifier verifier, List<String> publicPaths) {
        this.verifier = verifier;
        this.publicPaths = List.copyOf(publicPaths);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        return publicPaths.stream().anyMatch(p -> matcher.match(p, path));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String header = request.getHeader("Authorization");
        if (header == null || !header.startsWith(BEARER)) {
            unauthorized(response, "missing_token");
            return;
        }
        try {
            request.setAttribute(AuthContext.REQUEST_ATTR, verifier.verify(header.substring(BEARER.length())));
        } catch (InvalidTokenException e) {
            unauthorized(response, "invalid_token");
            return;
        }
        chain.doFilter(request, response);
    }

    private static void unauthorized(HttpServletResponse response, String code) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setHeader("WWW-Authenticate", "Bearer");
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"" + code + "\"}");
    }
}
