package com.userSecurityandAuthorization.Security.config;

import com.userSecurityandAuthorization.Security.service.JWTService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

@Component
public class JWTFilter extends OncePerRequestFilter {

    @Autowired
    private JWTService jwtService;
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {

        String header = request.getHeader("Authorization");
        if (header == null || !header.startsWith("Bearer ")) {
            // If it's missing, just move to the next filter and EXIT this method
            filterChain.doFilter(request, response);
            return;
        }

        // 2. If we reach here, 'header' is GUARANTEED not to be null
        try {
            String token = header.substring(7);

            if (jwtService.isValid(token)) {
                String email = jwtService.extractUsername(token);
                String role = jwtService.extractRole(token); // Ensure this takes 'token'

                var auth = new UsernamePasswordAuthenticationToken(
                        email,
                        null,
                        List.of(new SimpleGrantedAuthority(role))
                );
                SecurityContextHolder.getContext().setAuthentication(auth);
            }
        } catch (Exception e) {
            // Log the error if token parsing fails, but don't crash the app
            logger.error("Could not set user authentication", e);
        }

        // 3. Always continue the filter chain
        filterChain.doFilter(request, response);
    }
}
