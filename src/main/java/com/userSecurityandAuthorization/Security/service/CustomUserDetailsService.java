package com.userSecurityandAuthorization.Security.service;

import com.userSecurityandAuthorization.Security.repository.UserRepository;
import com.userSecurityandAuthorization.Security.user.USerEntity;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

@Service
public class CustomUserDetailsService implements UserDetailsService {

    @Autowired
    private UserRepository userRepository;

    @Override
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        USerEntity user = userRepository.findByEmail(email).orElseThrow(() -> new UsernameNotFoundException("User not found"));

        List<SimpleGrantedAuthority>authorities = List.of(new SimpleGrantedAuthority("ROLE_"+user.getRole().name()));
        return new User(user.getEmail(), user.getPassword(),authorities);
    }
}
