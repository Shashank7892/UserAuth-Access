package com.userSecurityandAuthorization.Security.service;

import com.userSecurityandAuthorization.Security.dtos.LoginDTO;
import com.userSecurityandAuthorization.Security.dtos.RequestDTO;
import com.userSecurityandAuthorization.Security.dtos.UserRegisterDTO;
import com.userSecurityandAuthorization.Security.repository.UserRepository;
import com.userSecurityandAuthorization.Security.user.Role;
import com.userSecurityandAuthorization.Security.user.USerEntity;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;

@Service
public class UserServices {

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private AuthenticationManager authenticationManager;

    @Autowired
    private JWTService jwtService;

    public String registerUser(UserRegisterDTO userRegisterDTO) {

        USerEntity uSerEntity = USerEntity.builder().
                email(userRegisterDTO.getEmail())
                .password(passwordEncoder.encode(userRegisterDTO.getPassword()))
                .role(Role.valueOf(userRegisterDTO.getRole().toUpperCase().trim()))
                .createdAt(LocalDateTime.now())
                .build();
        userRepository.save(uSerEntity);
        return "User Registered Successfully";
    }

    public LoginDTO loginuser(RequestDTO requestDTO) {

        Authentication authentication=authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(requestDTO.getEmail(), requestDTO.getPassword()));

        User user=(User)authentication.getPrincipal();

        String userrole =user.getAuthorities().iterator().next().toString();  //ROLE_USER/ROLE_ADMIN

        String generatedToken =jwtService.generateToken(user.getUsername(), userrole);

        return LoginDTO.builder()
                .token(generatedToken)
                .role(userrole)
                .build();
    }

}
