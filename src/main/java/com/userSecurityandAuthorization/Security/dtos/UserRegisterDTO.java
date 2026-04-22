package com.userSecurityandAuthorization.Security.dtos;

import lombok.Data;

@Data
public class UserRegisterDTO {
    private String email;
    private String password;
    private String role;
}
