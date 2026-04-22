package com.userSecurityandAuthorization.Security.Controller;

import com.userSecurityandAuthorization.Security.dtos.LoginDTO;
import com.userSecurityandAuthorization.Security.dtos.RequestDTO;
import com.userSecurityandAuthorization.Security.dtos.UserRegisterDTO;
import com.userSecurityandAuthorization.Security.service.UserServices;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
public class UserController {

    @Autowired
    private UserServices userService;


    @PostMapping("/auth/register")
    public ResponseEntity<String> RegisterUser(@RequestBody UserRegisterDTO userRegisterDTO) {
        String response=userService.registerUser(userRegisterDTO);

        return new ResponseEntity<String>(response, HttpStatus.OK);
    }

    @PostMapping("/auth/login")
    public ResponseEntity<LoginDTO> loginUser(@RequestBody RequestDTO requestDTO) {
        LoginDTO response=userService.loginuser(requestDTO);

        return new ResponseEntity<LoginDTO>(response, HttpStatus.OK);
    }


    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/admin/getadmin")
    public ResponseEntity<String> adminaccess(){
        return new ResponseEntity<String>("Hello Admin", HttpStatus.OK);
    }

    @PreAuthorize("hasAnyRole('ADMIN', 'USER')")
    @GetMapping("/user/getusers")
    public ResponseEntity<String> userplusadmin(){
        return new ResponseEntity<String>("Hello users", HttpStatus.OK);
    }
}
