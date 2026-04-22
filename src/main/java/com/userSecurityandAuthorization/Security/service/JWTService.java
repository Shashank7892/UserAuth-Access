package com.userSecurityandAuthorization.Security.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Date;

@Service
public class JWTService {
    private final PrivateKey privateKey;

    private final PublicKey publicKey;
    public JWTService(@Value("${jwt.private.key}") String privateKeyStr,
                      @Value("${jwt.public.key}") String publicKeyStr){
        try{
        this.privateKey=loadPrivateKey(privateKeyStr);
        this.publicKey=loadPublicKey(publicKeyStr);
        }
        catch (Exception e){
            throw new RuntimeException("Error loading RSA Keys",e);
        }
    }

    public String generateToken(String email, String role){
        return Jwts.builder()
                .subject(email)
                .claim("role",role)
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis()+1000*60*60))
                .signWith(privateKey,Jwts.SIG.RS256)
                .compact();
    }

    public String extractUsername(String token){
        return getClaims(token).getSubject();
    }

    public String extractRole(String token){
        return getClaims(token).get("role",String.class);
    }
    // 🔍 Validate
    public boolean isValid(String token) {
        try {
            getClaims(token);
            return true;
        } catch (JwtException e) {
            return false;
        }
    }

    private Claims getClaims(String token) {
        return Jwts.parser()
                .verifyWith(publicKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    private PrivateKey loadPrivateKey(String privateKeyStr) throws Exception{
        String cleanedKey = privateKeyStr
                .replaceAll("\\s", "");
        byte[] decoded= Base64.getDecoder().decode(cleanedKey);
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(decoded);
        return KeyFactory.getInstance("RSA").generatePrivate(keySpec);
    }

    private PublicKey loadPublicKey(String publicKeyStr) throws Exception{
        String cleanedKey = publicKeyStr
                .replaceAll("\\s", "");
        byte[] decoded= Base64.getDecoder().decode(cleanedKey);
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(decoded);
        return KeyFactory.getInstance("RSA").generatePublic(keySpec);
    }
}
