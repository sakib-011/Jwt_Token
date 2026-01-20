package com.sakib.jwt_token.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

@Service
public class JwtService {

    private final byte[] SECRET_KEY = "fkadjflk_klfjdalksjd_klfdjalksd_dfkljalkds_kdjfalkd".getBytes(StandardCharsets.UTF_8);
    private final SecretKey secretKey = Keys.hmacShaKeyFor(SECRET_KEY);

    public String generateToken(String subject){

        Map<String , String> claims = new HashMap<>();
        claims.put("role" , "ADMIN");
        claims.put("spacial_access" , "true");

        return Jwts.builder()
                .signWith(secretKey)
                .claims(claims)
                .subject(subject)
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + 50000000))
                .compact();
    }


    public Claims parseToken(String token){
        return Jwts.parser().verifyWith(secretKey).build().parseSignedClaims(token).getPayload();
    }

    public String getUsername(String token){
        return parseToken(token).getSubject();
    }

    public String getRoles(String token){
        return parseToken(token).get("role" , String.class);
    }

    public String getSpacialAccess(String token){
        return parseToken(token).get("spacial_access" , String.class);
    }

}
