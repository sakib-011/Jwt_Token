package com.sakib.jwt_token.authenticaiton;

import com.sakib.jwt_token.service.JwtService;
import io.jsonwebtoken.Claims;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

@Component
public class JwtAuthentication  extends OncePerRequestFilter {

    private final JwtService jwtService;

    public JwtAuthentication(JwtService jwtService) {
        this.jwtService = jwtService;
    }


    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {

        String token = null;
        Cookie[] cookies = request.getCookies();

        if(cookies == null){
            filterChain.doFilter(request , response);
            return;
        } else{
            for(Cookie cookie : cookies){
                if(cookie.getName().equals("jwt-token")){
                    token = cookie.getValue();
                }
            }
        }

        if(token == null){
            filterChain.doFilter(request , response);
            return;
        }

        try{

            Claims claims = jwtService.parseToken(token);
            String username  = jwtService.getUsername(token);
            String role = jwtService.getRoles(token);

            Authentication authentication = new UsernamePasswordAuthenticationToken(username , null , List.of(new SimpleGrantedAuthority("ROLE_"+role)));
            SecurityContextHolder.getContext().setAuthentication(authentication);
        } catch (Exception e) {
            SecurityContextHolder.clearContext();
            filterChain.doFilter(request , response);
            return;
        }


        filterChain.doFilter(request , response);
    }
}
