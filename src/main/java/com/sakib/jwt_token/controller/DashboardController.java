package com.sakib.jwt_token.controller;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class DashboardController {

    @GetMapping("/dashboard")
    public String dashboard(Model model , HttpServletRequest httpServletRequest){

        Cookie[] cookies = httpServletRequest.getCookies();
        if(cookies == null){
            model.addAttribute("token" , "Invalid token or Not generate token");
        } else{
            String token = null;

            for(Cookie cookie : cookies){
                if(cookie.getName().equals("jwt-token")){
                    token = cookie.getValue();
                }
            }

            if(token==null){
                model.addAttribute("token" , "Invalid token or Not generate token");
            } else{
                model.addAttribute("token" , token);
            }

        }

        return "dashboard";
    }

}
