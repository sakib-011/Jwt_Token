package com.sakib.jwt_token.controller;

import com.sakib.jwt_token.models.User;
import com.sakib.jwt_token.service.JwtService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;

@Controller
public class loginController {

    private final JwtService jwtService;

    public loginController(JwtService jwtService) {
        this.jwtService = jwtService;
    }

    @GetMapping({"/login" , "/"})
    public String login(Model model){

        model.addAttribute("user" , new User());

        return "login";
    }

    @PostMapping("/auth/login")
    public String getAuthentication(@ModelAttribute User user , HttpServletResponse httpServletResponse){

        if(!user.getUsername().isEmpty()){

            if(user.getPassword().equals(user.getUsername())){
                String token = jwtService.generateToken(user.getUsername());

                Cookie cookie = new Cookie("jwt-token" , token);
                cookie.setPath("/");
                cookie.setHttpOnly(true);
                cookie.setMaxAge(10*60);

                httpServletResponse.addCookie(cookie);

                System.out.println("Token : " + token);
                return "redirect:/dashboard";
            }

        }

       return "redirect:/login";

    }

}
