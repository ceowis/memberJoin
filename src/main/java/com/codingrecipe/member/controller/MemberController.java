package com.codingrecipe.member.controller;

import com.codingrecipe.member.dto.MemberDTO;
import com.codingrecipe.member.exception.DuplicateEmailException;
import com.codingrecipe.member.service.MemberService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import java.security.Principal;
import java.util.List;

@Slf4j
@Controller
@RequiredArgsConstructor
public class MemberController {

    private final MemberService memberService;

    @GetMapping("/member/save")
    public String saveForm(Model model) {
        model.addAttribute("memberDTO", new MemberDTO());
        return "save";
    }

    @PostMapping("/member/save")
    public String save(@Validated(MemberDTO.Save.class) @ModelAttribute("memberDTO") MemberDTO memberDTO,
                       BindingResult bindingResult,
                       Model model) {
        if (bindingResult.hasErrors()) {
            memberDTO.setMemberPassword(null);
            return "save";
        }
        try {
            memberService.save(memberDTO);
            log.info("신규 회원 가입 완료");
            return "redirect:/member/login?registered";
        } catch (DuplicateEmailException | DataIntegrityViolationException ex) {
            memberDTO.setMemberPassword(null);
            model.addAttribute("errorMessage", "이미 사용 중인 이메일입니다.");
            return "save";
        }
    }

    @GetMapping("/member/login")
    public String loginForm() {
        return "login";
    }

    @GetMapping("/member/main")
    public String mainPage(Principal principal, Model model) {
        model.addAttribute("loginEmail", principal.getName());
        return "main";
    }

    @GetMapping("/member/")
    public String findAll(Principal principal, Model model) {
        List<MemberDTO> memberDTOList = memberService.findAll();
        model.addAttribute("memberList", memberDTOList);
        model.addAttribute("loginEmail", principal.getName());
        return "list";
    }

    @GetMapping("/member/{id:\\d+}")
    public String findById(@PathVariable Long id, Principal principal, Model model) {
        MemberDTO memberDTO = memberService.findById(id, principal.getName());
        model.addAttribute("member", memberDTO);
        return "detail";
    }

    @GetMapping("/member/update")
    public String updateForm(Principal principal, Model model) {
        MemberDTO memberDTO = memberService.updateForm(principal.getName());
        model.addAttribute("updateMember", memberDTO);
        return "update";
    }

    @PostMapping("/member/update")
    public String update(@Validated(MemberDTO.Update.class) @ModelAttribute("updateMember") MemberDTO memberDTO,
                         BindingResult bindingResult,
                         Principal principal) {
        String rawPassword = memberDTO.getMemberPassword();
        if (rawPassword != null && !rawPassword.isEmpty()) {
            if (rawPassword.isBlank()) {
                bindingResult.rejectValue("memberPassword", "blank", "비밀번호는 공백만으로 구성할 수 없습니다.");
            } else if (rawPassword.length() < MemberDTO.MIN_PASSWORD_LENGTH || rawPassword.length() > MemberDTO.MAX_PASSWORD_LENGTH) {
                bindingResult.rejectValue("memberPassword", "size", "비밀번호는 8자 이상 64자 이하여야 합니다.");
            }
        }
        if (bindingResult.hasErrors()) {
            memberDTO.setMemberEmail(principal.getName());
            memberDTO.setMemberPassword(null);
            return "update";
        }
        Long updatedId = memberService.update(memberDTO, principal.getName());
        return "redirect:/member/" + updatedId;
    }

    @PostMapping("/member/delete/{id:\\d+}")
    public String deleteById(@PathVariable Long id, Principal principal, HttpServletRequest request) {
        memberService.deleteById(id, principal.getName());
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        SecurityContextHolder.clearContext();
        return "redirect:/";
    }

    @PostMapping("/member/email-check")
    public @ResponseBody String emailCheck(@RequestParam("memberEmail") String memberEmail) {
        return memberService.emailCheck(memberEmail);
    }
}
