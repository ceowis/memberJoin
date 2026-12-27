package com.codingrecipe.member.controller;

import com.codingrecipe.member.config.SecurityConfig;
import com.codingrecipe.member.dto.MemberDTO;
import com.codingrecipe.member.exception.DuplicateEmailException;
import com.codingrecipe.member.exception.GlobalExceptionHandler;
import com.codingrecipe.member.exception.MemberNotFoundException;
import com.codingrecipe.member.service.MemberService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasProperty;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.model;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

@WebMvcTest(controllers = {HomeController.class, MemberController.class})
@Import({SecurityConfig.class, GlobalExceptionHandler.class})
class MemberControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockBean
    private MemberService memberService;

    // 1. 공개 경로 접근 검증

    @Test
    @DisplayName("비로그인 상태에서 공개 경로(/, /member/save, /member/login)는 200 OK를 반환한다")
    void publicEndpoints_returnOk() throws Exception {
        mockMvc.perform(get("/"))
                .andExpect(status().isOk())
                .andExpect(view().name("index"));

        mockMvc.perform(get("/member/save"))
                .andExpect(status().isOk())
                .andExpect(view().name("save"))
                .andExpect(model().attributeExists("memberDTO"));

        mockMvc.perform(get("/member/login"))
                .andExpect(status().isOk())
                .andExpect(view().name("login"));
    }

    // 2. 비로그인 보호 경로 접근 검증

    @Test
    @DisplayName("비로그인 상태에서 보호 경로 접근 시 /member/login으로 302 리다이렉트된다")
    void protectedEndpoints_unauthenticated_redirectToLogin() throws Exception {
        mockMvc.perform(get("/member/"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrlPattern("**/member/login"));

        mockMvc.perform(get("/member/1"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrlPattern("**/member/login"));

        mockMvc.perform(get("/member/update"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrlPattern("**/member/login"));

        mockMvc.perform(get("/member/main"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrlPattern("**/member/login"));
    }

    // 3. CSRF 미포함 POST 요청 차단 검증

    @Test
    @DisplayName("CSRF 토큰이 없는 공개 POST 요청(/member/save, /member/email-check)은 403 Forbidden을 반환한다")
    void publicPostWithoutCsrf_returnsForbidden() throws Exception {
        mockMvc.perform(post("/member/save")
                        .param("memberEmail", "user@test.com")
                        .param("memberPassword", "password123")
                        .param("memberName", "홍길동"))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/member/email-check")
                        .param("memberEmail", "user@test.com"))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(username = "me@test.com")
    @DisplayName("CSRF 토큰이 없는 인증 POST 요청(/member/update, /member/delete/1, /member/logout)은 403 Forbidden을 반환한다")
    void authenticatedPostWithoutCsrf_returnsForbidden() throws Exception {
        mockMvc.perform(post("/member/update")
                        .param("id", "1")
                        .param("memberName", "수정"))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/member/delete/1"))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/member/logout"))
                .andExpect(status().isForbidden());
    }

    // 4. 회원가입 및 이메일 중복체크 검증

    @Test
    @DisplayName("회원가입 성공 시 PRG 패턴으로 /member/login?registered로 302 리다이렉트된다")
    void save_validInput_redirectsToLoginRegistered() throws Exception {
        when(memberService.save(any(MemberDTO.class))).thenReturn(1L);

        mockMvc.perform(post("/member/save")
                        .with(csrf())
                        .param("memberEmail", "new@test.com")
                        .param("memberPassword", "password123")
                        .param("memberName", "신규회원"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/member/login?registered"));

        verify(memberService).save(any(MemberDTO.class));
    }

    @Test
    @DisplayName("회원가입 유효성 검증 실패 시 200 OK와 save 뷰를 반환하고 비밀번호를 비운다")
    void save_validationFailure_returnsSaveViewWithErrors() throws Exception {
        mockMvc.perform(post("/member/save")
                        .with(csrf())
                        .param("memberEmail", "invalid-email")
                        .param("memberPassword", "1234")
                        .param("memberName", ""))
                .andExpect(status().isOk())
                .andExpect(view().name("save"))
                .andExpect(model().attributeHasFieldErrors("memberDTO", "memberEmail", "memberPassword", "memberName"))
                .andExpect(model().attribute("memberDTO", hasProperty("memberPassword", nullValue())));

        verifyNoInteractions(memberService);
    }

    @Test
    @DisplayName("중복 이메일로 회원가입 시 DuplicateEmailException을 처리해 save 뷰와 errorMessage를 반환한다")
    void save_duplicateEmail_returnsSaveViewWithErrorMessage() throws Exception {
        when(memberService.save(any(MemberDTO.class)))
                .thenThrow(new DuplicateEmailException("이미 사용 중인 이메일입니다."));

        mockMvc.perform(post("/member/save")
                        .with(csrf())
                        .param("memberEmail", "dup@test.com")
                        .param("memberPassword", "password123")
                        .param("memberName", "중복회원"))
                .andExpect(status().isOk())
                .andExpect(view().name("save"))
                .andExpect(model().attribute("errorMessage", "이미 사용 중인 이메일입니다."))
                .andExpect(model().attribute("memberDTO", hasProperty("memberPassword", nullValue())));
    }

    @Test
    @DisplayName("CSRF를 포함한 이메일 중복체크 요청 시 사용 가능하면 ok를 반환한다")
    void emailCheck_withCsrf_returnsOk() throws Exception {
        when(memberService.emailCheck("available@test.com")).thenReturn("ok");

        mockMvc.perform(post("/member/email-check")
                        .with(csrf())
                        .param("memberEmail", "available@test.com"))
                .andExpect(status().isOk())
                .andExpect(content().string("ok"));
    }

    // 5. 인증 사용자 시나리오 검증

    @Test
    @WithMockUser(username = "me@test.com")
    @DisplayName("인증 사용자가 GET /member/main 접근 시 200 OK와 main 뷰를 반환한다")
    void mainPage_authenticated_returnsMainView() throws Exception {
        mockMvc.perform(get("/member/main"))
                .andExpect(status().isOk())
                .andExpect(view().name("main"))
                .andExpect(model().attribute("loginEmail", "me@test.com"))
                .andExpect(content().string(containsString("me@test.com")));
    }

    @Test
    @WithMockUser(username = "me@test.com")
    @DisplayName("인증 사용자가 GET /member/ 접근 시 목록 HTML에 비밀번호가 노출되지 않는다")
    void findAll_authenticated_returnsListWithoutPasswordExposure() throws Exception {
        MemberDTO me = new MemberDTO(1L, "me@test.com", null, "본인");
        MemberDTO other = new MemberDTO(2L, "other@test.com", null, "타인");
        when(memberService.findAll()).thenReturn(Arrays.asList(me, other));

        mockMvc.perform(get("/member/"))
                .andExpect(status().isOk())
                .andExpect(view().name("list"))
                .andExpect(model().attributeExists("memberList"))
                .andExpect(model().attribute("loginEmail", "me@test.com"))
                .andExpect(content().string(containsString("me@test.com")))
                .andExpect(content().string(containsString("other@test.com")))
                .andExpect(content().string(not(containsString("memberPassword"))))
                .andExpect(content().string(not(containsString("$2a$"))));
    }

    @Test
    @WithMockUser(username = "me@test.com")
    @DisplayName("인증 사용자가 본인 상세 정보 조회 시 200 OK와 detail 뷰를 반환한다")
    void findById_ownMember_returnsDetailView() throws Exception {
        MemberDTO me = new MemberDTO(1L, "me@test.com", null, "본인");
        when(memberService.findById(1L, "me@test.com")).thenReturn(me);

        mockMvc.perform(get("/member/1"))
                .andExpect(status().isOk())
                .andExpect(view().name("detail"))
                .andExpect(model().attributeExists("member"))
                .andExpect(content().string(containsString("me@test.com")))
                .andExpect(content().string(not(containsString("$2a$"))));
    }

    @Test
    @WithMockUser(username = "me@test.com")
    @DisplayName("인증 사용자가 타인 상세 정보 조회 시 AccessDeniedException으로 403 Forbidden을 반환한다")
    void findById_otherMember_returnsForbidden() throws Exception {
        when(memberService.findById(2L, "me@test.com"))
                .thenThrow(new AccessDeniedException("본인의 회원 정보만 조회할 수 있습니다."));

        mockMvc.perform(get("/member/2"))
                .andExpect(status().isForbidden())
                .andExpect(view().name("error"))
                .andExpect(model().attribute("status", 403));
    }

    @Test
    @WithMockUser(username = "me@test.com")
    @DisplayName("존재하지 않는 회원 상세 조회 시 MemberNotFoundException으로 404 Not Found를 반환한다")
    void findById_nonExistingMember_returnsNotFound() throws Exception {
        when(memberService.findById(999L, "me@test.com"))
                .thenThrow(new MemberNotFoundException("회원을 찾을 수 없습니다."));

        mockMvc.perform(get("/member/999"))
                .andExpect(status().isNotFound())
                .andExpect(view().name("error"))
                .andExpect(model().attribute("status", 404));
    }

    @Test
    @WithMockUser(username = "me@test.com")
    @DisplayName("GET /member/update 요청 시 200 OK를 반환하고 비밀번호 input에 value를 노출하지 않는다")
    void updateForm_authenticated_returnsUpdateViewWithoutPasswordValue() throws Exception {
        MemberDTO me = new MemberDTO(1L, "me@test.com", null, "본인");
        when(memberService.updateForm("me@test.com")).thenReturn(me);

        mockMvc.perform(get("/member/update"))
                .andExpect(status().isOk())
                .andExpect(view().name("update"))
                .andExpect(model().attribute("updateMember", hasProperty("memberPassword", nullValue())))
                .andExpect(content().string(containsString("name=\"memberPassword\"")))
                .andExpect(content().string(not(containsString("name=\"memberPassword\" value="))))
                .andExpect(content().string(not(containsString("$2a$"))));
    }

    @Test
    @WithMockUser(username = "me@test.com")
    @DisplayName("POST /member/update 성공 시 PRG 패턴으로 /member/1로 302 리다이렉트된다")
    void update_validInput_redirectsToMemberDetail() throws Exception {
        when(memberService.update(any(MemberDTO.class), eq("me@test.com"))).thenReturn(1L);

        mockMvc.perform(post("/member/update")
                        .with(csrf())
                        .param("id", "1")
                        .param("memberName", "수정된이름")
                        .param("memberPassword", "newPassword123"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/member/1"));

        verify(memberService).update(any(MemberDTO.class), eq("me@test.com"));
    }

    @Test
    @WithMockUser(username = "me@test.com")
    @DisplayName("POST /member/update 시 비밀번호 길이 위반(7자)이면 update 뷰와 필드 오류를 반환한다")
    void update_invalidPasswordLength_returnsUpdateViewWithError() throws Exception {
        mockMvc.perform(post("/member/update")
                        .with(csrf())
                        .param("id", "1")
                        .param("memberName", "수정된이름")
                        .param("memberPassword", "1234567"))
                .andExpect(status().isOk())
                .andExpect(view().name("update"))
                .andExpect(model().attributeHasFieldErrors("updateMember", "memberPassword"))
                .andExpect(model().attribute("updateMember", hasProperty("memberEmail", is("me@test.com"))))
                .andExpect(model().attribute("updateMember", hasProperty("memberPassword", nullValue())));

        verifyNoInteractions(memberService);
    }

    @Test
    @WithMockUser(username = "me@test.com")
    @DisplayName("POST /member/update 시 타인 ID 변조(IDOR)는 403 Forbidden을 반환한다")
    void update_otherMemberId_returnsForbidden() throws Exception {
        when(memberService.update(any(MemberDTO.class), eq("me@test.com")))
                .thenThrow(new AccessDeniedException("본인의 회원 정보만 수정할 수 있습니다."));

        mockMvc.perform(post("/member/update")
                        .with(csrf())
                        .param("id", "2")
                        .param("memberName", "변조시도"))
                .andExpect(status().isForbidden())
                .andExpect(view().name("error"))
                .andExpect(model().attribute("status", 403));
    }

    @Test
    @WithMockUser(username = "me@test.com")
    @DisplayName("GET /member/delete/1 요청은 405 Method Not Allowed를 반환한다")
    void deleteById_getMethod_returnsMethodNotAllowed() throws Exception {
        mockMvc.perform(get("/member/delete/1"))
                .andExpect(status().isMethodNotAllowed());
    }

    @Test
    @WithMockUser(username = "me@test.com")
    @DisplayName("POST /member/delete/1 요청 성공 시 세션을 무효화하고 루트(/)로 302 리다이렉트된다")
    void deleteById_postWithCsrf_invalidatesSessionAndRedirectsToRoot() throws Exception {
        MockHttpSession session = new MockHttpSession();

        mockMvc.perform(post("/member/delete/1")
                        .session(session)
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"));

        verify(memberService).deleteById(1L, "me@test.com");
        assertThat(session.isInvalid()).isTrue();
    }

    @Test
    @WithMockUser(username = "me@test.com")
    @DisplayName("POST /member/logout 요청 시 세션을 무효화하고 루트(/)로 302 리다이렉트된다")
    void logout_postWithCsrf_invalidatesSessionAndRedirectsToRoot() throws Exception {
        MockHttpSession session = new MockHttpSession();

        mockMvc.perform(post("/member/logout")
                        .session(session)
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"));

        assertThat(session.isInvalid()).isTrue();
    }
}
