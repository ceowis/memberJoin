package com.codingrecipe.member.security;

import com.codingrecipe.member.entity.MemberEntity;
import com.codingrecipe.member.repository.MemberRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CustomUserDetailsServiceTest {

    @Mock
    private MemberRepository memberRepository;

    @InjectMocks
    private CustomUserDetailsService customUserDetailsService;

    @Test
    @DisplayName("존재하는 이메일로 조회 시 username, password, ROLE_USER 권한을 가진 UserDetails를 반환한다")
    void loadUserByUsername_existingEmail_returnsUserDetailsWithRoleUser() {
        MemberEntity memberEntity = new MemberEntity();
        memberEntity.setId(1L);
        memberEntity.setMemberEmail("user@test.com");
        memberEntity.setMemberPassword("$2a$10$encodedPasswordHash");
        memberEntity.setMemberName("테스터");

        when(memberRepository.findByMemberEmail("user@test.com"))
                .thenReturn(Optional.of(memberEntity));

        UserDetails userDetails = customUserDetailsService.loadUserByUsername("user@test.com");

        assertThat(userDetails.getUsername()).isEqualTo("user@test.com");
        assertThat(userDetails.getPassword()).isEqualTo("$2a$10$encodedPasswordHash");
        assertThat(userDetails.getAuthorities())
                .extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_USER");
        verify(memberRepository).findByMemberEmail("user@test.com");
    }

    @Test
    @DisplayName("존재하지 않는 이메일로 조회 시 UsernameNotFoundException이 발생한다")
    void loadUserByUsername_nonExistingEmail_throwsUsernameNotFoundException() {
        when(memberRepository.findByMemberEmail("unknown@test.com"))
                .thenReturn(Optional.empty());

        assertThatThrownBy(() -> customUserDetailsService.loadUserByUsername("unknown@test.com"))
                .isInstanceOf(UsernameNotFoundException.class)
                .hasMessage("회원을 찾을 수 없습니다.");

        verify(memberRepository).findByMemberEmail("unknown@test.com");
    }
}
