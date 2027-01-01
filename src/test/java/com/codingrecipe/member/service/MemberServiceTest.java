package com.codingrecipe.member.service;

import com.codingrecipe.member.dto.MemberDTO;
import com.codingrecipe.member.entity.MemberEntity;
import com.codingrecipe.member.exception.DuplicateEmailException;
import com.codingrecipe.member.exception.MemberNotFoundException;
import com.codingrecipe.member.repository.MemberRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class MemberServiceTest {

    @Mock
    private MemberRepository memberRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @InjectMocks
    private MemberService memberService;

    private MemberEntity createMemberEntity(Long id, String email, String encodedPassword, String name) {
        MemberEntity entity = new MemberEntity();
        entity.setId(id);
        entity.setMemberEmail(email);
        entity.setMemberPassword(encodedPassword);
        entity.setMemberName(name);
        return entity;
    }

    @Test
    @DisplayName("회원가입 성공 시 BCrypt 인코딩을 호출하고 해시된 비밀번호로 저장한다")
    void save_validMember_encodesPasswordAndSavesEntity() {
        MemberDTO dto = new MemberDTO(null, "  user@test.com  ", "plainPassword123", "  홍길동  ");
        MemberEntity savedEntity = createMemberEntity(1L, "user@test.com", "$2a$10$encodedHash", "홍길동");

        when(memberRepository.existsByMemberEmail("user@test.com")).thenReturn(false);
        when(passwordEncoder.encode("plainPassword123")).thenReturn("$2a$10$encodedHash");
        when(memberRepository.save(any(MemberEntity.class))).thenReturn(savedEntity);

        Long savedId = memberService.save(dto);

        assertThat(savedId).isEqualTo(1L);
        verify(passwordEncoder).encode("plainPassword123");

        ArgumentCaptor<MemberEntity> captor = ArgumentCaptor.forClass(MemberEntity.class);
        verify(memberRepository).save(captor.capture());
        MemberEntity persisted = captor.getValue();
        assertThat(persisted.getMemberEmail()).isEqualTo("user@test.com");
        assertThat(persisted.getMemberPassword()).isEqualTo("$2a$10$encodedHash");
        assertThat(persisted.getMemberPassword()).isNotEqualTo("plainPassword123");
        assertThat(persisted.getMemberName()).isEqualTo("홍길동");
    }

    @Test
    @DisplayName("중복 이메일로 회원가입 시 DuplicateEmailException이 발생한다")
    void save_duplicateEmail_throwsDuplicateEmailException() {
        MemberDTO dto = new MemberDTO(null, "dup@test.com", "plainPassword123", "중복회원");
        when(memberRepository.existsByMemberEmail("dup@test.com")).thenReturn(true);

        assertThatThrownBy(() -> memberService.save(dto))
                .isInstanceOf(DuplicateEmailException.class)
                .hasMessage("이미 사용 중인 이메일입니다.");

        verify(passwordEncoder, never()).encode(anyString());
        verify(memberRepository, never()).save(any(MemberEntity.class));
    }

    @Test
    @DisplayName("전체 목록 조회 시 모든 DTO의 비밀번호는 null로 반환된다")
    void findAll_returnsMemberDTOListWithNullPasswords() {
        MemberEntity first = createMemberEntity(1L, "one@test.com", "$2a$10$hash1", "회원1");
        MemberEntity second = createMemberEntity(2L, "two@test.com", "$2a$10$hash2", "회원2");
        when(memberRepository.findAll()).thenReturn(Arrays.asList(first, second));

        List<MemberDTO> result = memberService.findAll();

        assertThat(result).hasSize(2);
        assertThat(result).extracting(MemberDTO::getMemberEmail)
                .containsExactly("one@test.com", "two@test.com");
        assertThat(result).extracting(MemberDTO::getMemberPassword)
                .containsOnlyNulls();
    }

    @Test
    @DisplayName("본인 ID 상세 조회 시 비밀번호가 null인 MemberDTO를 반환한다")
    void findById_ownMember_returnsMemberDTOWithNullPassword() {
        MemberEntity entity = createMemberEntity(1L, "me@test.com", "$2a$10$secretHash", "본인");
        when(memberRepository.findById(1L)).thenReturn(Optional.of(entity));

        MemberDTO result = memberService.findById(1L, "me@test.com");

        assertThat(result.getId()).isEqualTo(1L);
        assertThat(result.getMemberEmail()).isEqualTo("me@test.com");
        assertThat(result.getMemberName()).isEqualTo("본인");
        assertThat(result.getMemberPassword()).isNull();
    }

    @Test
    @DisplayName("존재하지 않는 ID 상세 조회 시 MemberNotFoundException이 발생한다")
    void findById_nonExistingId_throwsMemberNotFoundException() {
        when(memberRepository.findById(999L)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> memberService.findById(999L, "me@test.com"))
                .isInstanceOf(MemberNotFoundException.class);
    }

    @Test
    @DisplayName("타인 ID 상세 조회 시 AccessDeniedException이 발생한다 (IDOR 방어)")
    void findById_otherMemberId_throwsAccessDeniedException() {
        MemberEntity other = createMemberEntity(2L, "other@test.com", "$2a$10$otherHash", "타인");
        when(memberRepository.findById(2L)).thenReturn(Optional.of(other));

        assertThatThrownBy(() -> memberService.findById(2L, "me@test.com"))
                .isInstanceOf(AccessDeniedException.class);
    }

    @Test
    @DisplayName("수정 폼 조회 시 비밀번호가 null인 본인 정보를 반환한다")
    void updateForm_existingEmail_returnsMemberDTOWithNullPassword() {
        MemberEntity entity = createMemberEntity(1L, "me@test.com", "$2a$10$secretHash", "본인");
        when(memberRepository.findByMemberEmail("me@test.com")).thenReturn(Optional.of(entity));

        MemberDTO result = memberService.updateForm("me@test.com");

        assertThat(result.getId()).isEqualTo(1L);
        assertThat(result.getMemberEmail()).isEqualTo("me@test.com");
        assertThat(result.getMemberName()).isEqualTo("본인");
        assertThat(result.getMemberPassword()).isNull();
    }

    @Test
    @DisplayName("수정 폼 조회 시 회원이 없으면 MemberNotFoundException이 발생한다")
    void updateForm_nonExistingEmail_throwsMemberNotFoundException() {
        when(memberRepository.findByMemberEmail("missing@test.com")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> memberService.updateForm("missing@test.com"))
                .isInstanceOf(MemberNotFoundException.class);
    }

    @Test
    @DisplayName("회원 수정 시 새 비밀번호를 입력하면 재암호화하여 프로필을 갱신한다")
    void update_withNewPassword_reEncodesPasswordAndUpdatesProfile() {
        MemberEntity entity = createMemberEntity(1L, "me@test.com", "$2a$10$oldHash", "기존이름");
        MemberDTO updateDTO = new MemberDTO(1L, "me@test.com", "newPassword123", "  새이름  ");

        when(memberRepository.findByMemberEmail("me@test.com")).thenReturn(Optional.of(entity));
        when(passwordEncoder.encode("newPassword123")).thenReturn("$2a$10$newEncodedHash");

        Long updatedId = memberService.update(updateDTO, "me@test.com");

        assertThat(updatedId).isEqualTo(1L);
        assertThat(entity.getMemberName()).isEqualTo("새이름");
        assertThat(entity.getMemberPassword()).isEqualTo("$2a$10$newEncodedHash");
        verify(passwordEncoder).encode("newPassword123");
    }

    @Test
    @DisplayName("회원 수정 시 비밀번호를 미입력하면 기존 해시를 유지한다")
    void update_withoutPassword_keepsExistingPasswordHash() {
        MemberEntity entity = createMemberEntity(1L, "me@test.com", "$2a$10$existingHash", "기존이름");
        MemberDTO updateDTO = new MemberDTO(1L, "me@test.com", "", "변경된이름");

        when(memberRepository.findByMemberEmail("me@test.com")).thenReturn(Optional.of(entity));

        Long updatedId = memberService.update(updateDTO, "me@test.com");

        assertThat(updatedId).isEqualTo(1L);
        assertThat(entity.getMemberName()).isEqualTo("변경된이름");
        assertThat(entity.getMemberPassword()).isEqualTo("$2a$10$existingHash");
        verify(passwordEncoder, never()).encode(anyString());
    }

    @Test
    @DisplayName("타인 ID로 회원 수정 요청 시 AccessDeniedException이 발생한다 (IDOR 방어)")
    void update_otherMemberId_throwsAccessDeniedException() {
        MemberEntity entity = createMemberEntity(1L, "me@test.com", "$2a$10$existingHash", "본인");
        MemberDTO forgedDTO = new MemberDTO(2L, "other@test.com", "newPassword123", "변조시도");

        when(memberRepository.findByMemberEmail("me@test.com")).thenReturn(Optional.of(entity));

        assertThatThrownBy(() -> memberService.update(forgedDTO, "me@test.com"))
                .isInstanceOf(AccessDeniedException.class);

        verify(passwordEncoder, never()).encode(anyString());
    }

    @Test
    @DisplayName("회원 수정 시 공백만으로 구성된 8자 이상 비밀번호이면 IllegalArgumentException이 발생한다")
    void update_blankOnlyPassword_throwsIllegalArgumentException() {
        MemberEntity entity = createMemberEntity(1L, "me@test.com", "$2a$10$existingHash", "본인");
        MemberDTO updateDTO = new MemberDTO(1L, "me@test.com", "        ", "본인");

        when(memberRepository.findByMemberEmail("me@test.com")).thenReturn(Optional.of(entity));

        assertThatThrownBy(() -> memberService.update(updateDTO, "me@test.com"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("비밀번호는 공백만으로 구성할 수 없습니다.");

        verify(passwordEncoder, never()).encode(anyString());
    }

    @Test
    @DisplayName("회원 수정 시 비밀번호가 7자(최소 길이 미만)이면 IllegalArgumentException이 발생한다")
    void update_passwordLength7_throwsIllegalArgumentException() {
        MemberEntity entity = createMemberEntity(1L, "me@test.com", "$2a$10$existingHash", "본인");
        MemberDTO updateDTO = new MemberDTO(1L, "me@test.com", "1234567", "본인");

        when(memberRepository.findByMemberEmail("me@test.com")).thenReturn(Optional.of(entity));

        assertThatThrownBy(() -> memberService.update(updateDTO, "me@test.com"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("비밀번호는 8자 이상 64자 이하여야 합니다.");

        verify(passwordEncoder, never()).encode(anyString());
    }

    @Test
    @DisplayName("회원 수정 시 비밀번호가 65자(최대 길이 초과)이면 IllegalArgumentException이 발생한다")
    void update_passwordLength65_throwsIllegalArgumentException() {
        MemberEntity entity = createMemberEntity(1L, "me@test.com", "$2a$10$existingHash", "본인");
        String tooLongPassword = "a".repeat(65);
        MemberDTO updateDTO = new MemberDTO(1L, "me@test.com", tooLongPassword, "본인");

        when(memberRepository.findByMemberEmail("me@test.com")).thenReturn(Optional.of(entity));

        assertThatThrownBy(() -> memberService.update(updateDTO, "me@test.com"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("비밀번호는 8자 이상 64자 이하여야 합니다.");

        verify(passwordEncoder, never()).encode(anyString());
    }

    @Test
    @DisplayName("본인 계정 삭제 시 엔티티를 삭제한다")
    void deleteById_ownAccount_deletesMemberEntity() {
        MemberEntity entity = createMemberEntity(1L, "me@test.com", "$2a$10$existingHash", "본인");
        when(memberRepository.findById(1L)).thenReturn(Optional.of(entity));

        memberService.deleteById(1L, "me@test.com");

        verify(memberRepository).delete(entity);
    }

    @Test
    @DisplayName("존재하지 않는 ID 삭제 요청 시 MemberNotFoundException이 발생한다")
    void deleteById_nonExistingId_throwsMemberNotFoundException() {
        when(memberRepository.findById(999L)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> memberService.deleteById(999L, "me@test.com"))
                .isInstanceOf(MemberNotFoundException.class);

        verify(memberRepository, never()).delete(any(MemberEntity.class));
    }

    @Test
    @DisplayName("타인 ID 삭제 요청 시 AccessDeniedException이 발생한다 (IDOR 방어)")
    void deleteById_otherMemberId_throwsAccessDeniedException() {
        MemberEntity other = createMemberEntity(2L, "other@test.com", "$2a$10$otherHash", "타인");
        when(memberRepository.findById(2L)).thenReturn(Optional.of(other));

        assertThatThrownBy(() -> memberService.deleteById(2L, "me@test.com"))
                .isInstanceOf(AccessDeniedException.class);

        verify(memberRepository, never()).delete(any(MemberEntity.class));
    }

    @Test
    @DisplayName("사용 가능한 이메일 중복체크 시 ok를 반환한다")
    void emailCheck_availableEmail_returnsOk() {
        when(memberRepository.existsByMemberEmail("new@test.com")).thenReturn(false);

        String result = memberService.emailCheck("  new@test.com  ");

        assertThat(result).isEqualTo("ok");
        verify(memberRepository).existsByMemberEmail("new@test.com");
    }

    @Test
    @DisplayName("이미 존재하는 이메일 중복체크 시 null을 반환한다")
    void emailCheck_existingEmail_returnsNull() {
        when(memberRepository.existsByMemberEmail("dup@test.com")).thenReturn(true);

        String result = memberService.emailCheck("dup@test.com");

        assertThat(result).isNull();
    }

    @Test
    @DisplayName("null 또는 공백 이메일 중복체크 시 DB 조회 없이 null을 반환한다")
    void emailCheck_nullOrBlank_returnsNull() {
        assertThat(memberService.emailCheck(null)).isNull();
        assertThat(memberService.emailCheck("")).isNull();
        assertThat(memberService.emailCheck("   ")).isNull();
        verifyNoInteractions(memberRepository);
    }

    @Test
    @DisplayName("MemberDTO.toString() 출력에는 비밀번호가 포함되지 않는다")
    void memberDtoToString_doesNotContainPassword() {
        MemberDTO dto = new MemberDTO(1L, "me@test.com", "SuperSecretPass123!", "본인");

        String text = dto.toString();

        assertThat(text).contains("me@test.com");
        assertThat(text).contains("본인");
        assertThat(text).doesNotContain("SuperSecretPass123!");
        assertThat(text).doesNotContain("memberPassword");
    }
}
