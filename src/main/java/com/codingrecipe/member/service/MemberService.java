package com.codingrecipe.member.service;

import com.codingrecipe.member.dto.MemberDTO;
import com.codingrecipe.member.entity.MemberEntity;
import com.codingrecipe.member.exception.DuplicateEmailException;
import com.codingrecipe.member.exception.MemberNotFoundException;
import com.codingrecipe.member.repository.MemberRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class MemberService {

    private final MemberRepository memberRepository;
    private final PasswordEncoder passwordEncoder;

    @Transactional
    public Long save(MemberDTO memberDTO) {
        String normalizedEmail = memberDTO.getMemberEmail().trim();
        if (memberRepository.existsByMemberEmail(normalizedEmail)) {
            throw new DuplicateEmailException("이미 사용 중인 이메일입니다.");
        }
        String encodedPassword = passwordEncoder.encode(memberDTO.getMemberPassword());
        MemberEntity memberEntity = MemberEntity.toMemberEntity(memberDTO, encodedPassword);
        MemberEntity savedEntity = memberRepository.save(memberEntity);
        return savedEntity.getId();
    }

    public List<MemberDTO> findAll() {
        List<MemberEntity> memberEntityList = memberRepository.findAll();
        List<MemberDTO> memberDTOList = new ArrayList<>();
        for (MemberEntity memberEntity : memberEntityList) {
            memberDTOList.add(MemberDTO.toMemberDTO(memberEntity));
        }
        return memberDTOList;
    }

    public MemberDTO findById(Long id, String requesterEmail) {
        MemberEntity memberEntity = memberRepository.findById(id)
                .orElseThrow(() -> new MemberNotFoundException("회원을 찾을 수 없습니다."));
        if (!memberEntity.getMemberEmail().equals(requesterEmail)) {
            throw new AccessDeniedException("본인의 회원 정보만 조회할 수 있습니다.");
        }
        return MemberDTO.toMemberDTO(memberEntity);
    }

    public MemberDTO updateForm(String requesterEmail) {
        MemberEntity memberEntity = memberRepository.findByMemberEmail(requesterEmail)
                .orElseThrow(() -> new MemberNotFoundException("회원을 찾을 수 없습니다."));
        return MemberDTO.toMemberDTO(memberEntity);
    }

    @Transactional
    public Long update(MemberDTO memberDTO, String requesterEmail) {
        MemberEntity memberEntity = memberRepository.findByMemberEmail(requesterEmail)
                .orElseThrow(() -> new MemberNotFoundException("회원을 찾을 수 없습니다."));
        // 타인 ID로 변조된 요청 차단 (IDOR 방어)
        if (memberDTO.getId() != null && !memberEntity.getId().equals(memberDTO.getId())) {
            throw new AccessDeniedException("본인의 회원 정보만 수정할 수 있습니다.");
        }

        String encodedPassword = null;
        String rawPassword = memberDTO.getMemberPassword();
        if (rawPassword != null && !rawPassword.isEmpty()) {
            if (rawPassword.isBlank()) {
                throw new IllegalArgumentException("비밀번호는 공백만으로 구성할 수 없습니다.");
            }
            if (rawPassword.length() < MemberDTO.MIN_PASSWORD_LENGTH || rawPassword.length() > MemberDTO.MAX_PASSWORD_LENGTH) {
                throw new IllegalArgumentException("비밀번호는 8자 이상 64자 이하여야 합니다.");
            }
            encodedPassword = passwordEncoder.encode(rawPassword);
        }

        memberEntity.updateProfile(memberDTO.getMemberName().trim(), encodedPassword);
        return memberEntity.getId();
    }

    @Transactional
    public void deleteById(Long id, String requesterEmail) {
        MemberEntity memberEntity = memberRepository.findById(id)
                .orElseThrow(() -> new MemberNotFoundException("회원을 찾을 수 없습니다."));
        if (!memberEntity.getMemberEmail().equals(requesterEmail)) {
            throw new AccessDeniedException("본인의 계정만 삭제할 수 있습니다.");
        }
        memberRepository.delete(memberEntity);
    }

    public String emailCheck(String memberEmail) {
        if (memberEmail == null || memberEmail.trim().isEmpty()) {
            return null;
        }
        boolean exists = memberRepository.existsByMemberEmail(memberEmail.trim());
        return exists ? null : "ok";
    }
}
