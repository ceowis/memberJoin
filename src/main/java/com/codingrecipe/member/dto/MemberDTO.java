package com.codingrecipe.member.dto;

import com.codingrecipe.member.entity.MemberEntity;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.ToString;

import javax.validation.constraints.Email;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.Size;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@ToString(exclude = "memberPassword")
public class MemberDTO {

    public static final int MIN_PASSWORD_LENGTH = 8;
    public static final int MAX_PASSWORD_LENGTH = 64;

    public interface Save {}

    public interface Update {}

    private Long id;

    @NotBlank(groups = Save.class, message = "이메일은 필수입니다.")
    @Email(groups = Save.class, message = "올바른 이메일 형식이 아닙니다.")
    private String memberEmail;

    @NotBlank(groups = Save.class, message = "비밀번호는 필수입니다.")
    @Size(min = MIN_PASSWORD_LENGTH, max = MAX_PASSWORD_LENGTH, groups = Save.class, message = "비밀번호는 8자 이상 64자 이하여야 합니다.")
    private String memberPassword;

    @NotBlank(groups = {Save.class, Update.class}, message = "이름은 필수입니다.")
    @Size(max = 50, groups = {Save.class, Update.class}, message = "이름은 50자 이하여야 합니다.")
    private String memberName;

    public static MemberDTO toMemberDTO(MemberEntity memberEntity) {
        MemberDTO memberDTO = new MemberDTO();
        memberDTO.setId(memberEntity.getId());
        memberDTO.setMemberEmail(memberEntity.getMemberEmail());
        // 비밀번호(해시 포함)는 뷰·DTO로 절대 노출하지 않음
        memberDTO.setMemberPassword(null);
        memberDTO.setMemberName(memberEntity.getMemberName());
        return memberDTO;
    }
}
