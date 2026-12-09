package com.finshield.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class PasswordsTest {

    @Test
    void hashVerifiesOnlyTheRightPassword() {
        Passwords.Hash h = Passwords.hash("CorrectHorse42battery");
        assertThat(Passwords.verify("CorrectHorse42battery", h)).isTrue();
        assertThat(Passwords.verify("CorrectHorse42batterz", h)).isFalse();
    }

    @Test
    void samePasswordGetsADifferentSaltAndHash() {
        Passwords.Hash a = Passwords.hash("CorrectHorse42battery");
        Passwords.Hash b = Passwords.hash("CorrectHorse42battery");
        assertThat(a.salt()).isNotEqualTo(b.salt());
        assertThat(a.hash()).isNotEqualTo(b.hash());
    }

    @Test
    void policyNeedsTwelveCharsWithLettersAndDigits() {
        assertThat(Passwords.policyViolation("short1", 12)).isNotNull();
        assertThat(Passwords.policyViolation("onlylettershere", 12)).isNotNull();
        assertThat(Passwords.policyViolation("123456789012345", 12)).isNotNull();
        assertThat(Passwords.policyViolation("letters12345", 12)).isNull();
    }
}
