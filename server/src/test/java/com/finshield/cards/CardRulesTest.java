package com.finshield.cards;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class CardRulesTest {

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    @Test
    void luhnAcceptsKnownTestCardsAndRejectsTypos() {
        assertThat(CardRules.luhn(b("4242424242424242"))).isTrue();
        assertThat(CardRules.luhn(b("5555555555554444"))).isTrue();
        assertThat(CardRules.luhn(b("378282246310005"))).isTrue();
        assertThat(CardRules.luhn(b("4242424242424241"))).isFalse();
        assertThat(CardRules.luhn(b("42424242424242a2"))).isFalse();
        assertThat(CardRules.luhn(b(""))).isFalse();
    }

    @Test
    void brandDetection() {
        assertThat(CardRules.brand(b("4242424242424242"))).isEqualTo("visa");
        assertThat(CardRules.brand(b("5555555555554444"))).isEqualTo("mastercard");
        assertThat(CardRules.brand(b("2223003122003222"))).isEqualTo("mastercard");
        assertThat(CardRules.brand(b("378282246310005"))).isEqualTo("amex");
        assertThat(CardRules.brand(b("6011111111111117"))).isEqualTo("discover");
        assertThat(CardRules.brand(b("6522000000000000"))).isEqualTo("rupay");
        assertThat(CardRules.brand(b("3530111333300000"))).isEqualTo("jcb");
        assertThat(CardRules.brand(b("36227206271667"))).isEqualTo("diners");
    }

    @Test
    void maskShowsAtMostFirstSixAndLastFour() {
        assertThat(CardService.mask("424242", "4242", 16)).isEqualTo("4242 42•• •••• 4242");
        assertThat(CardService.mask("378282", "0005", 15)).isEqualTo("3782 82•••• •0005");
    }
}
