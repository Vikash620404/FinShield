package com.finshield.cards;

import java.time.YearMonth;
import java.time.ZoneOffset;

/** Card number checks: Luhn checksum, brand detection by IIN range, CVV length, expiry. */
public final class CardRules {

    private CardRules() {}

    /** True when the digits pass the Luhn (mod 10) checksum. */
    public static boolean luhn(byte[] digits) {
        int sum = 0;
        boolean dbl = false;
        for (int i = digits.length - 1; i >= 0; i--) {
            int d = digits[i] - '0';
            if (d < 0 || d > 9) {
                return false;
            }
            if (dbl) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            sum += d;
            dbl = !dbl;
        }
        return digits.length > 0 && sum % 10 == 0;
    }

    /** Brand from the first digits. Unknown brands are allowed if the number is otherwise valid. */
    public static String brand(byte[] pan) {
        int p2 = prefix(pan, 2);
        int p3 = prefix(pan, 3);
        int p4 = prefix(pan, 4);
        int p6 = prefix(pan, 6);
        if (pan[0] == '4') {
            return "visa";
        }
        if ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720)) {
            return "mastercard";
        }
        if (p2 == 34 || p2 == 37) {
            return "amex";
        }
        if ((p6 >= 508500 && p6 <= 508999) || (p6 >= 606985 && p6 <= 607984)
                || (p6 >= 608001 && p6 <= 608500) || (p6 >= 652150 && p6 <= 653149)) {
            return "rupay";
        }
        if (p4 == 6011 || p2 == 65 || (p3 >= 644 && p3 <= 649)) {
            return "discover";
        }
        if (p4 >= 3528 && p4 <= 3589) {
            return "jcb";
        }
        if (p2 == 36 || p2 == 38 || (p3 >= 300 && p3 <= 305)) {
            return "diners";
        }
        return "card";
    }

    public static int cvvLength(String brand) {
        return "amex".equals(brand) ? 4 : 3;
    }

    /** A card is valid through the last day of its expiry month. */
    public static boolean expired(int month, int year) {
        return YearMonth.of(year, month).isBefore(YearMonth.now(ZoneOffset.UTC));
    }

    private static int prefix(byte[] pan, int n) {
        int v = 0;
        for (int i = 0; i < n && i < pan.length; i++) {
            v = v * 10 + (pan[i] - '0');
        }
        return v;
    }
}
