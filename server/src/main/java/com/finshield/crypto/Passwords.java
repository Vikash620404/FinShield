package com.finshield.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import org.bouncycastle.crypto.generators.SCrypt;

/** Password hashing with scrypt (N=16384, r=8, p=1), 16-byte random salt, 64-byte output. */
public final class Passwords {

    private static final int N = 16384;
    private static final int R = 8;
    private static final int P = 1;
    private static final int KEY_LENGTH = 64;
    private static final int SALT_LENGTH = 16;
    private static final int MAX_LENGTH = 128; // bounds hashing cost per request

    public record Hash(String hash, String salt) {}

    private Passwords() {}

    public static Hash hash(String password) {
        byte[] salt = Random.bytes(SALT_LENGTH);
        return new Hash(b64(derive(password, salt)), b64(salt));
    }

    public static boolean verify(String password, Hash stored) {
        byte[] expected = Base64.getDecoder().decode(stored.hash());
        byte[] actual = derive(password, Base64.getDecoder().decode(stored.salt()));
        return MessageDigest.isEqual(expected, actual); // constant-time compare
    }

    /** PCI DSS 8.3.6: at least 12 characters, with both letters and digits. Returns null when OK. */
    public static String policyViolation(String password, int minLength) {
        if (password == null || password.length() < minLength) {
            return "Password must be at least " + minLength + " characters";
        }
        if (password.length() > MAX_LENGTH) {
            return "Password must be at most " + MAX_LENGTH + " characters";
        }
        boolean letter = password.chars().anyMatch(Character::isLetter);
        boolean digit = password.chars().anyMatch(Character::isDigit);
        if (!letter || !digit) {
            return "Password must contain both letters and numbers";
        }
        return null;
    }

    private static byte[] derive(String password, byte[] salt) {
        return SCrypt.generate(password.getBytes(StandardCharsets.UTF_8), salt, N, R, P, KEY_LENGTH);
    }

    private static String b64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }
}
