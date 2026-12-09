package com.finshield.crypto;

import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** AES-256-GCM with a fresh random 12-byte IV for every encryption and a 128-bit tag. */
public final class Aes {

    public static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    public record Sealed(byte[] iv, byte[] ct) {}

    private Aes() {}

    public static Sealed encrypt(SecretKey key, byte[] plaintext, byte[] aad) {
        byte[] iv = Random.bytes(IV_BYTES); // never reused: a new IV every call
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            c.updateAAD(aad);
            return new Sealed(iv, c.doFinal(plaintext));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM encryption failed", e);
        }
    }

    /** Throws GeneralSecurityException (AEADBadTagException) if the ciphertext, IV, key or AAD is wrong. */
    public static byte[] decrypt(SecretKey key, byte[] iv, byte[] ct, byte[] aad) throws GeneralSecurityException {
        if (iv.length != IV_BYTES) {
            throw new GeneralSecurityException("Bad IV length");
        }
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
        c.updateAAD(aad);
        return c.doFinal(ct);
    }
}
