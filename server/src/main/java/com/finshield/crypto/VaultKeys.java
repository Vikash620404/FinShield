package com.finshield.crypto;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Symmetric keys for the Card Vault, each with one purpose (PCI DSS 3.6 / 3.7):
 *
 *   dek-N.key      AES-256 data-encryption keys (a keyring). New cards use the highest N;
 *                  every card row stores the kid that encrypted it, so old keys keep working
 *                  until scripts/rotate-dek.ps1 re-encrypts everything with a new one.
 *   pan-hmac.key   HMAC-SHA256 key for card fingerprints (duplicate check without decrypting).
 *
 * The keyring is re-read from disk when a newer or unknown kid shows up, so a rotation run
 * by the script is picked up by a server that is already running.
 */
@Component
public class VaultKeys {

    private static final Logger log = LoggerFactory.getLogger(VaultKeys.class);
    private static final Pattern DEK_FILE = Pattern.compile("dek-(\\d+)\\.key");

    private final Path dir;
    private final Map<String, SecretKey> deks = new ConcurrentHashMap<>();
    private final SecretKey hmacKey;
    private volatile int activeVersion;

    public VaultKeys(ServerKeys serverKeys) throws IOException {
        this.dir = serverKeys.keysDir();
        this.hmacKey = new SecretKeySpec(loadOrCreate(dir.resolve("pan-hmac.key")), "HmacSHA256");
        reload();
        if (deks.isEmpty()) {
            createDek(1);
            reload();
        }
    }

    /** kid of the key that encrypts new data, e.g. "dek-3". Picks up keys added on disk. */
    public String activeKid() {
        reload();
        return "dek-" + activeVersion;
    }

    public SecretKey dek(String kid) {
        SecretKey key = deks.get(kid);
        if (key == null) {
            reload();
            key = deks.get(kid);
        }
        if (key == null) {
            throw new IllegalStateException("Unknown data-encryption key " + kid);
        }
        return key;
    }

    /** Creates dek-(N+1) and makes it the active key. Returns its kid. */
    public synchronized String rotate() throws IOException {
        reload();
        int next = activeVersion + 1;
        createDek(next);
        reload();
        log.info("Created data-encryption key dek-{}", next);
        return "dek-" + next;
    }

    /** HMAC-SHA256 of the card number, hex. The same card always gives the same value. */
    public String fingerprint(byte[] pan) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(hmacKey);
            return HexFormat.of().formatHex(mac.doFinal(pan));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private synchronized void reload() {
        int highest = 0;
        try (DirectoryStream<Path> files = Files.newDirectoryStream(dir, "dek-*.key")) {
            for (Path f : files) {
                Matcher m = DEK_FILE.matcher(f.getFileName().toString());
                if (!m.matches()) {
                    continue;
                }
                int version = Integer.parseInt(m.group(1));
                deks.computeIfAbsent("dek-" + version, k -> new SecretKeySpec(read(f), "AES"));
                highest = Math.max(highest, version);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        activeVersion = highest;
    }

    private void createDek(int version) throws IOException {
        SecretFiles.writeSecretText(dir.resolve("dek-" + version + ".key"),
                Base64.getEncoder().encodeToString(Random.bytes(32)) + "\n");
    }

    private static byte[] loadOrCreate(Path file) throws IOException {
        if (!Files.exists(file)) {
            SecretFiles.writeSecretText(file, Base64.getEncoder().encodeToString(Random.bytes(32)) + "\n");
            log.info("Generated {}", file.getFileName());
        }
        return read(file);
    }

    private static byte[] read(Path file) {
        byte[] key;
        try {
            key = Base64.getDecoder().decode(Files.readString(file, StandardCharsets.US_ASCII).strip());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        if (key.length != 32) {
            throw new IllegalStateException(file.getFileName() + " must hold a 32-byte key");
        }
        return key;
    }
}
