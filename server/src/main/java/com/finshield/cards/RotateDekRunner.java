package com.finshield.cards;

import com.finshield.audit.AuditService;
import com.finshield.crypto.VaultKeys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.stereotype.Component;

/**
 * Key rotation (PCI DSS 3.6 / 3.7), started by scripts/rotate-dek.ps1 with
 * --finshield.rotate-dek=true and no web server: creates dek-(N+1), re-encrypts every card
 * with it, then exits. A server already running picks up the new key on its next card operation.
 */
@Component
@ConditionalOnProperty(name = "finshield.rotate-dek", havingValue = "true")
public class RotateDekRunner implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(RotateDekRunner.class);

    private final VaultKeys keys;
    private final CardService cards;
    private final AuditService audit;
    private final ConfigurableApplicationContext context;

    public RotateDekRunner(VaultKeys keys, CardService cards, AuditService audit,
                           ConfigurableApplicationContext context) {
        this.keys = keys;
        this.cards = cards;
        this.audit = audit;
        this.context = context;
    }

    @Override
    public void run(ApplicationArguments args) throws Exception {
        String kid = keys.rotate();
        int count = cards.reencryptAll(kid);
        audit.record(null, "dek_rotated", null, java.util.Map.of("kid", kid, "cards", count));
        log.info("Rotation done: active key is now {}, {} card(s) re-encrypted.", kid, count);
        System.exit(SpringApplication.exit(context, () -> 0));
    }
}
