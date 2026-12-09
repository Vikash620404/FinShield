package com.finshield.audit;

import com.finshield.security.AuthUser;
import java.util.List;
import java.util.Map;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AuditController {

    private final AuditService audit;

    public AuditController(AuditService audit) {
        this.audit = audit;
    }

    @GetMapping("/api/audit")
    public List<Map<String, Object>> recent(@AuthenticationPrincipal AuthUser user) {
        return audit.recent(user.id());
    }
}
