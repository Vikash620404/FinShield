/// PCI DSS v4.0 requirements FinShield addresses (design doc section 7), for the Security Center checklist.
/// Requirement numbers should be checked against the official PCI SSC document before presenting them.
enum ReqStatus { implemented, partial }

class PciRequirement {
  const PciRequirement(this.id, this.title, this.how, this.status, this.module);

  final String id;
  final String title;
  final String how;
  final ReqStatus status;
  final String module;
}

const pciRequirements = [
  PciRequirement(
    '3.2.1',
    'Keep stored account data to a minimum',
    'Only token, BIN, last 4, expiry, holder and the encrypted PAN are stored',
    ReqStatus.implemented,
    'Card Vault',
  ),
  PciRequirement(
    '3.3.1',
    'No sensitive authentication data after authorization',
    'CVV is format-checked in memory and dropped; no CVV column exists. The scanner flags CVV and track data.',
    ReqStatus.implemented,
    'Card Vault · PCI Scanner',
  ),
  PciRequirement(
    '3.4.1',
    'Mask PAN when displayed',
    'Cards always show at most first 6 / last 4; the scanner masks PANs in pasted text',
    ReqStatus.implemented,
    'Card Vault · PCI Scanner',
  ),
  PciRequirement(
    '3.5.1',
    'Render PAN unreadable wherever stored',
    'AES-256-GCM with a fresh IV per record; AAD binds the ciphertext to card + user',
    ReqStatus.implemented,
    'Card Vault',
  ),
  PciRequirement(
    '3.6 / 3.7',
    'Protect and manage cryptographic keys',
    'Keys split by purpose, owner-only files, DEK versioning (kid) and a rotation script; no HSM',
    ReqStatus.partial,
    'Server',
  ),
  PciRequirement(
    '4.2.1',
    'Strong cryptography for PAN in transit',
    'HTTPS with certificate pinning, plus the app-level AES + RSA envelope for card data',
    ReqStatus.implemented,
    'Settings · Card Vault',
  ),
  PciRequirement(
    '6.2.4',
    'Prevent common software attacks',
    'Parameterised SQL, fixed JWT algorithm, input validation, security headers; attacks demonstrated in the Attack lab',
    ReqStatus.implemented,
    'Server · Crypto Playground',
  ),
  PciRequirement(
    '7.2',
    'Least-privilege access',
    'Every query is scoped to the signed-in user; others get 404',
    ReqStatus.implemented,
    'Server',
  ),
  PciRequirement(
    '8.2.8',
    'Re-authenticate after 15 minutes idle',
    'App idle timer signs you out after 15 minutes',
    ReqStatus.implemented,
    'Session',
  ),
  PciRequirement(
    '8.3.4',
    'Lock out after repeated failures',
    'Account locks after 6 failures for 30 minutes; login rate limit',
    ReqStatus.implemented,
    'Server',
  ),
  PciRequirement(
    '8.3.6',
    'Passwords of 12+ characters with letters and numbers',
    'Enforced in the app and on the server',
    ReqStatus.implemented,
    'Sign up',
  ),
  PciRequirement(
    '8.4 / 8.5',
    'Multi-factor authentication',
    'Password to sign in, plus fingerprint / face / screen lock to reopen the app. The second factor is checked '
        'on the device, not by the server, so this is partial.',
    ReqStatus.partial,
    'Session',
  ),
  PciRequirement(
    '8.6.2',
    'No hard-coded system passwords',
    'Secrets live in owner-only files; the scanner flags hard-coded ones',
    ReqStatus.implemented,
    'Server · PCI Scanner',
  ),
  PciRequirement(
    '10.2',
    'Audit logs',
    'Logins, card add / charge / delete, P2P and offline events, token reuse; last 4 only',
    ReqStatus.implemented,
    'Security Center',
  ),
];
