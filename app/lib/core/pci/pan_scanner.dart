import 'dart:convert';
import 'dart:typed_data';

import '../crypto/attacks.dart';
import '../crypto/bytes.dart';
import '../crypto/hybrid.dart' show AesGcm, SecureBytes;
import '../crypto/jwt.dart';
import 'card_utils.dart';

enum Severity { critical, high, medium, low }

/// One thing the scanner found, with where it is and which PCI DSS requirement it breaks.
class Finding {
  Finding({
    required this.kind,
    required this.severity,
    required this.requirement,
    required this.title,
    required this.detail,
    required this.start,
    required this.end,
    required this.preview,
    this.redactable = true,
  });

  final String kind;
  final Severity severity;
  final String requirement;
  final String title;
  final String detail;
  final int start;
  final int end;

  /// A safe preview: never the full card number or secret.
  final String preview;

  /// Whether the redacted copy replaces this range.
  final bool redactable;
}

enum RedactMode { mask, encrypt }

class ScanReport {
  ScanReport(this.text, this.findings);

  final String text;
  final List<Finding> findings;

  int count(Severity s) => findings.where((f) => f.severity == s).length;
  bool get clean => findings.isEmpty;
}

/// The redacted copy plus, in encrypt mode, the AES key that can restore the card numbers.
class Redaction {
  Redaction(this.text, this.key);

  final String text;
  final Uint8List? key;
}

/// Finds cardholder data and secrets in text (design doc module 6).
class PciScanner {
  PciScanner._();

  // Card numbers: 13-19 digits, optionally separated by single spaces or dashes.
  static final _pan = RegExp(r'(?<![\d])\d(?:[ -]?\d){12,18}(?![\d])');
  static final _cvv = RegExp(
    r'\b(cvv2?|cvc2?|cid|csc|cav2|security\s*code|card\s*verification(?:\s*value)?)\b\s*[:=#-]?\s*(\d{3,4})\b',
    caseSensitive: false,
  );
  static final _track1 = RegExp(r'%B\d{13,19}\^[^\^\n]{2,26}\^\d{4}[^?\n]{0,79}\??');
  static final _track2 = RegExp(r';?\d{13,19}=\d{4}\d{3,}[^?\s]{0,30}\??');
  static final _jwt = RegExp(r'eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*');
  static final _privateKey = RegExp(
    r'-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----[\s\S]*?(?:-----END \1-----|$)',
  );
  static final _aws = RegExp(r'\b(AKIA|ASIA)[0-9A-Z]{16}\b');
  static final _stripe = RegExp(r'\b[sr]k_live_[0-9A-Za-z]{16,}\b');
  static final _assignedSecret = RegExp(
    // No leading \b, so prefixed names like db_password or STRIPE_SECRET also match.
    r'''(?<![A-Za-z0-9])(password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["']?(?!\[)([^\s"',;]{6,})''',
    caseSensitive: false,
  );

  static ScanReport scan(String text) {
    final findings = <Finding>[];

    for (final m in _track1.allMatches(text)) {
      findings.add(
        Finding(
          kind: 'track1',
          severity: Severity.critical,
          requirement: '3.3.1',
          title: 'Magnetic-stripe track 1 data',
          detail: 'Full track data (name, card number, service code) must never be stored after authorization.',
          start: m.start,
          end: m.end,
          preview: '%B${_maskDigits(RegExp(r'\d{13,19}').firstMatch(m[0]!)?[0] ?? '')}^…',
        ),
      );
    }
    for (final m in _track2.allMatches(text)) {
      final digits = RegExp(r'\d{13,19}').firstMatch(m[0]!)?[0] ?? '';
      if (!CardUtils.luhn(digits)) continue;
      findings.add(
        Finding(
          kind: 'track2',
          severity: Severity.critical,
          requirement: '3.3.1',
          title: 'Magnetic-stripe track 2 data',
          detail: 'Track 2 (card number, expiry, service code, discretionary data) is sensitive authentication data.',
          start: m.start,
          end: m.end,
          preview: '${_maskDigits(digits)}=…',
        ),
      );
    }
    for (final m in _pan.allMatches(text)) {
      final digits = CardUtils.digitsOnly(m[0]!);
      if (digits.length < 13 || !CardUtils.luhn(digits)) continue;
      final brand = CardUtils.brand(digits);
      if (brand == CardBrand.card) continue; // Luhn alone matches 1 in 10 random numbers
      findings.add(
        Finding(
          kind: 'pan',
          severity: Severity.critical,
          requirement: '3.4.1 / 3.5.1',
          title: '${brand.label} card number (PAN)',
          detail: 'A full card number in clear text. Display at most the first 6 / last 4; store it only encrypted.',
          start: m.start,
          end: m.end,
          preview: _maskDigits(digits),
        ),
      );
    }
    for (final m in _cvv.allMatches(text)) {
      final value = m.group(2)!;
      final start = m.start + m[0]!.lastIndexOf(value);
      findings.add(
        Finding(
          kind: 'cvv',
          severity: Severity.critical,
          requirement: '3.3.1',
          title: 'Card security code (CVV/CVC)',
          detail: 'Security codes are sensitive authentication data and may never be stored after authorization.',
          start: start,
          end: start + value.length,
          preview: '${m.group(1)} ${'•' * value.length}',
        ),
      );
    }
    for (final m in _privateKey.allMatches(text)) {
      findings.add(
        Finding(
          kind: 'private_key',
          severity: Severity.critical,
          requirement: '3.6.1',
          title: 'Private key (${m.group(1)!.toLowerCase()})',
          detail: 'Keys must be stored in a KMS, HSM or secure keystore, never in text files, chats or code.',
          start: m.start,
          end: m.end,
          preview: '-----BEGIN ${m.group(1)}----- …',
        ),
      );
    }
    for (final m in _aws.allMatches(text)) {
      findings.add(_secret('aws_key', 'AWS access key id', m.start, m.end, '${m[0]!.substring(0, 6)}…'));
    }
    for (final m in _stripe.allMatches(text)) {
      findings.add(_secret('stripe_key', 'Live payment API key', m.start, m.end, '${m[0]!.substring(0, 8)}…'));
    }
    for (final m in _assignedSecret.allMatches(text)) {
      final value = m.group(2)!;
      if (value.startsWith('eyJ')) continue; // reported as a JWT below
      final start = m.start + m[0]!.lastIndexOf(value);
      findings.add(
        _secret(
          'hardcoded_secret',
          'Hard-coded ${m.group(1)!.toLowerCase()}',
          start,
          start + value.length,
          '${m.group(1)}=${value.substring(0, 2)}…',
        ),
      );
    }
    for (final m in _jwt.allMatches(text)) {
      findings.addAll(_checkJwt(m[0]!, m.start, m.end));
    }

    findings.sort(
      (a, b) => a.severity.index != b.severity.index ? a.severity.index - b.severity.index : a.start - b.start,
    );
    return ScanReport(text, findings);
  }

  static List<Finding> _checkJwt(String token, int start, int end) {
    final DecodedJwt jwt;
    try {
      jwt = DecodedJwt.parse(token);
    } on FormatException {
      return const [];
    }
    final out = <Finding>[];
    Finding f(Severity s, String req, String title, String detail, {bool redact = true}) => Finding(
      kind: 'jwt',
      severity: s,
      requirement: req,
      title: title,
      detail: detail,
      start: start,
      end: end,
      preview: '${token.substring(0, 16)}…',
      redactable: redact,
    );
    final alg = jwt.alg ?? '?';
    if (alg.toLowerCase() == 'none') {
      out.add(
        f(
          Severity.critical,
          '6.2.4',
          'JWT with "alg": "none"',
          'Unsigned token: anyone can forge one. Fix the algorithm on the server.',
        ),
      );
    }
    if (jwt.payload['exp'] == null) {
      out.add(
        f(
          Severity.medium,
          '6.2.4 / 8.2.8',
          'JWT without expiry',
          'A token without "exp" stays valid forever if it leaks.',
        ),
      );
    }
    final payloadText = jsonEncode(jwt.payload);
    if (PciScanner._pan.allMatches(payloadText).any((m) {
      final d = CardUtils.digitsOnly(m[0]!);
      return d.length >= 13 && CardUtils.luhn(d) && CardUtils.brand(d) != CardBrand.card;
    })) {
      out.add(
        f(
          Severity.critical,
          '3.4.1',
          'Card number inside a JWT',
          'JWT payloads are only base64: anyone holding the token can read the card number.',
        ),
      );
    }
    if (alg == 'HS256') {
      final cracked = Attacks.crackHs256(token, Attacks.wordlist);
      if (cracked.secret != null) {
        out.add(
          f(
            Severity.critical,
            '8.3.2',
            'JWT signed with a guessable secret',
            'HS256 secret "${cracked.secret}" found from a word list in ${cracked.tries} tries: anyone can sign tokens.',
          ),
        );
      } else {
        out.add(
          f(
            Severity.low,
            '8.3.2',
            'JWT uses a shared secret (HS256)',
            'Every service that verifies it can also forge it. Prefer RS256/ES256.',
            redact: false,
          ),
        );
      }
    }
    if (out.isEmpty) {
      out.add(
        f(
          Severity.low,
          '8.3.1',
          'Bearer token ($alg)',
          'A live token is a credential: do not paste it into tickets or chats.',
        ),
      );
    }
    return out;
  }

  static Finding _secret(String kind, String title, int start, int end, String preview) => Finding(
    kind: kind,
    severity: Severity.high,
    requirement: '8.6.2',
    title: title,
    detail: 'Passwords and keys for systems must not be hard-coded in files, scripts or messages.',
    start: start,
    end: end,
    preview: preview,
  );

  static String _maskDigits(String digits) {
    if (digits.length < 10) return '•' * digits.length;
    return '${digits.substring(0, 6)}${'•' * (digits.length - 10)}${digits.substring(digits.length - 4)}';
  }

  /// A copy with every finding replaced. Mask mode: PAN → first 6 / last 4, the rest removed.
  /// Encrypt mode: each PAN → `[PAN:ENC:<base64url(iv | AES-256-GCM ciphertext)>]` under a fresh key.
  static Redaction redact(ScanReport report, RedactMode mode) {
    final key = mode == RedactMode.encrypt ? SecureBytes.get(32) : null;
    // Widest range wins when findings overlap (track data contains a PAN, for example).
    final spans = report.findings.where((f) => f.redactable).toList()
      ..sort((a, b) => a.start != b.start ? a.start - b.start : b.end - a.end);
    final out = StringBuffer();
    var pos = 0;
    for (final f in spans) {
      if (f.start < pos) continue;
      out.write(report.text.substring(pos, f.start));
      final original = report.text.substring(f.start, f.end);
      out.write(_replacement(f, original, key));
      pos = f.end;
    }
    out.write(report.text.substring(pos));
    return Redaction(out.toString(), key);
  }

  static String _replacement(Finding f, String original, Uint8List? key) {
    switch (f.kind) {
      case 'pan':
        final digits = CardUtils.digitsOnly(original);
        if (key != null) {
          final iv = SecureBytes.get(12);
          final ct = AesGcm.encrypt(key, iv, Bytes.utf8Bytes(digits), Bytes.utf8Bytes('pan'));
          return '[PAN:ENC:${Bytes.b64url([...iv, ...ct])}]';
        }
        return _maskDigits(digits);
      case 'cvv':
        return '•' * original.length;
      case 'track1':
      case 'track2':
        return '[TRACK DATA REMOVED]';
      case 'private_key':
        return '[PRIVATE KEY REMOVED]';
      case 'jwt':
        return '[TOKEN REMOVED]';
      default:
        return '[SECRET REMOVED]';
    }
  }

  /// Restores the card numbers in an encrypt-mode copy with its key (for authorised staff only).
  static String decryptRedacted(String text, Uint8List key) =>
      text.replaceAllMapped(RegExp(r'\[PAN:ENC:([A-Za-z0-9_-]+)\]'), (m) {
        final raw = Bytes.fromB64url(m.group(1)!);
        return utf8.decode(AesGcm.decrypt(key, raw.sublist(0, 12), raw.sublist(12), Bytes.utf8Bytes('pan')));
      });

  /// A messy support ticket with every kind of finding, for the "Try a sample" button.
  static String sample() =>
      '''
Ticket #4471 - customer says payment failed
Card: 4111 1111 1111 1111 exp 12/27, CVV: 123
Second card on file 5555-5555-5555-4444 (works fine)
Amex backup 378282246310005, cid 4321

POS log: %B4111111111111111^LOVELACE/ADA^2712101000000000000000000?
         ;4111111111111111=27121010000000000000?

Debug: Authorization: Bearer ${JwtTools.unsigned({'sub': 'u1', 'role': 'admin', 'card': '4111111111111111'})}
Old service token: ${JwtTools.hs256(Bytes.utf8Bytes('secret123'), {'sub': 'svc', 'scope': 'payments'})}

config.yml:
  db_password: [DEMO_PASSWORD]
  aws_key: [AWS_KEY_PLACEHOLDER]
  stripe: [STRIPE_API_KEY_PLACEHOLDER]

-----BEGIN RSA PRIVATE KEY-----
DEMO_PRIVATE_KEY_PLACEHOLDER
-----END RSA PRIVATE KEY-----

-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78L
-----END RSA PRIVATE KEY-----

Order 1234567890123 shipped (not a card: fails Luhn / unknown brand).
''';
}
