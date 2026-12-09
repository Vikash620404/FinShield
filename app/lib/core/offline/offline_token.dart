import 'package:pointycastle/export.dart';

import '../crypto/ec.dart';
import '../crypto/jwt.dart';

/// The claims of an offline payment token, as the merchant sees them.
class OfflineToken {
  OfflineToken({
    required this.raw,
    required this.jti,
    required this.limit,
    required this.currency,
    required this.payer,
    required this.card,
    required this.expiresAt,
  });

  final String raw;
  final String jti;
  final String limit;
  final String currency;
  final String payer;
  final String card;
  final DateTime expiresAt;

  double get limitValue => double.parse(limit);
}

class OfflineCheck {
  OfflineCheck.valid(OfflineToken this.token)
    : ok = true,
      reason = 'Signed by FinShield, not expired, not used on this device';
  OfflineCheck.invalid(this.reason, {this.token}) : ok = false;

  final bool ok;
  final String reason;
  final OfflineToken? token;
}

/// Verifies an offline payment token with NO network: only the server's cached ES256 public key.
/// Checks: algorithm is ES256, signature, issuer, type, expiry (30 s skew) and this device's spent list.
class OfflineVerifier {
  OfflineVerifier(this.serverKey);

  final ECPublicKey serverKey;

  static const issuer = 'finshield-offline';
  static const type = 'offline-payment';

  OfflineCheck verify(String token, {DateTime? now, Set<String> spent = const {}}) {
    final DecodedJwt jwt;
    try {
      jwt = DecodedJwt.parse(token);
    } on FormatException {
      return OfflineCheck.invalid('This is not a FinShield payment code');
    }
    if (jwt.alg != 'ES256') return OfflineCheck.invalid('Wrong algorithm "${jwt.alg}": only ES256 is accepted');
    if (!EcLab.verify(serverKey, jwt.signingInput, jwt.signature)) {
      return OfflineCheck.invalid('Signature is not from FinShield: the code is fake or was changed');
    }
    final p = jwt.payload;
    if (p['iss'] != issuer || p['typ'] != type || p['jti'] is! String || p['lim'] is! String) {
      return OfflineCheck.invalid('Not an offline payment token');
    }
    final exp = jwt.expiresAt;
    if (exp == null) return OfflineCheck.invalid('Token has no expiry');
    final t = OfflineToken(
      raw: token.trim(),
      jti: p['jti'] as String,
      limit: p['lim'] as String,
      currency: p['cur'] as String? ?? 'INR',
      payer: p['payer'] as String? ?? 'unknown',
      card: p['card'] as String? ?? '',
      expiresAt: exp,
    );
    if ((now ?? DateTime.now()).isAfter(exp.add(const Duration(seconds: 30)))) {
      return OfflineCheck.invalid('This code has expired', token: t);
    }
    if (spent.contains(t.jti)) return OfflineCheck.invalid('Already used on this device', token: t);
    return OfflineCheck.valid(t);
  }
}
