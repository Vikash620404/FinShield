import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import '../crypto/bytes.dart';
import '../crypto/hybrid.dart' show AesGcm, SecureBytes, rsaPublicKeyFromJwk;
import '../crypto/rsa.dart';

/// What a payment request says. Only the two phones ever see this in clear.
class PaymentContent {
  PaymentContent({
    required this.amount,
    required this.currency,
    required this.note,
    required this.from,
    required this.to,
    required this.ts,
  });

  factory PaymentContent.fromJson(Map<String, dynamic> j) => PaymentContent(
    amount: j['amount'] as String,
    currency: j['currency'] as String,
    note: j['note'] as String? ?? '',
    from: j['from'] as String,
    to: j['to'] as String,
    ts: j['ts'] as int,
  );

  final String amount;
  final String currency;
  final String note;
  final String from;
  final String to;
  final int ts;

  Map<String, dynamic> toJson() => {
    'amount': amount,
    'currency': currency,
    'note': note,
    'from': from,
    'to': to,
    'ts': ts,
  };
}

/// A request as the server relays it: still encrypted.
class P2pRequest {
  P2pRequest.fromJson(Map<String, dynamic> j)
    : id = j['id'] as String,
      from = j['from'] as String,
      to = j['to'] as String,
      fromJwk = Map<String, dynamic>.from(j['fromJwk'] as Map),
      fromThumbprint = j['fromThumbprint'] as String,
      envelope = Map<String, dynamic>.from(j['envelope'] as Map),
      signature = j['signature'] as String,
      status = j['status'] as String,
      createdAt = j['createdAt'] as int,
      updatedAt = j['updatedAt'] as int;

  final String id;
  final String from;
  final String to;
  final Map<String, dynamic> fromJwk;
  final String fromThumbprint;
  final Map<String, dynamic> envelope;
  final String signature;
  final String status;
  final int createdAt;
  final int updatedAt;

  bool get pending => status == 'pending';
}

/// The result of opening a request on this phone.
class OpenedRequest {
  OpenedRequest({required this.signatureValid, this.content, this.error});

  final bool signatureValid;
  final PaymentContent? content;
  final String? error;

  bool get ok => signatureValid && content != null && error == null;
}

/// End-to-end encryption for payment requests (design doc module 4):
/// content → AES-256-GCM with a fresh key and IV; the AES key → RSA-OAEP for the receiver (kTo)
/// and for the sender (kFrom); everything → signed with the sender's device key (RSA-SHA256).
class P2pCrypto {
  P2pCrypto._();

  static String signingInput(String toEmail, String iv, String ct, String kTo, String kFrom) =>
      'finshield-p2p-v1|$toEmail|$iv|$ct|$kTo|$kFrom';

  static ({Map<String, String> envelope, String signature}) seal({
    required RsaKeys me,
    required RSAPublicKey recipient,
    required String fromEmail,
    required String toEmail,
    required String amount,
    required String currency,
    required String note,
    DateTime? now,
  }) {
    final to = toEmail.trim().toLowerCase();
    final content = PaymentContent(
      amount: amount,
      currency: currency,
      note: note,
      from: fromEmail.toLowerCase(),
      to: to,
      ts: (now ?? DateTime.now()).millisecondsSinceEpoch,
    );
    final key = SecureBytes.get(32);
    final iv = SecureBytes.get(12);
    final plain = Bytes.utf8Bytes(jsonEncode(content.toJson()));
    final ct = AesGcm.encrypt(key, iv, plain, Uint8List(0));
    plain.fillRange(0, plain.length, 0);
    final env = {
      'iv': base64.encode(iv),
      'ct': base64.encode(ct),
      'kTo': base64.encode(RsaLab.encrypt(recipient, key)),
      'kFrom': base64.encode(RsaLab.encrypt(me.publicKey, key)),
    };
    key.fillRange(0, key.length, 0);
    final sig = RsaLab.sign(
      me.privateKey,
      Bytes.utf8Bytes(signingInput(to, env['iv']!, env['ct']!, env['kTo']!, env['kFrom']!)),
    );
    return (envelope: env, signature: base64.encode(sig));
  }

  /// Verifies the sender's signature, then decrypts with this device's private key.
  /// [asSender]: true for "sent" items (uses kFrom), false for the inbox (uses kTo).
  static OpenedRequest open({required RsaKeys me, required P2pRequest request, required bool asSender}) {
    final env = request.envelope;
    final input = signingInput(
      request.to,
      env['iv'] as String,
      env['ct'] as String,
      env['kTo'] as String,
      env['kFrom'] as String,
    );
    bool sigOk;
    try {
      sigOk = RsaLab.verify(
        rsaPublicKeyFromJwk(request.fromJwk),
        Bytes.utf8Bytes(input),
        base64.decode(request.signature),
      );
    } on FormatException {
      sigOk = false;
    }
    if (!sigOk) return OpenedRequest(signatureValid: false, error: 'Signature does not match: the request was changed');

    Uint8List key;
    try {
      key = RsaLab.decrypt(me.privateKey, base64.decode((asSender ? env['kFrom'] : env['kTo']) as String));
    } catch (_) {
      return OpenedRequest(
        signatureValid: true,
        error: 'Encrypted for a different device key (signed in on another phone?)',
      );
    }
    try {
      final plain = AesGcm.decrypt(
        key,
        base64.decode(env['iv'] as String),
        base64.decode(env['ct'] as String),
        Uint8List(0),
      );
      final content = PaymentContent.fromJson(jsonDecode(utf8.decode(plain)) as Map<String, dynamic>);
      if (content.from != request.from.toLowerCase() || content.to != request.to.toLowerCase()) {
        return OpenedRequest(signatureValid: true, error: 'Sender or receiver inside does not match the envelope');
      }
      return OpenedRequest(signatureValid: true, content: content);
    } catch (_) {
      return OpenedRequest(signatureValid: true, error: 'Could not decrypt the content');
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }

  /// `finshield-p2p:v1:<email>:<thumbprint>`: what the My key QR code holds.
  static String qrPayload(String email, String thumbprint) => 'finshield-p2p:v1:${email.toLowerCase()}:$thumbprint';

  static ({String email, String thumbprint})? parseQr(String text) {
    final m = RegExp(r'^finshield-p2p:v1:([^:\s]+@[^:\s]+):([A-Za-z0-9_-]{43})$').firstMatch(text.trim());
    if (m == null) return null;
    return (email: m.group(1)!, thumbprint: m.group(2)!);
  }
}
