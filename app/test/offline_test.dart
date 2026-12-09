import 'dart:convert';
import 'dart:typed_data';

import 'package:finshield/core/crypto/bytes.dart';
import 'package:finshield/core/crypto/ec.dart';
import 'package:finshield/core/crypto/jwt.dart';
import 'package:finshield/core/offline/offline_store.dart';
import 'package:finshield/core/offline/offline_token.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:pointycastle/export.dart';

import 'api_client_test.dart' show MemoryStore;

String _part(Map<String, dynamic> m) => Bytes.b64url(utf8.encode(jsonEncode(m)));

/// Plays the server: an ES256 offline token signed with [key].
String es256(ECPrivateKey key, Map<String, dynamic> claims, {String alg = 'ES256'}) {
  final input = '${_part({'alg': alg, 'kid': 'offline', 'typ': 'offline+jwt'})}.${_part(claims)}';
  return '$input.${Bytes.b64url(EcLab.sign(key, Bytes.utf8Bytes(input)))}';
}

Map<String, dynamic> claims({int expIn = 3600, String lim = '500.00'}) => {
  'iss': 'finshield-offline',
  'sub': 'u1',
  'jti': 'ot_test${expIn.abs()}',
  'typ': 'offline-payment',
  'lim': lim,
  'cur': 'INR',
  'payer': 'demo@finshield.dev',
  'card': 'visa •• 4242',
  'exp': JwtTools.nowSeconds() + expIn,
};

void main() {
  late AsymmetricKeyPair<ECPublicKey, ECPrivateKey> server;
  late AsymmetricKeyPair<ECPublicKey, ECPrivateKey> attacker;
  late OfflineVerifier verifier;

  setUpAll(() {
    server = EcLab.generate();
    attacker = EcLab.generate();
    // The merchant only has the public JWK, as cached from /api/keys.
    verifier = OfflineVerifier(EcLab.publicKeyFromJwk(EcLab.toJwk(server.publicKey)));
  });

  test('ES256 sign / verify and JWK round trip', () {
    final data = Uint8List.fromList(utf8.encode('hello'));
    final sig = EcLab.sign(server.privateKey, data);
    expect(sig, hasLength(64));
    final pub = EcLab.publicKeyFromJwk(EcLab.toJwk(server.publicKey));
    expect(EcLab.verify(pub, data, sig), isTrue);
    expect(EcLab.verify(pub, Uint8List.fromList(utf8.encode('hellO')), sig), isFalse);
    expect(EcLab.verify(attacker.publicKey, data, sig), isFalse);
    expect(
      () => EcLab.publicKeyFromJwk({'kty': 'EC', 'crv': 'P-256', 'x': 'a', 'y': 'b', 'd': 'c'}),
      throwsFormatException,
    );
  });

  test('a valid token verifies offline and shows its limit', () {
    final r = verifier.verify(es256(server.privateKey, claims()));
    expect(r.ok, isTrue, reason: r.reason);
    expect(r.token!.limit, '500.00');
    expect(r.token!.payer, 'demo@finshield.dev');
  });

  test('forged, tampered, wrong-algorithm, expired and spent tokens are refused', () {
    expect(verifier.verify(es256(attacker.privateKey, claims())).ok, isFalse);

    final good = es256(server.privateKey, claims());
    final parts = good.split('.');
    final raised = '${parts[0]}.${_part(claims(lim: '50000.00'))}.${parts[2]}';
    expect(verifier.verify(raised).ok, isFalse);

    expect(verifier.verify(JwtTools.unsigned(claims())).ok, isFalse);
    expect(verifier.verify(JwtTools.hs256(Bytes.utf8Bytes('x'), claims())).ok, isFalse);

    final expired = verifier.verify(es256(server.privateKey, claims(expIn: -120)));
    expect(expired.ok, isFalse);
    expect(expired.reason, contains('expired'));

    final notPayment = es256(server.privateKey, {...claims(), 'typ': 'access'});
    expect(verifier.verify(notPayment).ok, isFalse);

    final spent = verifier.verify(good, spent: {'ot_test3600'});
    expect(spent.ok, isFalse);
    expect(spent.reason, 'Already used on this device');
    expect(verifier.verify('hello').ok, isFalse);
  });

  test('spent list and redemption queue live in secure storage', () async {
    final store = OfflineStore(MemoryStore(), 'u1');
    expect(await store.spent(), isEmpty);
    await store.markSpent('ot_1', DateTime.now().add(const Duration(hours: 1)));
    expect(await store.spent(), {'ot_1'});
    await store.saveQueue([
      QueuedRedemption(
        jti: 'ot_1',
        token: 't',
        amount: '10.00',
        currency: 'INR',
        payer: 'p',
        merchant: 'm',
        acceptedAt: 1,
      ),
    ]);
    final q = await store.queue();
    expect(q.single.status, 'pending');
    await store.cacheServerJwk(EcLab.toJwk(server.publicKey));
    expect((await store.cachedServerJwk())!['crv'], 'P-256');
  });
}
