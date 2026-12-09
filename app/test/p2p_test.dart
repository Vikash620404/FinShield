import 'dart:convert';

import 'package:finshield/core/crypto/hybrid.dart' show rsaPublicKeyFromJwk;
import 'package:finshield/core/crypto/rsa.dart';
import 'package:finshield/core/p2p/device_keys.dart';
import 'package:finshield/core/p2p/p2p_crypto.dart';
import 'package:finshield/core/p2p/trusted_keys.dart';
import 'package:flutter_test/flutter_test.dart';

import 'api_client_test.dart' show MemoryStore;

void main() {
  late RsaKeys alice;
  late RsaKeys bob;
  late RsaKeys mallory;

  setUpAll(() {
    alice = RsaLab.generate(2048);
    bob = RsaLab.generate(2048);
    mallory = RsaLab.generate(2048);
  });

  /// What the server would return for a request Alice sent to Bob.
  P2pRequest relay(({Map<String, String> envelope, String signature}) sealed, {RsaKeys? signer}) =>
      P2pRequest.fromJson({
        'id': 'pr_test',
        'from': 'alice@example.com',
        'to': 'bob@example.com',
        'fromJwk': RsaLab.toJwk((signer ?? alice).publicKey),
        'fromThumbprint': RsaLab.thumbprint((signer ?? alice).publicKey),
        'envelope': sealed.envelope,
        'signature': sealed.signature,
        'status': 'pending',
        'createdAt': 1,
        'updatedAt': 1,
      });

  ({Map<String, String> envelope, String signature}) sealFromAlice() => P2pCrypto.seal(
    me: alice,
    recipient: bob.publicKey,
    fromEmail: 'Alice@Example.com',
    toEmail: 'bob@example.com',
    amount: '1250.00',
    currency: 'INR',
    note: 'Dinner, my share',
  );

  test('receiver and sender can both open it; nobody else can', () {
    final req = relay(sealFromAlice());
    final forBob = P2pCrypto.open(me: bob, request: req, asSender: false);
    expect(forBob.ok, isTrue);
    expect(forBob.content!.amount, '1250.00');
    expect(forBob.content!.note, 'Dinner, my share');
    final forAlice = P2pCrypto.open(me: alice, request: req, asSender: true);
    expect(forAlice.content!.note, 'Dinner, my share');
    final forMallory = P2pCrypto.open(me: mallory, request: req, asSender: false);
    expect(forMallory.signatureValid, isTrue);
    expect(forMallory.content, isNull);
    expect(jsonEncode(req.envelope), isNot(contains('Dinner')));
  });

  test('a changed ciphertext breaks the signature', () {
    final sealed = sealFromAlice();
    final ct = base64.decode(sealed.envelope['ct']!);
    ct[0] ^= 1;
    final tampered = (envelope: {...sealed.envelope, 'ct': base64.encode(ct)}, signature: sealed.signature);
    final opened = P2pCrypto.open(me: bob, request: relay(tampered), asSender: false);
    expect(opened.signatureValid, isFalse);
    expect(opened.content, isNull);
  });

  test('a request re-signed by someone else does not verify with the sender key', () {
    final sealed = sealFromAlice();
    // Server (or attacker) claims it came from Alice, but the signature is Mallory's.
    final forged = P2pCrypto.seal(
      me: mallory,
      recipient: bob.publicKey,
      fromEmail: 'alice@example.com',
      toEmail: 'bob@example.com',
      amount: '99999.00',
      currency: 'INR',
      note: 'pay me',
    );
    final req = P2pRequest.fromJson({
      ...{
        'id': 'pr_x',
        'from': 'alice@example.com',
        'to': 'bob@example.com',
        'status': 'pending',
        'createdAt': 1,
        'updatedAt': 1,
      },
      'fromJwk': RsaLab.toJwk(alice.publicKey),
      'fromThumbprint': RsaLab.thumbprint(alice.publicKey),
      'envelope': forged.envelope,
      'signature': forged.signature,
    });
    expect(P2pCrypto.open(me: bob, request: req, asSender: false).signatureValid, isFalse);
    expect(sealed.signature, isNot(forged.signature));
  });

  test('thumbprint follows RFC 7638 (same value as the server)', () {
    const n =
        '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMs'
        'tn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1'
        'n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw';
    final key = rsaPublicKeyFromJwk({'kty': 'RSA', 'n': n, 'e': 'AQAB'});
    expect(RsaLab.thumbprint(key), 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs');
    expect(
      RsaLab.displayThumbprint('NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs'),
      matches(r'^([0-9A-F]{4} ){4}[0-9A-F]{4}$'),
    );
  });

  test('QR payload round trip and rejection of other codes', () {
    final t = RsaLab.thumbprint(alice.publicKey);
    final parsed = P2pCrypto.parseQr(P2pCrypto.qrPayload('Alice@Example.com', t));
    expect(parsed!.email, 'alice@example.com');
    expect(parsed.thumbprint, t);
    expect(P2pCrypto.parseQr('https://example.com'), isNull);
  });

  test('device key is created once and kept in secure storage', () async {
    final store = MemoryStore();
    final dk = DeviceKeys(store);
    final first = await dk.loadOrCreate('u1');
    final again = await dk.loadOrCreate('u1');
    expect(again.publicKey.modulus, first.publicKey.modulus);
    expect(RsaLab.sign(again.privateKey, utf8.encode('x')), isNotEmpty);
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('trusted keys: first seen, known, verified, changed', () async {
    final t = TrustedKeys(MemoryStore(), 'u1');
    expect(await t.check('bob@example.com', 'AAA'), KeyTrust.firstSeen);
    expect(await t.check('BOB@example.com', 'AAA'), KeyTrust.known);
    await t.markVerified('bob@example.com', 'AAA');
    expect(await t.check('bob@example.com', 'AAA'), KeyTrust.verifiedInPerson);
    expect(await t.check('bob@example.com', 'BBB'), KeyTrust.changed);
  });
}
