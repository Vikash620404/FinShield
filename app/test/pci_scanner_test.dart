import 'package:finshield/core/app_config.dart';
import 'package:finshield/core/crypto/bytes.dart';
import 'package:finshield/core/crypto/jwt.dart';
import 'package:finshield/core/pci/pan_scanner.dart';
import 'package:flutter_test/flutter_test.dart';

Set<String> kinds(ScanReport r) => r.findings.map((f) => f.kind).toSet();

void main() {
  test('finds card numbers of every brand, but not random Luhn-valid numbers', () {
    final r = PciScanner.scan(
      'a 4242 4242 4242 4242 b 5555-5555-5555-4444 c 378282246310005 d 1234567890123 e 4242424242424241',
    );
    final pans = r.findings.where((f) => f.kind == 'pan').toList();
    expect(pans, hasLength(3));
    expect(pans.map((f) => f.preview), containsAll(['424242••••••4242', '555555••••••4444', '378282•••••0005']));
    expect(pans.first.severity, Severity.critical);
  });

  test('finds CVV, track 1 and track 2 data', () {
    final r = PciScanner.scan(
      'CVV: 123 and cvc2=4567\n%B4111111111111111^LOVELACE/ADA^2712101000000000?\n;4111111111111111=27121010000000000000?',
    );
    expect(r.findings.where((f) => f.kind == 'cvv'), hasLength(2));
    expect(kinds(r), containsAll(['track1', 'track2']));
    expect(r.findings.where((f) => f.kind == 'track1').single.requirement, '3.3.1');
  });

  test('flags weak JWTs: alg none, no expiry, card data inside, cracked HS256 secret', () {
    final none = JwtTools.unsigned({'sub': 'u1', 'card': '4111111111111111'});
    final weak = JwtTools.hs256(Bytes.utf8Bytes('secret123'), {'sub': 'svc', 'exp': JwtTools.nowSeconds() + 60});
    final r = PciScanner.scan('a $none b $weak');
    final titles = r.findings.where((f) => f.kind == 'jwt').map((f) => f.title).toList();
    expect(titles, contains('JWT with "alg": "none"'));
    expect(titles, contains('JWT without expiry'));
    expect(titles, contains('Card number inside a JWT'));
    expect(titles, contains('JWT signed with a guessable secret'));
  });

  test('finds private keys and hard-coded secrets', () {
    final r = PciScanner.scan(
      'password=Hunter2Hunter2\nkey AKIAIOSFODNN7EXAMPLE\n-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE\n-----END EC PRIVATE KEY-----',
    );
    expect(kinds(r), containsAll(['hardcoded_secret', 'aws_key', 'private_key']));
  });

  test('clean text gives no findings', () {
    expect(PciScanner.scan('Order 1234567890123 shipped to Ada on 12/27.').clean, isTrue);
  });

  test('mask redaction removes every PAN, CVV, track, key and secret', () {
    final sample = PciScanner.sample();
    final report = PciScanner.scan(sample);
    expect(report.count(Severity.critical), greaterThan(5));
    final red = PciScanner.redact(report, RedactMode.mask);
    for (final pan in ['4111111111111111', '4111 1111 1111 1111', '5555-5555-5555-4444', '378282246310005']) {
      expect(red.text, isNot(contains(pan)));
    }
    expect(red.text, isNot(contains('CVV: 123')));
    expect(red.text, isNot(contains('MIIEowIBAAKCAQEA')));
    expect(red.text, isNot(contains('Sup3rS3cret!')));
    expect(red.text, contains('411111••••••1111'));
    // Scanning the redacted copy finds no cardholder data or secrets any more.
    final again = PciScanner.scan(red.text);
    expect(again.findings.where((f) => f.severity == Severity.critical || f.severity == Severity.high), isEmpty);
  });

  test('encrypt redaction is reversible only with its key', () {
    final report = PciScanner.scan('pay with 4242424242424242 today');
    final red = PciScanner.redact(report, RedactMode.encrypt);
    expect(red.text, isNot(contains('4242424242424242')));
    expect(red.text, matches(RegExp(r'\[PAN:ENC:[A-Za-z0-9_-]+\]')));
    expect(PciScanner.decryptRedacted(red.text, red.key!), 'pay with 4242424242424242 today');
    final other = PciScanner.redact(report, RedactMode.encrypt);
    expect(() => PciScanner.decryptRedacted(red.text, other.key!), throwsA(anything));
  });

  test('certificate pin accepts hex with colons and rejects anything else', () {
    final pin = List.filled(32, 'AB').join(':');
    expect(AppConfig.normalisePin(pin), 'ab' * 32);
    expect(AppConfig.normalisePin('ab' * 32), 'ab' * 32);
    expect(AppConfig.normalisePin('abc'), isNull);
    expect(AppConfig.normalisePin('zz' * 32), isNull);
  });
}
