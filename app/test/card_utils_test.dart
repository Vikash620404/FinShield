import 'package:finshield/core/pci/card_utils.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('Luhn accepts known test cards and rejects typos', () {
    expect(CardUtils.luhn('4242424242424242'), isTrue);
    expect(CardUtils.luhn('5555555555554444'), isTrue);
    expect(CardUtils.luhn('378282246310005'), isTrue);
    expect(CardUtils.luhn('4242424242424241'), isFalse);
    expect(CardUtils.luhn(''), isFalse);
  });

  test('brand detection matches the server', () {
    expect(CardUtils.brand('4242'), CardBrand.visa);
    expect(CardUtils.brand('5555555555554444'), CardBrand.mastercard);
    expect(CardUtils.brand('2223003122003222'), CardBrand.mastercard);
    expect(CardUtils.brand('378282246310005'), CardBrand.amex);
    expect(CardUtils.brand('6522000000000000'), CardBrand.rupay);
    expect(CardUtils.brand('6011111111111117'), CardBrand.discover);
    expect(CardUtils.brand('3530111333300000'), CardBrand.jcb);
    expect(CardUtils.brand(''), CardBrand.card);
  });

  test('validators', () {
    final now = DateTime(2026, 11, 24);
    expect(CardUtils.validateNumber('4242 4242 4242 4242'), isNull);
    expect(CardUtils.validateNumber('4242 4242 4242 4241'), isNotNull);
    expect(CardUtils.validateExpiry('11/26', now: now), isNull);
    expect(CardUtils.validateExpiry('10/26', now: now), 'This card has expired');
    expect(CardUtils.validateExpiry('13/27', now: now), isNotNull);
    expect(CardUtils.validateCvv('123', CardBrand.visa), isNull);
    expect(CardUtils.validateCvv('123', CardBrand.amex), isNotNull);
    expect(CardUtils.validateCvv('1234', CardBrand.amex), isNull);
    expect(CardUtils.validateHolder('Ada Lovelace'), isNull);
    expect(CardUtils.validateHolder('<script>'), isNotNull);
  });

  test('number formatter groups digits per brand and caps the length', () {
    final f = CardNumberFormatter();
    TextEditingValue type(String text) => f.formatEditUpdate(TextEditingValue.empty, TextEditingValue(text: text));
    expect(type('4242424242424242').text, '4242 4242 4242 4242');
    expect(type('378282246310005').text, '3782 822463 10005');
    expect(type('37828224631000599').text, '3782 822463 10005');
  });

  test('expiry formatter inserts the slash', () {
    final f = ExpiryFormatter();
    expect(f.formatEditUpdate(const TextEditingValue(text: '1'), const TextEditingValue(text: '12')).text, '12/');
    expect(f.formatEditUpdate(const TextEditingValue(text: '12/'), const TextEditingValue(text: '12/2')).text, '12/2');
    expect(f.formatEditUpdate(const TextEditingValue(text: '12/'), const TextEditingValue(text: '12')).text, '1');
  });
}
