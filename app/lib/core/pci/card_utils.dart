import 'package:flutter/services.dart';

/// Card brands FinShield recognises (by IIN range). Matches the server's CardRules.
enum CardBrand {
  visa('Visa'),
  mastercard('Mastercard'),
  amex('American Express'),
  rupay('RuPay'),
  discover('Discover'),
  jcb('JCB'),
  diners('Diners Club'),
  card('Card');

  const CardBrand(this.label);

  final String label;

  static CardBrand fromName(String? name) =>
      CardBrand.values.firstWhere((b) => b.name == name, orElse: () => CardBrand.card);

  int get cvvLength => this == CardBrand.amex ? 4 : 3;

  int get maxLength => switch (this) {
    CardBrand.amex => 15,
    CardBrand.diners => 14,
    CardBrand.visa || CardBrand.discover || CardBrand.jcb || CardBrand.rupay || CardBrand.card => 19,
    CardBrand.mastercard => 16,
  };
}

class CardUtils {
  CardUtils._();

  static String digitsOnly(String value) => value.replaceAll(RegExp(r'\D'), '');

  /// Luhn (mod 10) checksum.
  static bool luhn(String digits) {
    if (digits.isEmpty || !RegExp(r'^\d+$').hasMatch(digits)) return false;
    var sum = 0;
    var dbl = false;
    for (var i = digits.length - 1; i >= 0; i--) {
      var d = digits.codeUnitAt(i) - 48;
      if (dbl) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      dbl = !dbl;
    }
    return sum % 10 == 0;
  }

  static CardBrand brand(String digits) {
    if (digits.isEmpty) return CardBrand.card;
    int p(int n) => digits.length >= n ? int.parse(digits.substring(0, n)) : -1;
    final p2 = p(2), p3 = p(3), p4 = p(4), p6 = p(6);
    if (digits.startsWith('4')) return CardBrand.visa;
    if ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720)) return CardBrand.mastercard;
    if (p2 == 34 || p2 == 37) return CardBrand.amex;
    if ((p6 >= 508500 && p6 <= 508999) ||
        (p6 >= 606985 && p6 <= 607984) ||
        (p6 >= 608001 && p6 <= 608500) ||
        (p6 >= 652150 && p6 <= 653149)) {
      return CardBrand.rupay;
    }
    if (p4 == 6011 || p2 == 65 || (p3 >= 644 && p3 <= 649)) return CardBrand.discover;
    if (p4 >= 3528 && p4 <= 3589) return CardBrand.jcb;
    if (p2 == 36 || p2 == 38 || (p3 >= 300 && p3 <= 305)) return CardBrand.diners;
    return CardBrand.card;
  }

  /// Groups digits for display: 4-6-5 for 15-digit Amex, 4-6-4 for Diners, else groups of 4.
  static String group(String digits, CardBrand brand) {
    final breaks = switch (brand) {
      CardBrand.amex || CardBrand.diners => const [4, 10],
      _ => const [4, 8, 12, 16],
    };
    final out = StringBuffer();
    for (var i = 0; i < digits.length; i++) {
      if (breaks.contains(i)) out.write(' ');
      out.write(digits[i]);
    }
    return out.toString();
  }

  /// Null when valid, else a message for the form.
  static String? validateNumber(String? value) {
    final d = digitsOnly(value ?? '');
    if (d.isEmpty) return 'Enter the card number';
    if (d.length < 12 || d.length > 19) return 'Card number is too short';
    if (!luhn(d)) return 'This card number is not valid';
    return null;
  }

  static String? validateExpiry(String? value, {DateTime? now}) {
    final m = RegExp(r'^(\d{2})/(\d{2})$').firstMatch(value ?? '');
    if (m == null) return 'Use MM/YY';
    final month = int.parse(m.group(1)!);
    final year = 2000 + int.parse(m.group(2)!);
    if (month < 1 || month > 12) return 'Month must be 01 to 12';
    final today = now ?? DateTime.now();
    if (year < today.year || (year == today.year && month < today.month)) return 'This card has expired';
    if (year > today.year + 20) return 'Check the year';
    return null;
  }

  static String? validateCvv(String? value, CardBrand brand) {
    final v = value ?? '';
    if (!RegExp('^\\d{${brand.cvvLength}}\$').hasMatch(v)) return '${brand.cvvLength} digits';
    return null;
  }

  static String? validateHolder(String? value) {
    final v = (value ?? '').trim();
    if (v.length < 2) return 'Enter the name on the card';
    if (!RegExp(r"^[\p{L} .'-]{2,26}$", unicode: true).hasMatch(v)) return 'Letters only, up to 26';
    return null;
  }
}

/// Formats the card number field as the user types (spaces between groups, max length per brand).
class CardNumberFormatter extends TextInputFormatter {
  @override
  TextEditingValue formatEditUpdate(TextEditingValue oldValue, TextEditingValue newValue) {
    var digits = CardUtils.digitsOnly(newValue.text);
    final brand = CardUtils.brand(digits);
    if (digits.length > brand.maxLength) digits = digits.substring(0, brand.maxLength);
    final text = CardUtils.group(digits, brand);
    return TextEditingValue(
      text: text,
      selection: TextSelection.collapsed(offset: text.length),
    );
  }
}

/// Formats the expiry field as MM/YY.
class ExpiryFormatter extends TextInputFormatter {
  @override
  TextEditingValue formatEditUpdate(TextEditingValue oldValue, TextEditingValue newValue) {
    var digits = CardUtils.digitsOnly(newValue.text);
    if (digits.length > 4) digits = digits.substring(0, 4);
    // Deleting the slash deletes the digit before it.
    if (oldValue.text.endsWith('/') && newValue.text.length < oldValue.text.length && digits.length == 2) {
      digits = digits.substring(0, 1);
    }
    final text = digits.length >= 3
        ? '${digits.substring(0, 2)}/${digits.substring(2)}'
        : (digits.length == 2 && newValue.text.length > oldValue.text.length ? '$digits/' : digits);
    return TextEditingValue(
      text: text,
      selection: TextSelection.collapsed(offset: text.length),
    );
  }
}
