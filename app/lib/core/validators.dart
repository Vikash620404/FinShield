/// Client-side checks that mirror the server (the server still enforces them).
class PasswordPolicy {
  static const minLength = 12; // PCI DSS 8.3.6

  static final _letter = RegExp(r'\p{L}', unicode: true);
  static final _digit = RegExp(r'\p{Nd}', unicode: true);

  static bool longEnough(String p) => p.length >= minLength;
  static bool hasLetter(String p) => _letter.hasMatch(p);
  static bool hasDigit(String p) => _digit.hasMatch(p);
  static bool isValid(String p) => longEnough(p) && hasLetter(p) && hasDigit(p);

  static String? validate(String? p) {
    final v = p ?? '';
    if (!longEnough(v)) return 'At least $minLength characters';
    if (!hasLetter(v) || !hasDigit(v)) return 'Use both letters and numbers';
    return null;
  }
}

class EmailValidator {
  static final _pattern = RegExp(r'^[^\s@]{1,64}@[^\s@]{1,185}\.[^\s@]{2,63}$');

  static String? validate(String? email) {
    final v = (email ?? '').trim();
    if (v.isEmpty) return 'Enter your email';
    if (!_pattern.hasMatch(v)) return 'Enter a valid email';
    return null;
  }
}
