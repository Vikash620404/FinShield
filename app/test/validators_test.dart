import 'package:finshield/core/app_config.dart';
import 'package:finshield/core/validators.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('password policy matches the server: 12+ chars with letters and digits', () {
    expect(PasswordPolicy.validate('short1'), isNotNull);
    expect(PasswordPolicy.validate('onlylettershere'), isNotNull);
    expect(PasswordPolicy.validate('123456789012345'), isNotNull);
    expect(PasswordPolicy.validate('letters12345'), isNull);
  });

  test('email validation', () {
    expect(EmailValidator.validate(''), isNotNull);
    expect(EmailValidator.validate('not-an-email'), isNotNull);
    expect(EmailValidator.validate('user@example.com'), isNull);
  });

  test('server URL must be http or https with a host', () {
    expect(AppConfig.validate('http://10.0.2.2:8080'), isNull);
    expect(AppConfig.validate('https://finshield.example'), isNull);
    expect(AppConfig.validate('ftp://host'), isNotNull);
    expect(AppConfig.validate('localhost:8080'), isNotNull);
  });
}
