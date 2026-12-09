import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:pointycastle/export.dart' show SHA256Digest;

import '../app_config.dart';
import '../crypto/bytes.dart';

http.Client createPinningClient(AppConfig config) => PinningClient(config);

const bool pinningSupported = true;

/// Certificate pinning (PCI DSS 4.2.1). With a pin set, the client trusts NO certificate authority:
/// every server certificate goes through [_matchesPin], which accepts only the one whose SHA-256
/// equals the pin. A fake certificate, even one signed by a real CA, is refused, so a man in the
/// middle cannot read or change traffic. Without a pin, normal system trust applies.
class PinningClient extends http.BaseClient {
  PinningClient(this.config);

  final AppConfig config;
  http.Client? _inner;
  String? _innerPin;

  http.Client get _client {
    final pin = config.certificatePin;
    if (_inner == null || pin != _innerPin) {
      _inner?.close();
      _innerPin = pin;
      _inner = pin == null ? IOClient() : IOClient(_pinnedHttpClient(pin));
    }
    return _inner!;
  }

  static HttpClient _pinnedHttpClient(String pin) {
    final client = HttpClient(context: SecurityContext(withTrustedRoots: false))
      ..badCertificateCallback = (cert, host, port) => _matchesPin(cert, pin);
    return client;
  }

  static bool _matchesPin(X509Certificate cert, String pin) => Bytes.hex(SHA256Digest().process(cert.der)) == pin;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) => _client.send(request);

  @override
  void close() {
    _inner?.close();
    _inner = null;
  }
}
