import 'dart:convert';
import 'dart:typed_data';

/// Small byte helpers shared by the crypto labs.
class Bytes {
  Bytes._();

  static Uint8List utf8Bytes(String s) => Uint8List.fromList(utf8.encode(s));

  static String hex(List<int> bytes, {int? max}) {
    final list = max != null && bytes.length > max ? bytes.sublist(0, max) : bytes;
    final out = list.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    return max != null && bytes.length > max ? '$out…' : out;
  }

  static Uint8List fromHex(String hex) {
    final clean = hex.replaceAll(RegExp(r'\s'), '');
    if (clean.length.isOdd || !RegExp(r'^[0-9a-fA-F]*$').hasMatch(clean)) {
      throw const FormatException('Not valid hex');
    }
    return Uint8List.fromList([
      for (var i = 0; i < clean.length; i += 2) int.parse(clean.substring(i, i + 2), radix: 16),
    ]);
  }

  static Uint8List xor(List<int> a, List<int> b) {
    final n = a.length < b.length ? a.length : b.length;
    return Uint8List.fromList([for (var i = 0; i < n; i++) a[i] ^ b[i]]);
  }

  static String b64url(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

  static Uint8List fromB64url(String s) => base64Url.decode(base64Url.normalize(s));

  static BigInt toBigInt(List<int> bytes) {
    var r = BigInt.zero;
    for (final b in bytes) {
      r = (r << 8) | BigInt.from(b);
    }
    return r;
  }

  /// Unsigned big-endian bytes of a positive BigInt.
  static Uint8List fromBigInt(BigInt v) {
    if (v == BigInt.zero) return Uint8List.fromList([0]);
    final out = <int>[];
    var x = v;
    while (x > BigInt.zero) {
      out.insert(0, (x & BigInt.from(0xff)).toInt());
      x = x >> 8;
    }
    return Uint8List.fromList(out);
  }

  /// Shows printable text as-is and replaces anything else with '·', so garbage is visible as garbage.
  static String printable(List<int> bytes) {
    final s = utf8.decode(bytes, allowMalformed: true);
    return s.replaceAll(RegExp(r'[^\x20-\x7E -￿]'), '·').replaceAll('�', '·');
  }
}
