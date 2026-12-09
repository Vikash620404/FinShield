import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'hybrid.dart' show AesGcm, SecureBytes;

/// AES modes for the playground. GCM is what FinShield uses; CBC and CTR are here to show why.
enum AesMode { gcm, cbc }

class AesResult {
  AesResult(this.mode, this.key, this.iv, this.ciphertext);

  final AesMode mode;
  final Uint8List key;
  final Uint8List iv;

  /// GCM: ciphertext followed by the 16-byte tag. CBC: padded ciphertext.
  final Uint8List ciphertext;
}

/// What came out of a decryption attempt.
class AesOpen {
  AesOpen.ok(this.plaintext) : error = null, paddingValid = true;
  AesOpen.garbage(this.plaintext, {this.paddingValid = true}) : error = null;
  AesOpen.refused(this.error) : plaintext = null, paddingValid = false;

  final Uint8List? plaintext;
  final String? error;
  final bool paddingValid;

  bool get refused => error != null;
}

class AesLab {
  AesLab._();

  static Uint8List newKey() => SecureBytes.get(32);

  static Uint8List newIv(AesMode mode) => SecureBytes.get(mode == AesMode.gcm ? 12 : 16);

  static AesResult encrypt(AesMode mode, Uint8List key, Uint8List iv, Uint8List plaintext, {Uint8List? aad}) {
    final ct = switch (mode) {
      AesMode.gcm => AesGcm.encrypt(key, iv, plaintext, aad ?? Uint8List(0)),
      AesMode.cbc => cbcEncrypt(key, iv, plaintext),
    };
    return AesResult(mode, key, iv, ct);
  }

  /// GCM refuses changed data. CBC has no integrity check: it hands back whatever comes out.
  static AesOpen decrypt(AesMode mode, Uint8List key, Uint8List iv, Uint8List ciphertext, {Uint8List? aad}) {
    switch (mode) {
      case AesMode.gcm:
        try {
          return AesOpen.ok(AesGcm.decrypt(key, iv, ciphertext, aad ?? Uint8List(0)));
        } on InvalidCipherTextException {
          return AesOpen.refused('Authentication tag mismatch: the data was changed, so nothing is returned');
        } on ArgumentError {
          return AesOpen.refused('Authentication tag mismatch: the data was changed, so nothing is returned');
        }
      case AesMode.cbc:
        final raw = cbcDecryptRaw(key, iv, ciphertext);
        final unpadded = _unpad(raw);
        return unpadded == null ? AesOpen.garbage(raw, paddingValid: false) : AesOpen.garbage(unpadded);
    }
  }

  static Uint8List cbcEncrypt(Uint8List key, Uint8List iv, Uint8List plaintext) {
    final padLen = 16 - plaintext.length % 16;
    final padded = Uint8List(plaintext.length + padLen)
      ..setAll(0, plaintext)
      ..fillRange(plaintext.length, plaintext.length + padLen, padLen); // PKCS#7
    final cbc = CBCBlockCipher(AESEngine())..init(true, ParametersWithIV(KeyParameter(key), iv));
    final out = Uint8List(padded.length);
    for (var off = 0; off < padded.length; off += 16) {
      cbc.processBlock(padded, off, out, off);
    }
    return out;
  }

  /// Decrypts every block without checking anything (CBC has nothing to check).
  static Uint8List cbcDecryptRaw(Uint8List key, Uint8List iv, Uint8List ciphertext) {
    if (ciphertext.isEmpty || ciphertext.length % 16 != 0) {
      throw const FormatException('CBC ciphertext must be a multiple of 16 bytes');
    }
    final cbc = CBCBlockCipher(AESEngine())..init(false, ParametersWithIV(KeyParameter(key), iv));
    final out = Uint8List(ciphertext.length);
    for (var off = 0; off < ciphertext.length; off += 16) {
      cbc.processBlock(ciphertext, off, out, off);
    }
    return out;
  }

  /// AES-CTR keystream encryption (encrypt = decrypt). Used by the IV-reuse attack.
  static Uint8List ctr(Uint8List key, Uint8List iv16, Uint8List data) {
    final c = CTRStreamCipher(AESEngine())..init(true, ParametersWithIV(KeyParameter(key), iv16));
    return c.process(data);
  }

  static Uint8List? _unpad(Uint8List data) {
    if (data.isEmpty) return null;
    final n = data.last;
    if (n < 1 || n > 16 || n > data.length) return null;
    for (var i = data.length - n; i < data.length; i++) {
      if (data[i] != n) return null;
    }
    return Uint8List.sublistView(data, 0, data.length - n);
  }

  /// Flips one bit of one byte: what an attacker on the wire could do.
  static Uint8List tamper(Uint8List data, {int index = 0}) {
    final copy = Uint8List.fromList(data);
    if (copy.isNotEmpty) copy[index.clamp(0, copy.length - 1)] ^= 0x01;
    return copy;
  }
}
