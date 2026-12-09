import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:local_auth/local_auth.dart';

/// Result of an unlock attempt.
class BiometricResult {
  const BiometricResult.ok() : success = true, message = null;
  const BiometricResult.failed(this.message) : success = false;

  final bool success;
  final String? message;
}

/// Device unlock (fingerprint, face, or the phone's PIN / pattern as a fallback).
/// An interface so the session logic can be tested without a real sensor.
abstract class BiometricAuth {
  /// The phone can authenticate the owner (biometrics enrolled or a screen lock set).
  Future<bool> available();

  /// Short label for buttons: "fingerprint", "face" or "screen lock".
  Future<String> methodLabel();

  Future<BiometricResult> authenticate(String reason);
}

class LocalAuthBiometric implements BiometricAuth {
  LocalAuthBiometric([LocalAuthentication? auth]) : _auth = auth ?? LocalAuthentication();

  final LocalAuthentication _auth;

  bool get _supportedPlatform =>
      !kIsWeb && (defaultTargetPlatform == TargetPlatform.android || defaultTargetPlatform == TargetPlatform.iOS);

  @override
  Future<bool> available() async {
    if (!_supportedPlatform) return false;
    try {
      return await _auth.isDeviceSupported();
    } on PlatformException {
      return false;
    }
  }

  @override
  Future<String> methodLabel() async {
    if (!_supportedPlatform) return 'screen lock';
    try {
      final types = await _auth.getAvailableBiometrics();
      if (types.contains(BiometricType.face)) return 'face';
      if (types.contains(BiometricType.fingerprint) || types.contains(BiometricType.strong)) return 'fingerprint';
    } on PlatformException {
      // fall through
    }
    return 'screen lock';
  }

  @override
  Future<BiometricResult> authenticate(String reason) async {
    if (!_supportedPlatform) return const BiometricResult.failed('Not available on this platform');
    try {
      // biometricOnly: false lets the phone's PIN / pattern stand in when no finger or face is enrolled.
      final ok = await _auth.authenticate(
        localizedReason: reason,
        biometricOnly: false,
        persistAcrossBackgrounding: true,
      );
      return ok ? const BiometricResult.ok() : const BiometricResult.failed('Not recognised. Try again.');
    } on LocalAuthException catch (e) {
      return BiometricResult.failed(switch (e.code) {
        LocalAuthExceptionCode.noBiometricsEnrolled || LocalAuthExceptionCode.noCredentialsSet =>
          'Set a screen lock or enrol a fingerprint in the phone settings first.',
        LocalAuthExceptionCode.temporaryLockout ||
        LocalAuthExceptionCode.biometricLockout => 'Too many attempts. Try again later or use your password.',
        LocalAuthExceptionCode.userCanceled || LocalAuthExceptionCode.systemCanceled => 'Unlock cancelled.',
        _ => e.description ?? 'Unlock failed.',
      });
    } on PlatformException catch (e) {
      return BiometricResult.failed(e.message ?? 'Unlock failed.');
    }
  }
}
