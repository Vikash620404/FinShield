import 'dart:async';

import 'package:flutter/foundation.dart';

import 'api_client.dart';
import 'biometric.dart';
import 'secure_store.dart';

enum AuthStatus { starting, signedOut, signedIn }

/// App-wide sign-in state, the 15-minute idle timeout (PCI DSS 8.2.8) and the biometric app lock.
///
/// With biometric unlock on, the app starts locked: the stored refresh token is used only after the
/// owner unlocks with fingerprint, face or the phone's screen lock. It also locks again after
/// [lockAfter] in the background. "Use password instead" signs out and goes to the sign-in screen.
class Session extends ChangeNotifier {
  Session({
    required this.api,
    required this.store,
    BiometricAuth? biometric,
    this.idleTimeout = const Duration(minutes: 15),
    this.lockAfter = const Duration(seconds: 30),
  }) : biometric = biometric ?? LocalAuthBiometric() {
    api.onSessionExpired = () {
      if (_status == AuthStatus.signedIn) {
        _signedOut('Your session ended. Please sign in again.');
      }
    };
  }

  final ApiClient api;
  final KeyValueStore store;
  final BiometricAuth biometric;
  final Duration idleTimeout;
  final Duration lockAfter;

  static const lastEmailKey = 'last_email';
  static const biometricKey = 'biometric_unlock';

  AuthStatus _status = AuthStatus.starting;
  Map<String, dynamic>? _user;
  String? _notice;
  Timer? _idleTimer;
  bool _biometricEnabled = false;
  bool _locked = false;
  bool _restorePending = false;
  bool _authenticating = false;
  String? _lockError;
  DateTime? _pausedAt;

  /// Lets the app pop pushed screens when the user is signed out.
  VoidCallback? onSignedOut;

  AuthStatus get status => _status;

  /// The lock screen is showing.
  bool get locked => _locked;
  bool get biometricEnabled => _biometricEnabled;
  bool get authenticating => _authenticating;
  String? get lockError => _lockError;
  Map<String, dynamic>? get user => _user;
  String? get email => _user?['email'] as String?;

  /// One-off message for the sign-in screen (idle logout, server unreachable, ...).
  String? get notice => _notice;

  /// On launch: lock first if biometric unlock is on, otherwise resume with the stored refresh token.
  Future<void> start() async {
    _biometricEnabled = await store.read(biometricKey) == 'on';
    if (_biometricEnabled && await store.read(ApiClient.refreshTokenKey) != null) {
      _locked = true;
      _restorePending = true;
      notifyListeners();
      return;
    }
    await _restore();
  }

  Future<void> _restore() async {
    try {
      if (await api.restore()) {
        await _loadUser();
        return;
      }
    } on ApiException catch (e) {
      _notice = e.message;
    }
    _status = AuthStatus.signedOut;
    notifyListeners();
  }

  Future<void> signIn(String email, String password) async {
    final normalised = email.trim().toLowerCase();
    await api.login(normalised, password, deviceName());
    await store.write(lastEmailKey, normalised);
    await _loadUser();
  }

  Future<void> signUp(String email, String password) async {
    await api.register(email.trim(), password);
    await signIn(email, password);
  }

  Future<void> signOut() async {
    try {
      await api.logout();
    } on ApiException {
      // Local tokens are cleared anyway.
    }
    _signedOut(null);
  }

  Future<void> signOutEverywhere() async {
    try {
      await api.logoutAll();
    } finally {
      _signedOut('You were signed out on every device.');
    }
  }

  Future<String?> lastEmail() => store.read(lastEmailKey);

  // ---------------------------------------------------------------- biometric lock

  /// Asks for fingerprint / face / screen lock. On success the app opens (and on a cold start the
  /// session is restored with the refresh token).
  Future<bool> unlock() async {
    if (_authenticating || !_locked) return !_locked;
    _authenticating = true;
    _lockError = null;
    notifyListeners();
    final result = await biometric.authenticate('Unlock FinShield');
    _authenticating = false;
    if (!result.success) {
      _lockError = result.message;
      notifyListeners();
      return false;
    }
    _locked = false;
    if (_restorePending) {
      _restorePending = false;
      await _restore();
    } else {
      _resetIdleTimer();
      notifyListeners();
    }
    return true;
  }

  /// From the lock screen: end this session and sign in with the password instead.
  Future<void> usePassword() async {
    final pending = _restorePending;
    _locked = false;
    _restorePending = false;
    try {
      // Revoke the stored session on the server too, not only forget it here.
      if (pending && await api.restore()) await api.logout();
      if (!pending) await api.logout();
    } on ApiException {
      // Cleared locally either way.
    }
    await api.clear();
    _signedOut('Sign in with your password.');
  }

  /// Turns the app lock on (after one successful unlock) or off. Returns an error message or null.
  Future<String?> setBiometricEnabled(bool on) async {
    if (on) {
      if (!await biometric.available()) {
        return 'This phone has no screen lock or biometrics set up. Add one in the phone settings first.';
      }
      _authenticating = true;
      final result = await biometric.authenticate('Confirm to turn on biometric unlock');
      _authenticating = false;
      if (!result.success) return result.message ?? 'Not confirmed';
      await store.write(biometricKey, 'on');
    } else {
      await store.delete(biometricKey);
    }
    _biometricEnabled = on;
    notifyListeners();
    return null;
  }

  /// App went to the background.
  void appPaused() {
    if (!_authenticating) _pausedAt ??= DateTime.now();
  }

  /// App came back: lock if it was away long enough. The unlock prompt itself pauses the app on
  /// some phones, so returns during an unlock are ignored.
  void appResumed() {
    final since = _pausedAt;
    _pausedAt = null;
    if (_authenticating || since == null) return;
    if (_status == AuthStatus.signedIn &&
        _biometricEnabled &&
        !_locked &&
        DateTime.now().difference(since) >= lockAfter) {
      _locked = true;
      _lockError = null;
      notifyListeners();
    }
  }

  /// Call on any user interaction: restarts the idle timer.
  void userActivity() {
    if (_status == AuthStatus.signedIn) _resetIdleTimer();
  }

  void clearNotice() {
    _notice = null;
  }

  Future<void> _loadUser() async {
    _user = await api.me();
    _status = AuthStatus.signedIn;
    _notice = null;
    _resetIdleTimer();
    notifyListeners();
  }

  void _resetIdleTimer() {
    _idleTimer?.cancel();
    _idleTimer = Timer(idleTimeout, () async {
      try {
        await api.logout();
      } on ApiException {
        // Signed out locally either way.
      }
      _signedOut('Signed out after ${idleTimeout.inMinutes} minutes of inactivity.');
    });
  }

  void _signedOut(String? notice) {
    _idleTimer?.cancel();
    _locked = false;
    _restorePending = false;
    _user = null;
    _status = AuthStatus.signedOut;
    _notice = notice;
    onSignedOut?.call();
    notifyListeners();
  }

  @override
  void dispose() {
    _idleTimer?.cancel();
    super.dispose();
  }

  static String deviceName() {
    if (kIsWeb) return 'Web browser';
    return switch (defaultTargetPlatform) {
      TargetPlatform.android => 'Android device',
      TargetPlatform.iOS => 'iPhone / iPad',
      TargetPlatform.windows => 'Windows PC',
      TargetPlatform.macOS => 'Mac',
      TargetPlatform.linux => 'Linux PC',
      TargetPlatform.fuchsia => 'Fuchsia device',
    };
  }
}
