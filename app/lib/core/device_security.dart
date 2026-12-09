import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// What the phone itself says about its safety (Android native checks; other platforms report "unknown").
class DeviceReport {
  DeviceReport({
    required this.platform,
    this.rooted,
    this.rootReasons = const [],
    this.emulator,
    this.emulatorReasons = const [],
    this.deviceSecure,
    this.screenCaptureBlocked = false,
    this.model,
  });

  final String platform;
  final bool? rooted;
  final List<String> rootReasons;
  final bool? emulator;
  final List<String> emulatorReasons;

  /// A PIN, pattern, password or biometric lock is set.
  final bool? deviceSecure;
  final bool screenCaptureBlocked;
  final String? model;
}

class DeviceSecurity {
  const DeviceSecurity();

  static const _channel = MethodChannel('finshield/device_security');

  Future<DeviceReport> check() async {
    if (kIsWeb) return DeviceReport(platform: 'web');
    if (defaultTargetPlatform != TargetPlatform.android) {
      return DeviceReport(platform: defaultTargetPlatform.name);
    }
    try {
      final m = Map<String, dynamic>.from(await _channel.invokeMethod<Map>('check') ?? const {});
      return DeviceReport(
        platform: 'android',
        rooted: m['rooted'] as bool?,
        rootReasons: List<String>.from(m['rootReasons'] as List? ?? const []),
        emulator: m['emulator'] as bool?,
        emulatorReasons: List<String>.from(m['emulatorReasons'] as List? ?? const []),
        deviceSecure: m['deviceSecure'] as bool?,
        screenCaptureBlocked: m['screenCaptureBlocked'] == true,
        model: m['model'] as String?,
      );
    } on PlatformException {
      return DeviceReport(platform: 'android');
    } on MissingPluginException {
      return DeviceReport(platform: 'android');
    }
  }
}
