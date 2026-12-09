import 'package:http/http.dart' as http;

import '../app_config.dart';
import 'pinning_client_stub.dart' if (dart.library.io) 'pinning_client_io.dart' as impl;

/// The HTTP client the app uses. On Android, iOS and desktop it enforces certificate pinning
/// when a pin is set in Settings; in a browser the browser owns TLS, so no pinning is possible.
http.Client createHttpClient(AppConfig config) => impl.createPinningClient(config);

/// True when this platform can pin certificates.
bool get pinningSupported => impl.pinningSupported;
