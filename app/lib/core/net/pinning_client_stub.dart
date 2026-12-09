import 'package:http/http.dart' as http;

import '../app_config.dart';

http.Client createPinningClient(AppConfig config) => http.Client();

const bool pinningSupported = false;
