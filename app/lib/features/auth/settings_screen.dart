import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../../core/api_client.dart';
import '../../core/app_config.dart';
import '../../core/net/http_client_factory.dart';
import '../../widgets/message_banner.dart';

/// Server address. Android emulator: http://10.0.2.2:8080 · iOS simulator / web: http://localhost:8080 ·
/// real phone: `http://<PC's local IP>:8080`.
class SettingsScreen extends StatefulWidget {
  const SettingsScreen({super.key});

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  final _formKey = GlobalKey<FormState>();
  late final TextEditingController _url;
  late final TextEditingController _pin;
  bool _busy = false;
  String? _message;
  BannerKind _kind = BannerKind.info;

  @override
  void initState() {
    super.initState();
    final config = context.read<AppConfig>();
    _url = TextEditingController(text: config.baseUrl);
    _pin = TextEditingController(text: config.certificatePin ?? '');
  }

  @override
  void dispose() {
    _url.dispose();
    _pin.dispose();
    super.dispose();
  }

  Future<void> _saveAndTest() async {
    if (_busy || !_formKey.currentState!.validate()) return;
    setState(() {
      _busy = true;
      _message = null;
    });
    final config = context.read<AppConfig>();
    final api = context.read<ApiClient>();
    try {
      await config.setBaseUrl(_url.text);
      await config.setCertificatePin(_pin.text);
      await api.health();
      _show(
        config.certificatePin == null
            ? 'Saved. The server at ${config.baseUrl} is reachable.'
            : 'Saved. The server at ${config.baseUrl} is reachable and its certificate matches the pin.',
        BannerKind.info,
      );
    } on ApiException catch (e) {
      _show('Saved, but: ${e.message}', BannerKind.error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _reset() async {
    final config = context.read<AppConfig>();
    await config.resetBaseUrl();
    await config.setCertificatePin(null);
    _url.text = config.baseUrl;
    _pin.clear();
    _show('Reset to the default for this device.', BannerKind.info);
  }

  void _show(String message, BannerKind kind) {
    if (!mounted) return;
    setState(() {
      _message = message;
      _kind = kind;
    });
  }

  @override
  Widget build(BuildContext context) {
    final muted = TextStyle(color: Theme.of(context).colorScheme.onSurfaceVariant);
    return Scaffold(
      appBar: AppBar(title: const Text('Server settings')),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 480),
            child: Form(
              key: _formKey,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (_message != null) ...[MessageBanner(message: _message!, kind: _kind), const SizedBox(height: 16)],
                  TextFormField(
                    controller: _url,
                    keyboardType: TextInputType.url,
                    autocorrect: false,
                    validator: (v) => AppConfig.validate(v ?? ''),
                    decoration: const InputDecoration(labelText: 'Server URL', prefixIcon: Icon(Icons.dns_outlined)),
                  ),
                  const SizedBox(height: 12),
                  Text('Android emulator: http://10.0.2.2:8080', style: muted),
                  Text('iOS simulator or web: http://localhost:8080', style: muted),
                  Text("Real phone on the same Wi-Fi: http://<PC's local IP>:8080", style: muted),
                  const SizedBox(height: 24),
                  TextFormField(
                    controller: _pin,
                    enabled: pinningSupported,
                    autocorrect: false,
                    minLines: 1,
                    maxLines: 3,
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
                    validator: (v) => (v == null || v.trim().isEmpty || AppConfig.normalisePin(v) != null)
                        ? null
                        : 'A SHA-256 fingerprint is 64 hex characters (colons allowed)',
                    decoration: const InputDecoration(
                      labelText: 'Pinned certificate SHA-256 (optional)',
                      prefixIcon: Icon(Icons.push_pin_outlined),
                      helperText: 'HTTPS only. Paste the fingerprint the server prints at start.',
                      helperMaxLines: 2,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    pinningSupported
                        ? 'With a pin set, the app trusts only that exact certificate: a fake one, even from a real '
                              'certificate authority, is refused. HTTPS: run scripts\\gen-cert.ps1, then use https://10.0.2.2:8443.'
                        : 'In a browser the browser controls TLS, so pinning is not available here.',
                    style: muted,
                  ),
                  const SizedBox(height: 24),
                  FilledButton(
                    onPressed: _busy ? null : _saveAndTest,
                    child: _busy
                        ? const SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Text('Save and test connection'),
                  ),
                  const SizedBox(height: 8),
                  TextButton(onPressed: _busy ? null : _reset, child: const Text('Reset to default')),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
