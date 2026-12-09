import 'package:material_ui/material_ui.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:provider/provider.dart';

import '../../core/api_client.dart';
import '../../core/crypto/rsa.dart';
import '../../core/p2p/p2p_crypto.dart';
import '../../core/p2p/trusted_keys.dart';
import '../../widgets/message_banner.dart';
import 'p2p_widgets.dart';

/// Scan a friend's "My key" QR code and check it against the key the server hands out for them.
/// A match proves no one swapped the key in between; the contact is then marked "verified in person".
class ScanKeyScreen extends StatefulWidget {
  const ScanKeyScreen({super.key, required this.trusted});

  final TrustedKeys trusted;

  @override
  State<ScanKeyScreen> createState() => _ScanKeyScreenState();
}

class _ScanKeyScreenState extends State<ScanKeyScreen> {
  final _paste = TextEditingController();
  bool _checking = false;
  bool _done = false;
  bool _useCamera = true;
  String? _error;

  @override
  void dispose() {
    _paste.dispose();
    super.dispose();
  }

  Future<void> _handle(String raw) async {
    if (_checking || _done) return;
    final parsed = P2pCrypto.parseQr(raw);
    if (parsed == null) {
      setState(() => _error = 'That is not a FinShield key code');
      return;
    }
    setState(() {
      _checking = true;
      _error = null;
    });
    try {
      final server = await context.read<ApiClient>().lookupPublicKey(parsed.email);
      final match = server.thumbprint == parsed.thumbprint;
      if (match) await widget.trusted.markVerified(server.email, server.thumbprint);
      if (!mounted) return;
      setState(() => _done = true);
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          icon: Icon(
            match ? Icons.verified_rounded : Icons.gpp_bad_rounded,
            color: match ? const Color(0xFF2E7D32) : Theme.of(ctx).colorScheme.error,
            size: 48,
          ),
          title: Text(match ? 'Key verified' : 'Keys do NOT match'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                match
                    ? '${server.email} is verified. Their requests will show "Verified in person".'
                    : 'The server is giving out a different key for ${server.email} than the one on their phone. '
                          'Do not pay their requests until this is sorted out.',
              ),
              const SizedBox(height: 12),
              const Text('Scanned', style: TextStyle(fontWeight: FontWeight.w700)),
              FingerprintText(RsaLab.displayThumbprint(parsed.thumbprint), size: 14),
              if (!match) ...[
                const SizedBox(height: 8),
                const Text('From the server', style: TextStyle(fontWeight: FontWeight.w700)),
                FingerprintText(RsaLab.displayThumbprint(server.thumbprint), size: 14),
              ],
            ],
          ),
          actions: [FilledButton(onPressed: () => Navigator.pop(ctx), child: const Text('OK'))],
        ),
      );
      if (mounted) Navigator.of(context).pop();
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = e.message);
    } finally {
      if (mounted) setState(() => _checking = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text("Verify a friend's key"),
        actions: [
          TextButton.icon(
            onPressed: () => setState(() => _useCamera = !_useCamera),
            icon: Icon(_useCamera ? Icons.keyboard_rounded : Icons.qr_code_scanner_rounded),
            label: Text(_useCamera ? 'Paste code' : 'Camera'),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_error != null) ...[MessageBanner(message: _error!), const SizedBox(height: 12)],
          if (_useCamera)
            ClipRRect(
              borderRadius: BorderRadius.circular(20),
              child: AspectRatio(
                aspectRatio: 1,
                child: Stack(
                  fit: StackFit.expand,
                  children: [
                    MobileScanner(
                      onDetect: (capture) {
                        for (final b in capture.barcodes) {
                          final v = b.rawValue;
                          if (v != null) {
                            _handle(v);
                            break;
                          }
                        }
                      },
                      errorBuilder: (context, error) => Container(
                        color: Colors.black87,
                        alignment: Alignment.center,
                        padding: const EdgeInsets.all(24),
                        child: Text(
                          'Camera unavailable (${error.errorCode.name}). Use "Paste code" instead.',
                          textAlign: TextAlign.center,
                          style: const TextStyle(color: Colors.white),
                        ),
                      ),
                    ),
                    IgnorePointer(
                      child: Center(
                        child: Container(
                          width: 220,
                          height: 220,
                          decoration: BoxDecoration(
                            border: Border.all(color: Colors.white, width: 3),
                            borderRadius: BorderRadius.circular(18),
                          ),
                        ),
                      ),
                    ),
                    if (_checking)
                      const ColoredBox(
                        color: Colors.black45,
                        child: Center(child: CircularProgressIndicator()),
                      ),
                  ],
                ),
              ),
            )
          else ...[
            TextField(
              controller: _paste,
              minLines: 2,
              maxLines: 4,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
              decoration: const InputDecoration(
                labelText: 'Paste the code text',
                hintText: 'finshield-p2p:v1:friend@example.com:…',
                alignLabelWithHint: true,
              ),
            ),
            const SizedBox(height: 12),
            FilledButton.icon(
              onPressed: _checking ? null : () => _handle(_paste.text),
              icon: const Icon(Icons.fact_check_rounded),
              label: const Text('Check key'),
            ),
          ],
          const SizedBox(height: 16),
          Text(
            "Ask your friend to open P2P Payments → My key, then point the camera at their QR code. "
            'Your phone compares their key with the one the server gives you.',
            textAlign: TextAlign.center,
            style: TextStyle(color: Theme.of(context).colorScheme.onSurfaceVariant),
          ),
        ],
      ),
    );
  }
}
