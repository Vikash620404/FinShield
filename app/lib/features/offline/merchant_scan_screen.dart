import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import '../../core/format.dart';
import '../../core/offline/offline_store.dart';
import '../../core/offline/offline_token.dart';
import '../../widgets/message_banner.dart';
import 'offline_screen.dart' show money;

/// Merchant: scan (or paste) a customer's code, verify it with no network, take a payment up to its limit.
class MerchantScanScreen extends StatefulWidget {
  const MerchantScanScreen({super.key, required this.verifier, required this.store, required this.shopName});

  final OfflineVerifier verifier;
  final OfflineStore store;
  final String shopName;

  @override
  State<MerchantScanScreen> createState() => _MerchantScanScreenState();
}

class _MerchantScanScreenState extends State<MerchantScanScreen> {
  final _paste = TextEditingController();
  final _amount = TextEditingController();
  bool _useCamera = true;
  OfflineCheck? _check;
  String? _amountError;

  @override
  void dispose() {
    _paste.dispose();
    _amount.dispose();
    super.dispose();
  }

  Future<void> _verify(String raw) async {
    if (_check != null) return;
    // Everything below runs on this phone only: cached key + local spent list. No network.
    final spent = await widget.store.spent();
    final check = widget.verifier.verify(raw, spent: spent);
    if (!mounted) return;
    setState(() {
      _check = check;
      if (check.ok) _amount.text = check.token!.limit;
    });
  }

  Future<void> _accept() async {
    final t = _check!.token!;
    final v = _amount.text.trim();
    final n = double.tryParse(v);
    if (n == null || n <= 0 || !RegExp(r'^\d+(\.\d{1,2})?$').hasMatch(v)) {
      setState(() => _amountError = 'Enter an amount with at most 2 decimals');
      return;
    }
    if (n > t.limitValue) {
      setState(() => _amountError = 'Above this code\'s limit of ${money(t.currency, t.limit)}');
      return;
    }
    final item = QueuedRedemption(
      jti: t.jti,
      token: t.raw,
      amount: n.toStringAsFixed(2),
      currency: t.currency,
      payer: t.payer,
      merchant: widget.shopName,
      acceptedAt: DateTime.now().millisecondsSinceEpoch,
    );
    await widget.store.markSpent(t.jti, t.expiresAt);
    final queue = await widget.store.queue()
      ..add(item);
    await widget.store.saveQueue(queue);
    if (mounted) Navigator.of(context).pop(item);
  }

  @override
  Widget build(BuildContext context) {
    final check = _check;
    return Scaffold(
      appBar: AppBar(
        title: const Text("Customer's code"),
        actions: [
          if (check == null)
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
          if (check == null) ...[
            if (_useCamera)
              ClipRRect(
                borderRadius: BorderRadius.circular(20),
                child: AspectRatio(
                  aspectRatio: 1,
                  child: MobileScanner(
                    onDetect: (capture) {
                      final v = capture.barcodes.map((b) => b.rawValue).whereType<String>().firstOrNull;
                      if (v != null) _verify(v);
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
                ),
              )
            else ...[
              TextField(
                controller: _paste,
                minLines: 3,
                maxLines: 6,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5),
                decoration: const InputDecoration(labelText: 'Paste the code text', alignLabelWithHint: true),
              ),
              const SizedBox(height: 8),
              Row(
                children: [
                  OutlinedButton.icon(
                    onPressed: () async {
                      final data = await Clipboard.getData(Clipboard.kTextPlain);
                      if (data?.text != null) _paste.text = data!.text!;
                    },
                    icon: const Icon(Icons.content_paste_rounded),
                    label: const Text('From clipboard'),
                  ),
                  const Spacer(),
                  FilledButton(onPressed: () => _verify(_paste.text), child: const Text('Verify offline')),
                ],
              ),
            ],
            const SizedBox(height: 16),
            const _OfflineNote(),
          ] else
            _Result(
              check: check,
              amount: _amount,
              amountError: _amountError,
              onAccept: _accept,
              onRetry: () => setState(() {
                _check = null;
                _amountError = null;
              }),
            ),
        ],
      ),
    );
  }
}

class _OfflineNote extends StatelessWidget {
  const _OfflineNote();

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        Icon(Icons.airplanemode_active_rounded, color: Theme.of(context).colorScheme.primary),
        const SizedBox(width: 10),
        const Expanded(
          child: Text(
            'Verification uses only the saved public key and this phone\'s list of used codes. It works in airplane mode.',
            style: TextStyle(fontSize: 13),
          ),
        ),
      ],
    );
  }
}

class _Result extends StatelessWidget {
  const _Result({
    required this.check,
    required this.amount,
    required this.amountError,
    required this.onAccept,
    required this.onRetry,
  });

  final OfflineCheck check;
  final TextEditingController amount;
  final String? amountError;
  final VoidCallback onAccept;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final ok = check.ok;
    final color = ok ? const Color(0xFF2E7D32) : theme.colorScheme.error;
    final t = check.token;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Container(
          padding: const EdgeInsets.all(20),
          decoration: BoxDecoration(
            color: color.withValues(alpha: 0.08),
            borderRadius: BorderRadius.circular(20),
            border: Border.all(color: color.withValues(alpha: 0.4)),
          ),
          child: Column(
            children: [
              Icon(ok ? Icons.verified_rounded : Icons.gpp_bad_rounded, color: color, size: 56),
              const SizedBox(height: 8),
              Text(
                ok ? 'Valid FinShield code' : 'Do not accept',
                style: theme.textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w800, color: color),
              ),
              const SizedBox(height: 4),
              Text(check.reason, textAlign: TextAlign.center),
              if (t != null) ...[
                const SizedBox(height: 14),
                _Line('Customer', t.payer),
                _Line('Limit', money(t.currency, t.limit)),
                _Line('Card', t.card),
                _Line('Expires', formatTime(t.expiresAt.millisecondsSinceEpoch)),
              ],
            ],
          ),
        ),
        const SizedBox(height: 16),
        if (ok) ...[
          TextField(
            controller: amount,
            keyboardType: const TextInputType.numberWithOptions(decimal: true),
            inputFormatters: [FilteringTextInputFormatter.allow(RegExp(r'[\d.]'))],
            style: theme.textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w800),
            decoration: InputDecoration(labelText: 'Amount to charge', errorText: amountError),
          ),
          const SizedBox(height: 12),
          FilledButton.icon(
            onPressed: onAccept,
            icon: const Icon(Icons.point_of_sale_rounded),
            label: const Text('Accept payment'),
          ),
          const SizedBox(height: 8),
          const MessageBanner(
            kind: BannerKind.info,
            message: 'The payment is queued on this phone. Redeem it when you are back online.',
          ),
        ] else
          OutlinedButton.icon(
            onPressed: onRetry,
            icon: const Icon(Icons.replay_rounded),
            label: const Text('Scan another'),
          ),
      ],
    );
  }
}

class _Line extends StatelessWidget {
  const _Line(this.label, this.value);

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        children: [
          SizedBox(
            width: 80,
            child: Text(label, style: TextStyle(color: Theme.of(context).colorScheme.onSurfaceVariant)),
          ),
          Expanded(
            child: Text(value, style: const TextStyle(fontWeight: FontWeight.w700)),
          ),
        ],
      ),
    );
  }
}
