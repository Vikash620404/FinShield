import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../../core/api_client.dart';
import '../../core/crypto/rsa.dart';
import '../../core/p2p/p2p_crypto.dart';
import '../../core/p2p/trusted_keys.dart';
import '../../core/validators.dart';
import '../../core/vault_models.dart';
import '../../widgets/message_banner.dart';
import 'p2p_widgets.dart';

/// Ask someone for money. The request is encrypted and signed on this phone before it leaves.
class RequestMoneyScreen extends StatefulWidget {
  const RequestMoneyScreen({super.key, required this.keys, required this.myEmail, required this.trusted});

  final RsaKeys keys;
  final String myEmail;
  final TrustedKeys trusted;

  @override
  State<RequestMoneyScreen> createState() => _RequestMoneyScreenState();
}

class _RequestMoneyScreenState extends State<RequestMoneyScreen> {
  final _formKey = GlobalKey<FormState>();
  final _email = TextEditingController();
  final _amount = TextEditingController();
  final _note = TextEditingController();
  String _currency = 'INR';
  bool _busy = false;
  String? _error;

  static const _currencies = ['INR', 'USD', 'EUR', 'GBP'];

  @override
  void dispose() {
    _email.dispose();
    _amount.dispose();
    _note.dispose();
    super.dispose();
  }

  String? _validateEmail(String? v) {
    final basic = EmailValidator.validate(v);
    if (basic != null) return basic;
    if (v!.trim().toLowerCase() == widget.myEmail) return 'You cannot request money from yourself';
    return null;
  }

  String? _validateAmount(String? v) {
    final t = (v ?? '').trim();
    final n = double.tryParse(t);
    if (n == null || n <= 0) return 'Enter an amount';
    if (n > 100000) return 'Maximum is 100000';
    if (!RegExp(r'^\d+(\.\d{1,2})?$').hasMatch(t)) return 'At most 2 decimals';
    return null;
  }

  Future<void> _send() async {
    if (_busy || !_formKey.currentState!.validate()) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    final api = context.read<ApiClient>();
    final navigator = Navigator.of(context);
    try {
      final recipient = await api.lookupPublicKey(_email.text);
      final trust = await widget.trusted.check(recipient.email, recipient.thumbprint);
      if (!mounted) return;
      final go = await showModalBottomSheet<bool>(
        context: context,
        showDragHandle: true,
        isScrollControlled: true,
        builder: (_) => _ConfirmSheet(
          email: recipient.email,
          thumbprint: recipient.thumbprint,
          trust: trust,
          amount: '${Charge.symbols[_currency]}${_amount.text.trim()}',
        ),
      );
      if (go != true) return;
      final sealed = P2pCrypto.seal(
        me: widget.keys,
        recipient: recipient.key,
        fromEmail: widget.myEmail,
        toEmail: recipient.email,
        amount: _normalise(_amount.text.trim()),
        currency: _currency,
        note: _note.text.trim(),
      );
      await api.sendPaymentRequest(recipient.email, sealed.envelope, sealed.signature);
      navigator.pop(true);
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = e.message);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  static String _normalise(String amount) => double.parse(amount).toStringAsFixed(2);

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(title: const Text('Request money')),
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.fromLTRB(20, 12, 20, 32),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 460),
              child: Form(
                key: _formKey,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    if (_error != null) ...[MessageBanner(message: _error!), const SizedBox(height: 16)],
                    TextFormField(
                      controller: _email,
                      keyboardType: TextInputType.emailAddress,
                      autocorrect: false,
                      textInputAction: TextInputAction.next,
                      validator: _validateEmail,
                      decoration: const InputDecoration(
                        labelText: "Friend's email",
                        prefixIcon: Icon(Icons.person_search_rounded),
                      ),
                    ),
                    const SizedBox(height: 16),
                    TextFormField(
                      controller: _amount,
                      keyboardType: const TextInputType.numberWithOptions(decimal: true),
                      inputFormatters: [FilteringTextInputFormatter.allow(RegExp(r'[\d.]'))],
                      validator: _validateAmount,
                      style: theme.textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w800),
                      decoration: InputDecoration(labelText: 'Amount', prefixText: '${Charge.symbols[_currency]} '),
                    ),
                    const SizedBox(height: 12),
                    Wrap(
                      spacing: 8,
                      children: [
                        for (final c in _currencies)
                          ChoiceChip(
                            label: Text(c),
                            selected: _currency == c,
                            onSelected: (_) => setState(() => _currency = c),
                          ),
                      ],
                    ),
                    const SizedBox(height: 16),
                    TextFormField(
                      controller: _note,
                      maxLength: 140,
                      decoration: const InputDecoration(
                        labelText: "What's it for?",
                        prefixIcon: Icon(Icons.edit_note_rounded),
                      ),
                    ),
                    const SizedBox(height: 8),
                    Container(
                      padding: const EdgeInsets.all(14),
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(14),
                        border: Border.all(color: theme.colorScheme.outlineVariant),
                      ),
                      child: const Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          _Step(
                            Icons.enhanced_encryption_rounded,
                            'Amount and note are encrypted here with AES-256-GCM',
                          ),
                          _Step(Icons.vpn_key_rounded, "The AES key is wrapped for your friend's key and for yours"),
                          _Step(Icons.draw_rounded, "Your phone signs the request with its private key"),
                          _Step(Icons.visibility_off_rounded, 'The server checks the signature but cannot read it'),
                        ],
                      ),
                    ),
                    const SizedBox(height: 20),
                    FilledButton.icon(
                      onPressed: _busy ? null : _send,
                      icon: _busy
                          ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                          : const Icon(Icons.send_rounded),
                      label: const Text('Continue'),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _Step extends StatelessWidget {
  const _Step(this.icon, this.text);

  final IconData icon;
  final String text;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        children: [
          Icon(icon, size: 18, color: Theme.of(context).colorScheme.primary),
          const SizedBox(width: 10),
          Expanded(child: Text(text, style: const TextStyle(fontSize: 13))),
        ],
      ),
    );
  }
}

/// Shows whose key the request will be encrypted for, before sending.
class _ConfirmSheet extends StatelessWidget {
  const _ConfirmSheet({required this.email, required this.thumbprint, required this.trust, required this.amount});

  final String email;
  final String thumbprint;
  final KeyTrust trust;
  final String amount;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return SafeArea(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(24, 0, 24, 24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text('Request $amount from', style: theme.textTheme.titleMedium),
            Text(email, style: theme.textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w800)),
            const SizedBox(height: 16),
            Text("Their key fingerprint", style: theme.textTheme.labelMedium),
            const SizedBox(height: 4),
            FingerprintText(RsaLab.displayThumbprint(thumbprint), size: 16),
            const SizedBox(height: 10),
            Align(
              alignment: Alignment.center,
              child: TrustBadge(trust: trust),
            ),
            const SizedBox(height: 10),
            if (trust == KeyTrust.changed)
              const MessageBanner(
                message:
                    'This key is different from the one you saw before. Only continue if your friend changed phones.',
              )
            else if (trust != KeyTrust.verifiedInPerson)
              const MessageBanner(
                kind: BannerKind.info,
                message: "Tip: scan your friend's code in the My key tab to verify this fingerprint in person.",
              ),
            const SizedBox(height: 16),
            FilledButton.icon(
              onPressed: () => Navigator.pop(context, true),
              icon: const Icon(Icons.lock_rounded),
              label: const Text('Encrypt, sign and send'),
            ),
            TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Cancel')),
          ],
        ),
      ),
    );
  }
}
