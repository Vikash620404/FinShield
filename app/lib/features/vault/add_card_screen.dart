import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../../core/api_client.dart';
import '../../core/pci/card_utils.dart';
import '../../widgets/message_banner.dart';
import '../../widgets/payment_card.dart';

/// Add a card with a live preview. On save the details are sealed in a secure envelope on this
/// device; the server replies with a token, and every field here is cleared.
class AddCardScreen extends StatefulWidget {
  const AddCardScreen({super.key});

  @override
  State<AddCardScreen> createState() => _AddCardScreenState();
}

class _AddCardScreenState extends State<AddCardScreen> {
  final _formKey = GlobalKey<FormState>();
  final _number = TextEditingController();
  final _holder = TextEditingController();
  final _expiry = TextEditingController();
  final _cvv = TextEditingController();
  final _cvvFocus = FocusNode();
  bool _busy = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    for (final c in [_number, _holder, _expiry, _cvv]) {
      c.addListener(_refresh);
    }
    _cvvFocus.addListener(_refresh);
  }

  void _refresh() => setState(() {});

  @override
  void dispose() {
    for (final c in [_number, _holder, _expiry, _cvv]) {
      c.clear(); // drop card data from memory as soon as we can
      c.dispose();
    }
    _cvvFocus.dispose();
    super.dispose();
  }

  CardBrand get _brand => CardUtils.brand(CardUtils.digitsOnly(_number.text));

  Future<void> _save() async {
    if (_busy || !_formKey.currentState!.validate()) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    final parts = _expiry.text.split('/');
    final navigator = Navigator.of(context);
    try {
      final card = await context.read<ApiClient>().addCard(
        pan: CardUtils.digitsOnly(_number.text),
        holder: _holder.text.trim(),
        expMonth: int.parse(parts[0]),
        expYear: 2000 + int.parse(parts[1]),
        cvv: _cvv.text,
      );
      _cvv.clear();
      _number.clear();
      navigator.pop(card);
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = e.message);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final brand = _brand;
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(title: const Text('Add a card')),
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.fromLTRB(20, 8, 20, 32),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 460),
              child: Form(
                key: _formKey,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    PaymentCardView(
                      brand: brand,
                      number: _number.text,
                      holder: _holder.text,
                      expiry: _expiry.text,
                      showBack: _cvvFocus.hasFocus,
                      cvvLength: _cvv.text.length,
                    ),
                    const SizedBox(height: 24),
                    if (_error != null) ...[MessageBanner(message: _error!), const SizedBox(height: 16)],
                    TextFormField(
                      controller: _number,
                      keyboardType: TextInputType.number,
                      autocorrect: false,
                      enableSuggestions: false,
                      textInputAction: TextInputAction.next,
                      autofillHints: const [AutofillHints.creditCardNumber],
                      inputFormatters: [FilteringTextInputFormatter.allow(RegExp(r'[\d ]')), CardNumberFormatter()],
                      validator: CardUtils.validateNumber,
                      decoration: InputDecoration(
                        labelText: 'Card number',
                        prefixIcon: const Icon(Icons.credit_card),
                        suffixIcon: brand == CardBrand.card
                            ? null
                            : Padding(
                                padding: const EdgeInsets.only(right: 12),
                                child: Chip(
                                  label: Text(brand.label),
                                  visualDensity: VisualDensity.compact,
                                  padding: EdgeInsets.zero,
                                ),
                              ),
                      ),
                    ),
                    const SizedBox(height: 16),
                    TextFormField(
                      controller: _holder,
                      textCapitalization: TextCapitalization.characters,
                      textInputAction: TextInputAction.next,
                      autofillHints: const [AutofillHints.creditCardName],
                      maxLength: 26,
                      validator: CardUtils.validateHolder,
                      decoration: const InputDecoration(
                        labelText: 'Name on card',
                        prefixIcon: Icon(Icons.person_outline),
                        counterText: '',
                      ),
                    ),
                    const SizedBox(height: 16),
                    Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Expanded(
                          child: TextFormField(
                            controller: _expiry,
                            keyboardType: TextInputType.number,
                            textInputAction: TextInputAction.next,
                            autofillHints: const [AutofillHints.creditCardExpirationDate],
                            inputFormatters: [ExpiryFormatter()],
                            validator: (v) => CardUtils.validateExpiry(v),
                            decoration: const InputDecoration(
                              labelText: 'Expiry',
                              hintText: 'MM/YY',
                              prefixIcon: Icon(Icons.event_outlined),
                            ),
                          ),
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          child: TextFormField(
                            controller: _cvv,
                            focusNode: _cvvFocus,
                            keyboardType: TextInputType.number,
                            obscureText: true,
                            autocorrect: false,
                            enableSuggestions: false,
                            textInputAction: TextInputAction.done,
                            autofillHints: const [AutofillHints.creditCardSecurityCode],
                            inputFormatters: [
                              FilteringTextInputFormatter.digitsOnly,
                              LengthLimitingTextInputFormatter(brand.cvvLength),
                            ],
                            validator: (v) => CardUtils.validateCvv(v, brand),
                            onFieldSubmitted: (_) => _save(),
                            decoration: InputDecoration(
                              labelText: brand == CardBrand.amex ? 'CID' : 'CVV',
                              prefixIcon: const Icon(Icons.password_outlined),
                            ),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 20),
                    const _EncryptionSteps(),
                    const SizedBox(height: 20),
                    FilledButton.icon(
                      onPressed: _busy ? null : _save,
                      icon: _busy
                          ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                          : const Icon(Icons.lock_rounded),
                      label: Text(_busy ? 'Encrypting and saving…' : 'Encrypt and save card'),
                    ),
                    const SizedBox(height: 12),
                    Text(
                      'Test cards: 4242 4242 4242 4242 (approves) · 4000 0000 0000 0002 (declines) · 3782 822463 10005 (Amex)',
                      textAlign: TextAlign.center,
                      style: theme.textTheme.bodySmall?.copyWith(color: theme.colorScheme.onSurfaceVariant),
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

class _EncryptionSteps extends StatelessWidget {
  const _EncryptionSteps();

  static const _steps = [
    (Icons.key_rounded, 'A new AES-256 key and 12-byte IV are made on this phone'),
    (Icons.enhanced_encryption_outlined, 'Card details are sealed with AES-GCM'),
    (Icons.vpn_key_outlined, "The AES key is wrapped with the server's RSA public key"),
    (Icons.token_outlined, 'The server keeps the number encrypted and returns only a token'),
  ];

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: scheme.outlineVariant),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            'What happens when you save',
            style: Theme.of(context).textTheme.labelLarge?.copyWith(fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 10),
          for (final (i, (icon, text)) in _steps.indexed)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 4),
              child: Row(
                children: [
                  CircleAvatar(
                    radius: 13,
                    backgroundColor: scheme.primaryContainer,
                    child: Text('${i + 1}', style: TextStyle(fontSize: 12, color: scheme.onPrimaryContainer)),
                  ),
                  const SizedBox(width: 10),
                  Icon(icon, size: 18, color: scheme.primary),
                  const SizedBox(width: 8),
                  Expanded(child: Text(text, style: const TextStyle(fontSize: 13))),
                ],
              ),
            ),
        ],
      ),
    );
  }
}
