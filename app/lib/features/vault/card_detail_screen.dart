import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../../core/api_client.dart';
import '../../core/format.dart';
import '../../core/vault_models.dart';
import '../../widgets/message_banner.dart';
import '../../widgets/payment_card.dart';

/// One card: make a simulated charge, see its history, or remove it.
class CardDetailScreen extends StatefulWidget {
  const CardDetailScreen({super.key, required this.card});

  final VaultCard card;

  @override
  State<CardDetailScreen> createState() => _CardDetailScreenState();
}

class _CardDetailScreenState extends State<CardDetailScreen> {
  final _amount = TextEditingController();
  String _currency = 'INR';
  bool _busy = false;
  String? _error;
  late Future<List<Charge>> _history;

  static const _currencies = ['INR', 'USD', 'EUR', 'GBP'];

  @override
  void initState() {
    super.initState();
    _history = context.read<ApiClient>().charges(widget.card.id);
  }

  @override
  void dispose() {
    _amount.dispose();
    super.dispose();
  }

  String? _validateAmount() {
    final v = _amount.text.trim();
    final n = double.tryParse(v);
    if (n == null || n <= 0) return 'Enter an amount';
    if (n > 100000) return 'Maximum is 100000';
    if (!RegExp(r'^\d+(\.\d{1,2})?$').hasMatch(v)) return 'Use at most 2 decimals';
    return null;
  }

  Future<void> _charge() async {
    final problem = _validateAmount();
    if (problem != null) {
      setState(() => _error = problem);
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    final api = context.read<ApiClient>();
    try {
      final charge = await api.charge(widget.card.id, _amount.text.trim(), _currency);
      if (!mounted) return;
      _amount.clear();
      setState(() => _history = api.charges(widget.card.id));
      await showModalBottomSheet<void>(
        context: context,
        showDragHandle: true,
        builder: (_) => _ChargeResult(charge: charge, card: widget.card),
      );
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = e.message);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _delete() async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        icon: const Icon(Icons.delete_outline),
        title: Text('Remove ${widget.card.brand.label} •• ${widget.card.last4}?'),
        content: const Text('The encrypted card number and its charge history are deleted from the server.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
          FilledButton(
            style: FilledButton.styleFrom(backgroundColor: Theme.of(ctx).colorScheme.error),
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Remove'),
          ),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    final navigator = Navigator.of(context);
    try {
      await context.read<ApiClient>().deleteCard(widget.card.id);
      navigator.pop(true);
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = e.message);
    }
  }

  @override
  Widget build(BuildContext context) {
    final card = widget.card;
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: Text('${card.brand.label} •• ${card.last4}'),
        actions: [IconButton(tooltip: 'Remove card', icon: const Icon(Icons.delete_outline), onPressed: _delete)],
      ),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
        children: [
          Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 480),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Hero(
                    tag: 'card-${card.id}',
                    child: PaymentCardView(
                      brand: card.brand,
                      number: card.masked,
                      holder: card.holder,
                      expiry: card.expiry,
                      dimmed: card.expired,
                      badge: card.expired ? 'Expired' : null,
                    ),
                  ),
                  const SizedBox(height: 12),
                  Row(
                    children: [
                      Icon(Icons.token_outlined, size: 16, color: theme.colorScheme.onSurfaceVariant),
                      const SizedBox(width: 6),
                      Expanded(
                        child: Text(
                          card.id,
                          overflow: TextOverflow.ellipsis,
                          style: theme.textTheme.bodySmall?.copyWith(
                            fontFamily: 'monospace',
                            color: theme.colorScheme.onSurfaceVariant,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 20),
                  _Section(
                    icon: Icons.point_of_sale_rounded,
                    title: 'Make a test payment',
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        if (_error != null) ...[MessageBanner(message: _error!), const SizedBox(height: 12)],
                        TextField(
                          controller: _amount,
                          keyboardType: const TextInputType.numberWithOptions(decimal: true),
                          inputFormatters: [FilteringTextInputFormatter.allow(RegExp(r'[\d.]'))],
                          style: theme.textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w700),
                          decoration: InputDecoration(labelText: 'Amount', prefixText: '${Charge.symbols[_currency]} '),
                          onSubmitted: (_) => _charge(),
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
                        FilledButton.icon(
                          onPressed: _busy ? null : _charge,
                          icon: _busy
                              ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                              : const Icon(Icons.bolt_rounded),
                          label: const Text('Charge card'),
                        ),
                        const SizedBox(height: 8),
                        Text(
                          'The server decrypts the number only in memory to "send" it to a simulated processor, then wipes it.',
                          style: theme.textTheme.bodySmall?.copyWith(color: theme.colorScheme.onSurfaceVariant),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 16),
                  _Section(
                    icon: Icons.receipt_long_rounded,
                    title: 'Recent payments',
                    child: FutureBuilder<List<Charge>>(
                      future: _history,
                      builder: (context, snap) {
                        if (snap.connectionState != ConnectionState.done) {
                          return const Padding(
                            padding: EdgeInsets.all(12),
                            child: Center(child: CircularProgressIndicator()),
                          );
                        }
                        if (snap.hasError) return Text('${snap.error}');
                        final rows = snap.data!;
                        if (rows.isEmpty) {
                          return Text('No payments yet.', style: TextStyle(color: theme.colorScheme.onSurfaceVariant));
                        }
                        return Column(children: [for (final c in rows) _ChargeTile(charge: c)]);
                      },
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _Section extends StatelessWidget {
  const _Section({required this.icon, required this.title, required this.child});

  final IconData icon;
  final String title;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Card(
      elevation: 0,
      color: scheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(18)),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Icon(icon, color: scheme.primary),
                const SizedBox(width: 8),
                Text(title, style: Theme.of(context).textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w700)),
              ],
            ),
            const SizedBox(height: 14),
            child,
          ],
        ),
      ),
    );
  }
}

class _ChargeTile extends StatelessWidget {
  const _ChargeTile({required this.charge});

  final Charge charge;

  @override
  Widget build(BuildContext context) {
    final ok = charge.approved;
    final color = ok ? const Color(0xFF2E7D32) : Theme.of(context).colorScheme.error;
    return ListTile(
      contentPadding: EdgeInsets.zero,
      leading: CircleAvatar(
        backgroundColor: color.withValues(alpha: 0.12),
        child: Icon(ok ? Icons.check_rounded : Icons.close_rounded, color: color),
      ),
      title: Text(charge.display, style: const TextStyle(fontWeight: FontWeight.w700)),
      subtitle: Text(ok ? 'Approved · code ${charge.authCode}' : 'Declined · ${charge.reason ?? ''}'),
      trailing: Text(formatTime(charge.createdAt), style: Theme.of(context).textTheme.bodySmall),
    );
  }
}

class _ChargeResult extends StatelessWidget {
  const _ChargeResult({required this.charge, required this.card});

  final Charge charge;
  final VaultCard card;

  @override
  Widget build(BuildContext context) {
    final ok = charge.approved;
    final color = ok ? const Color(0xFF2E7D32) : Theme.of(context).colorScheme.error;
    final theme = Theme.of(context);
    return SafeArea(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(24, 0, 24, 24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TweenAnimationBuilder<double>(
              tween: Tween(begin: 0.4, end: 1),
              duration: const Duration(milliseconds: 450),
              curve: Curves.elasticOut,
              builder: (_, v, child) => Transform.scale(scale: v, child: child),
              child: CircleAvatar(
                radius: 36,
                backgroundColor: color.withValues(alpha: 0.12),
                child: Icon(ok ? Icons.check_circle_rounded : Icons.cancel_rounded, color: color, size: 48),
              ),
            ),
            const SizedBox(height: 16),
            Text(
              ok ? 'Payment approved' : 'Payment declined',
              style: theme.textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w800),
            ),
            const SizedBox(height: 4),
            Text(charge.display, style: theme.textTheme.displaySmall?.copyWith(fontWeight: FontWeight.w800)),
            const SizedBox(height: 8),
            Text('${card.brand.label} •• ${card.last4}', style: TextStyle(color: theme.colorScheme.onSurfaceVariant)),
            const SizedBox(height: 16),
            if (ok)
              Chip(avatar: const Icon(Icons.verified_rounded, size: 18), label: Text('Auth code ${charge.authCode}'))
            else
              Text(charge.reason ?? '', style: TextStyle(color: color)),
            const SizedBox(height: 16),
            SizedBox(
              width: double.infinity,
              child: FilledButton(onPressed: () => Navigator.pop(context), child: const Text('Done')),
            ),
          ],
        ),
      ),
    );
  }
}
