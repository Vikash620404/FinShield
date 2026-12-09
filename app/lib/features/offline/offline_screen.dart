import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../../core/api_client.dart';
import '../../core/crypto/ec.dart';
import '../../core/format.dart';
import '../../core/offline/offline_store.dart';
import '../../core/offline/offline_token.dart';
import '../../core/secure_store.dart';
import '../../core/session.dart';
import '../../core/vault_models.dart';
import '../../widgets/message_banner.dart';
import 'merchant_scan_screen.dart';
import 'token_qr_screen.dart';

String money(String currency, String amount) => '${Charge.symbols[currency] ?? '$currency '}$amount';

/// Offline Pay: customers create signed spending codes; merchants verify them with no internet.
class OfflineScreen extends StatefulWidget {
  const OfflineScreen({super.key});

  @override
  State<OfflineScreen> createState() => _OfflineScreenState();
}

class _OfflineScreenState extends State<OfflineScreen> {
  late final OfflineStore _store;

  @override
  void initState() {
    super.initState();
    final userId = context.read<Session>().user?['id'] as String? ?? 'unknown';
    _store = OfflineStore(context.read<KeyValueStore>(), userId);
  }

  @override
  Widget build(BuildContext context) {
    return DefaultTabController(
      length: 2,
      child: Scaffold(
        appBar: AppBar(
          title: const Text('Offline Pay'),
          bottom: const TabBar(
            tabs: [
              Tab(icon: Icon(Icons.qr_code_2_rounded), text: 'Pay (customer)'),
              Tab(icon: Icon(Icons.storefront_rounded), text: 'Accept (merchant)'),
            ],
          ),
        ),
        body: TabBarView(
          children: [
            _CustomerTab(store: _store),
            _MerchantTab(store: _store),
          ],
        ),
      ),
    );
  }
}

// ====================================================================== customer

class _CustomerTab extends StatefulWidget {
  const _CustomerTab({required this.store});

  final OfflineStore store;

  @override
  State<_CustomerTab> createState() => _CustomerTabState();
}

class _CustomerTabState extends State<_CustomerTab> {
  late Future<List<Map<String, dynamic>>> _tokens;

  @override
  void initState() {
    super.initState();
    _tokens = context.read<ApiClient>().offlineTokens();
  }

  void _reload() => setState(() => _tokens = context.read<ApiClient>().offlineTokens());

  Future<void> _create() async {
    final created = await showModalBottomSheet<Map<String, dynamic>>(
      context: context,
      isScrollControlled: true,
      showDragHandle: true,
      builder: (_) => const _NewTokenSheet(),
    );
    if (created == null || !mounted) return;
    await widget.store.saveMyToken(created['jti'] as String, created['token'] as String);
    _reload();
    if (!mounted) return;
    _show(created['jti'] as String, created);
  }

  Future<void> _show(String jti, Map<String, dynamic> row) async {
    final token = (await widget.store.myTokens())[jti];
    if (!mounted) return;
    if (token == null) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('This code was created on another device, so it cannot be shown here.')),
      );
      return;
    }
    await Navigator.of(context).push(
      MaterialPageRoute(
        builder: (_) => TokenQrScreen(token: token, row: row),
      ),
    );
    if (mounted) _reload();
  }

  Future<void> _revoke(String jti) async {
    try {
      await context.read<ApiClient>().revokeOfflineToken(jti);
    } on ApiException catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.message)));
    }
    if (mounted) _reload();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return RefreshIndicator(
      onRefresh: () async => _reload(),
      child: ListView(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 32),
        children: [
          Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 560),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Container(
                    padding: const EdgeInsets.all(18),
                    decoration: BoxDecoration(
                      borderRadius: BorderRadius.circular(20),
                      gradient: const LinearGradient(colors: [Color(0xFFBF360C), Color(0xFFF4511E), Color(0xFFFFA000)]),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          'Pay without internet',
                          style: TextStyle(color: Colors.white, fontSize: 20, fontWeight: FontWeight.w800),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          'Create a code while you are online. The shop can check it with no network: '
                          'FinShield signed it with its ECDSA P-256 key.',
                          style: TextStyle(color: Colors.white.withValues(alpha: 0.9)),
                        ),
                        const SizedBox(height: 14),
                        FilledButton.icon(
                          style: FilledButton.styleFrom(
                            backgroundColor: Colors.white,
                            foregroundColor: const Color(0xFFBF360C),
                          ),
                          onPressed: _create,
                          icon: const Icon(Icons.add_rounded),
                          label: const Text('New payment code'),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 20),
                  Text('My codes', style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w800)),
                  const SizedBox(height: 10),
                  FutureBuilder<List<Map<String, dynamic>>>(
                    future: _tokens,
                    builder: (context, snap) {
                      if (snap.connectionState != ConnectionState.done) {
                        return const Padding(
                          padding: EdgeInsets.all(24),
                          child: Center(child: CircularProgressIndicator()),
                        );
                      }
                      if (snap.hasError) return MessageBanner(message: '${snap.error}');
                      final rows = snap.data!;
                      if (rows.isEmpty) {
                        return Text('No codes yet.', style: TextStyle(color: theme.colorScheme.onSurfaceVariant));
                      }
                      return Column(
                        children: [
                          for (final r in rows)
                            _TokenTile(
                              row: r,
                              onShow: () => _show(r['jti'] as String, r),
                              onRevoke: () => _revoke(r['jti'] as String),
                            ),
                        ],
                      );
                    },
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

class _TokenTile extends StatelessWidget {
  const _TokenTile({required this.row, required this.onShow, required this.onRevoke});

  final Map<String, dynamic> row;
  final VoidCallback onShow;
  final VoidCallback onRevoke;

  @override
  Widget build(BuildContext context) {
    final status = row['status'] as String;
    final active = status == 'active';
    final (Color color, IconData icon) = switch (status) {
      'active' => (const Color(0xFF2E7D32), Icons.qr_code_2_rounded),
      'redeemed' => (const Color(0xFF1565C0), Icons.check_circle_rounded),
      'revoked' => (Theme.of(context).colorScheme.error, Icons.block_rounded),
      _ => (Colors.grey, Icons.timer_off_rounded),
    };
    final currency = row['currency'] as String;
    final subtitle = switch (status) {
      'redeemed' => 'Paid ${money(currency, row['amount'] as String)} to ${row['merchant']} · ${row['card']}',
      'active' => 'Valid until ${formatTime(row['expiresAt'] as int)} · ${row['card']}',
      'revoked' => 'Revoked · ${row['card']}',
      _ => 'Expired ${formatTime(row['expiresAt'] as int)} · ${row['card']}',
    };
    return Card(
      elevation: 0,
      color: Theme.of(context).colorScheme.surfaceContainerLow,
      margin: const EdgeInsets.only(bottom: 10),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
      child: ListTile(
        onTap: active ? onShow : null,
        leading: CircleAvatar(
          backgroundColor: color.withValues(alpha: 0.12),
          child: Icon(icon, color: color),
        ),
        title: Text(
          'Up to ${money(currency, row['limit'] as String)}',
          style: const TextStyle(fontWeight: FontWeight.w700),
        ),
        subtitle: Text(subtitle),
        trailing: active
            ? PopupMenuButton<String>(
                onSelected: (v) => v == 'show' ? onShow() : onRevoke(),
                itemBuilder: (_) => const [
                  PopupMenuItem(value: 'show', child: Text('Show QR code')),
                  PopupMenuItem(value: 'revoke', child: Text('Revoke')),
                ],
              )
            : Text(
                status,
                style: TextStyle(color: color, fontWeight: FontWeight.w700),
              ),
      ),
    );
  }
}

class _NewTokenSheet extends StatefulWidget {
  const _NewTokenSheet();

  @override
  State<_NewTokenSheet> createState() => _NewTokenSheetState();
}

class _NewTokenSheetState extends State<_NewTokenSheet> {
  final _limit = TextEditingController(text: '500');
  String _currency = 'INR';
  int _ttl = 60;
  String? _cardId;
  bool _busy = false;
  String? _error;
  late final Future<List<VaultCard>> _cards = context.read<ApiClient>().cards();

  static const _ttls = {15: '15 min', 60: '1 hour', 240: '4 hours', 1440: '24 hours'};

  @override
  void dispose() {
    _limit.dispose();
    super.dispose();
  }

  Future<void> _create() async {
    final t = _limit.text.trim();
    final n = double.tryParse(t);
    if (n == null || n <= 0 || n > 50000 || !RegExp(r'^\d+(\.\d{1,2})?$').hasMatch(t)) {
      setState(() => _error = 'Limit must be 0.01 to 50000 with at most 2 decimals');
      return;
    }
    if (_cardId == null) {
      setState(() => _error = 'Choose the card this code spends from');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    final navigator = Navigator.of(context);
    try {
      final created = await context.read<ApiClient>().issueOfflineToken(
        limit: n.toStringAsFixed(2),
        currency: _currency,
        ttlMinutes: _ttl,
        cardId: _cardId!,
      );
      navigator.pop(created);
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = e.message);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return SafeArea(
      child: Padding(
        padding: EdgeInsets.fromLTRB(20, 0, 20, 20 + MediaQuery.viewInsetsOf(context).bottom),
        child: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text('New payment code', style: theme.textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w800)),
              const SizedBox(height: 16),
              if (_error != null) ...[MessageBanner(message: _error!), const SizedBox(height: 12)],
              TextField(
                controller: _limit,
                keyboardType: const TextInputType.numberWithOptions(decimal: true),
                inputFormatters: [FilteringTextInputFormatter.allow(RegExp(r'[\d.]'))],
                style: theme.textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w800),
                decoration: InputDecoration(labelText: 'Spending limit', prefixText: '${Charge.symbols[_currency]} '),
              ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 8,
                children: [
                  for (final c in const ['INR', 'USD', 'EUR', 'GBP'])
                    ChoiceChip(
                      label: Text(c),
                      selected: _currency == c,
                      onSelected: (_) => setState(() => _currency = c),
                    ),
                ],
              ),
              const SizedBox(height: 16),
              Text('Valid for', style: theme.textTheme.labelLarge),
              const SizedBox(height: 6),
              Wrap(
                spacing: 8,
                children: [
                  for (final e in _ttls.entries)
                    ChoiceChip(
                      label: Text(e.value),
                      selected: _ttl == e.key,
                      onSelected: (_) => setState(() => _ttl = e.key),
                    ),
                ],
              ),
              const SizedBox(height: 16),
              Text('Pay from', style: theme.textTheme.labelLarge),
              FutureBuilder<List<VaultCard>>(
                future: _cards,
                builder: (context, snap) {
                  if (snap.connectionState != ConnectionState.done) {
                    return const Padding(padding: EdgeInsets.all(12), child: LinearProgressIndicator());
                  }
                  final cards = (snap.data ?? const <VaultCard>[]).where((c) => !c.expired).toList();
                  if (cards.isEmpty) {
                    return const Padding(
                      padding: EdgeInsets.only(top: 8),
                      child: MessageBanner(message: 'Add a card in the Card Vault first.', kind: BannerKind.info),
                    );
                  }
                  _cardId ??= cards.first.id;
                  return RadioGroup<String>(
                    groupValue: _cardId,
                    onChanged: (v) => setState(() => _cardId = v),
                    child: Column(
                      children: [
                        for (final c in cards)
                          RadioListTile<String>(
                            value: c.id,
                            contentPadding: EdgeInsets.zero,
                            title: Text('${c.brand.label} •• ${c.last4}'),
                            subtitle: Text('Expires ${c.expiry}'),
                          ),
                      ],
                    ),
                  );
                },
              ),
              const SizedBox(height: 12),
              FilledButton.icon(
                onPressed: _busy ? null : _create,
                icon: _busy
                    ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                    : const Icon(Icons.verified_rounded),
                label: const Text('Get signed code'),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

// ====================================================================== merchant

class _MerchantTab extends StatefulWidget {
  const _MerchantTab({required this.store});

  final OfflineStore store;

  @override
  State<_MerchantTab> createState() => _MerchantTabState();
}

class _MerchantTabState extends State<_MerchantTab> {
  final _shop = TextEditingController();
  Map<String, dynamic>? _jwk;
  String? _keyError;
  List<QueuedRedemption> _queue = [];
  bool _redeeming = false;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _shop.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    final shop = await widget.store.shopName();
    var jwk = await widget.store.cachedServerJwk();
    // Refresh the cached key when online; work with the cached copy when not.
    if (!mounted) return;
    try {
      final fresh = await context.read<ApiClient>().offlineKeyJwk();
      await widget.store.cacheServerJwk(fresh);
      jwk = fresh;
      _keyError = null;
    } on ApiException {
      _keyError = jwk == null ? 'Go online once so this phone can download FinShield\'s public key.' : null;
    }
    final queue = await widget.store.queue();
    if (!mounted) return;
    setState(() {
      _shop.text = shop ?? 'Chai Point';
      _jwk = jwk;
      _queue = queue;
    });
  }

  Future<void> _scan() async {
    final jwk = _jwk;
    if (jwk == null) return;
    await widget.store.saveShopName(_shop.text.trim());
    if (!mounted) return;
    final accepted = await Navigator.of(context).push<QueuedRedemption>(
      MaterialPageRoute(
        builder: (_) => MerchantScanScreen(
          verifier: OfflineVerifier(EcLab.publicKeyFromJwk(jwk)),
          store: widget.store,
          shopName: _shop.text.trim().isEmpty ? 'Merchant' : _shop.text.trim(),
        ),
      ),
    );
    if (accepted != null) {
      final queue = await widget.store.queue();
      if (mounted) setState(() => _queue = queue);
    }
  }

  Future<void> _redeemAll() async {
    setState(() => _redeeming = true);
    final api = context.read<ApiClient>();
    final queue = await widget.store.queue();
    for (final q in queue.where((q) => q.status == 'pending')) {
      try {
        final res = await api.redeemOfflineToken(q.token, q.amount, q.merchant);
        final charge = Map<String, dynamic>.from(res['charge'] as Map);
        q.status = charge['status'] == 'approved' ? 'redeemed' : 'failed';
        q.detail = charge['status'] == 'approved'
            ? 'Collected · auth code ${charge['authCode']}'
            : 'Card declined: ${charge['reason'] ?? ''}';
      } on ApiException catch (e) {
        if (e.isNetwork) {
          q.detail = 'Still offline: try again later';
          break;
        }
        q.status = 'failed';
        q.detail = e.message;
      }
    }
    await widget.store.saveQueue(queue);
    if (mounted) {
      setState(() {
        _queue = queue;
        _redeeming = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final pending = _queue.where((q) => q.status == 'pending').length;
    return RefreshIndicator(
      onRefresh: _load,
      child: ListView(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 32),
        children: [
          Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 560),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  TextField(
                    controller: _shop,
                    decoration: const InputDecoration(
                      labelText: 'Shop name',
                      prefixIcon: Icon(Icons.storefront_rounded),
                    ),
                    onSubmitted: (v) => widget.store.saveShopName(v.trim()),
                  ),
                  const SizedBox(height: 12),
                  if (_keyError != null)
                    MessageBanner(message: _keyError!)
                  else if (_jwk != null)
                    _KeyCachedBanner(jwk: _jwk!),
                  const SizedBox(height: 16),
                  FilledButton.icon(
                    onPressed: _jwk == null ? null : _scan,
                    icon: const Icon(Icons.qr_code_scanner_rounded),
                    label: const Text("Scan customer's code"),
                  ),
                  const SizedBox(height: 24),
                  Row(
                    children: [
                      Expanded(
                        child: Text(
                          'Accepted payments',
                          style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w800),
                        ),
                      ),
                      if (pending > 0)
                        FilledButton.tonalIcon(
                          onPressed: _redeeming ? null : _redeemAll,
                          icon: _redeeming
                              ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                              : const Icon(Icons.cloud_upload_rounded),
                          label: Text('Redeem $pending'),
                        ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  if (_queue.isEmpty)
                    Text(
                      'Nothing yet. Scanned payments wait here until you are back online.',
                      style: TextStyle(color: theme.colorScheme.onSurfaceVariant),
                    )
                  else
                    for (final q in _queue.reversed) _QueueTile(item: q),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _KeyCachedBanner extends StatelessWidget {
  const _KeyCachedBanner({required this.jwk});

  final Map<String, dynamic> jwk;

  @override
  Widget build(BuildContext context) {
    const green = Color(0xFF2E7D32);
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: green.withValues(alpha: 0.08),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: green.withValues(alpha: 0.35)),
      ),
      child: Row(
        children: [
          const Icon(Icons.offline_pin_rounded, color: green),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              "FinShield's ES256 public key is saved on this phone (P-256, x ${(jwk['x'] as String).substring(0, 8)}…). "
              'Codes can be checked with airplane mode on.',
              style: const TextStyle(fontSize: 13),
            ),
          ),
        ],
      ),
    );
  }
}

class _QueueTile extends StatelessWidget {
  const _QueueTile({required this.item});

  final QueuedRedemption item;

  @override
  Widget build(BuildContext context) {
    final (Color color, IconData icon) = switch (item.status) {
      'redeemed' => (const Color(0xFF2E7D32), Icons.cloud_done_rounded),
      'failed' => (Theme.of(context).colorScheme.error, Icons.error_rounded),
      _ => (const Color(0xFFEF6C00), Icons.cloud_queue_rounded),
    };
    return Card(
      elevation: 0,
      color: Theme.of(context).colorScheme.surfaceContainerLow,
      margin: const EdgeInsets.only(bottom: 10),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
      child: ListTile(
        leading: CircleAvatar(
          backgroundColor: color.withValues(alpha: 0.12),
          child: Icon(icon, color: color),
        ),
        title: Text(
          '${money(item.currency, item.amount)} from ${item.payer}',
          style: const TextStyle(fontWeight: FontWeight.w700),
        ),
        subtitle: Text(item.detail ?? 'Accepted offline ${formatTime(item.acceptedAt)} · waiting to redeem'),
      ),
    );
  }
}

/// Small helper so other screens can show a countdown.
class Countdown extends StatefulWidget {
  const Countdown({super.key, required this.until, this.style});

  final DateTime until;
  final TextStyle? style;

  @override
  State<Countdown> createState() => _CountdownState();
}

class _CountdownState extends State<Countdown> {
  late final Timer _timer = Timer.periodic(const Duration(seconds: 1), (_) => setState(() {}));

  @override
  void dispose() {
    _timer.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final left = widget.until.difference(DateTime.now());
    if (left.isNegative) return Text('Expired', style: widget.style);
    final h = left.inHours, m = left.inMinutes % 60, s = left.inSeconds % 60;
    final text = h > 0 ? '${h}h ${m.toString().padLeft(2, '0')}m' : '${m}m ${s.toString().padLeft(2, '0')}s';
    return Text('Valid for $text', style: widget.style);
  }
}
