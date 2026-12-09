import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../../core/api_client.dart';
import '../../core/crypto/rsa.dart';
import '../../core/format.dart';
import '../../core/p2p/device_keys.dart';
import '../../core/p2p/p2p_crypto.dart';
import '../../core/p2p/trusted_keys.dart';
import '../../core/secure_store.dart';
import '../../core/session.dart';
import '../../core/vault_models.dart';
import '../../widgets/message_banner.dart';
import 'p2p_widgets.dart';
import 'request_money_screen.dart';
import 'scan_key_screen.dart';

/// One request after this phone verified and decrypted it.
class _Item {
  _Item(this.request, this.opened, this.trust);

  final P2pRequest request;
  final OpenedRequest opened;
  final KeyTrust? trust;
}

/// P2P payment requests: inbox, sent, and this device's key with its QR code.
class P2pScreen extends StatefulWidget {
  const P2pScreen({super.key});

  @override
  State<P2pScreen> createState() => _P2pScreenState();
}

class _P2pScreenState extends State<P2pScreen> {
  RsaKeys? _keys;
  String? _thumbprint;
  String? _setupError;
  late String _email;
  late TrustedKeys _trusted;
  Future<List<_Item>>? _inbox;
  Future<List<_Item>>? _sent;

  @override
  void initState() {
    super.initState();
    _setup();
  }

  Future<void> _setup() async {
    final user = context.read<Session>().user ?? const {};
    final api = context.read<ApiClient>();
    final store = context.read<KeyValueStore>();
    final userId = user['id'] as String? ?? 'unknown';
    _email = (user['email'] as String? ?? '').toLowerCase();
    _trusted = TrustedKeys(store, userId);
    setState(() => _setupError = null);
    try {
      final keys = await DeviceKeys(store).loadOrCreate(userId);
      final mine = RsaLab.thumbprint(keys.publicKey);
      final serverThumb = await api.registerPublicKey(RsaLab.toJwk(keys.publicKey));
      if (serverThumb != mine) {
        throw ApiException(500, 'The server computed a different fingerprint for this key');
      }
      if (!mounted) return;
      setState(() {
        _keys = keys;
        _thumbprint = mine;
      });
      _reload();
    } on ApiException catch (e) {
      if (mounted) setState(() => _setupError = e.message);
    }
  }

  void _reload() {
    final api = context.read<ApiClient>();
    setState(() {
      _inbox = api.paymentInbox().then((list) => _open(list, asSender: false));
      _sent = api.paymentsSent().then((list) => _open(list, asSender: true));
    });
  }

  Future<List<_Item>> _open(List<P2pRequest> list, {required bool asSender}) async {
    final out = <_Item>[];
    for (final r in list) {
      final opened = P2pCrypto.open(me: _keys!, request: r, asSender: asSender);
      final trust = asSender ? null : await _trusted.check(r.from, r.fromThumbprint);
      out.add(_Item(r, opened, trust));
    }
    return out;
  }

  Future<void> _newRequest() async {
    final sent = await Navigator.of(context).push<bool>(
      MaterialPageRoute(
        builder: (_) => RequestMoneyScreen(keys: _keys!, myEmail: _email, trusted: _trusted),
      ),
    );
    if (sent == true && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          behavior: SnackBarBehavior.floating,
          content: Text('Request encrypted, signed and sent. The server cannot read it.'),
        ),
      );
      _reload();
    }
  }

  Future<void> _scan() async {
    await Navigator.of(context).push(MaterialPageRoute(builder: (_) => ScanKeyScreen(trusted: _trusted)));
    if (mounted) _reload();
  }

  Future<void> _pay(_Item item) async {
    final content = item.opened.content!;
    final api = context.read<ApiClient>();
    final messenger = ScaffoldMessenger.of(context);
    final card = await showModalBottomSheet<VaultCard>(
      context: context,
      showDragHandle: true,
      builder: (_) => _PickCardSheet(content: content),
    );
    if (card == null) return;
    try {
      final charge = await api.charge(card.id, content.amount, content.currency);
      if (!charge.approved) {
        messenger.showSnackBar(SnackBar(content: Text('Card declined: ${charge.reason ?? ''}')));
        return;
      }
      await api.answerPaymentRequest(item.request.id, 'paid');
      messenger.showSnackBar(
        SnackBar(
          behavior: SnackBarBehavior.floating,
          content: Text('Paid ${charge.display} to ${item.request.from} · code ${charge.authCode}'),
        ),
      );
    } on ApiException catch (e) {
      messenger.showSnackBar(SnackBar(content: Text(e.message)));
    }
    if (mounted) _reload();
  }

  Future<void> _decline(_Item item) async {
    try {
      await context.read<ApiClient>().answerPaymentRequest(item.request.id, 'declined');
    } on ApiException catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.message)));
    }
    if (mounted) _reload();
  }

  @override
  Widget build(BuildContext context) {
    final ready = _keys != null;
    return DefaultTabController(
      length: 3,
      child: Scaffold(
        appBar: AppBar(
          title: const Text('P2P Payments'),
          actions: [
            if (ready) IconButton(tooltip: 'Refresh', icon: const Icon(Icons.refresh_rounded), onPressed: _reload),
          ],
          bottom: const TabBar(
            tabs: [
              Tab(icon: Icon(Icons.move_to_inbox_rounded), text: 'Inbox'),
              Tab(icon: Icon(Icons.outbox_rounded), text: 'Sent'),
              Tab(icon: Icon(Icons.qr_code_2_rounded), text: 'My key'),
            ],
          ),
        ),
        floatingActionButton: ready
            ? FloatingActionButton.extended(
                onPressed: _newRequest,
                icon: const Icon(Icons.request_quote_rounded),
                label: const Text('Request money'),
              )
            : null,
        body: !ready
            ? _SetupView(error: _setupError, onRetry: _setup)
            : TabBarView(
                children: [
                  _RequestList(
                    items: _inbox,
                    empty: 'No requests yet. When someone asks you for money it appears here, end-to-end encrypted.',
                    onRefresh: () async => _reload(),
                    builder: (item) => _RequestCard(
                      item: item,
                      incoming: true,
                      onPay: () => _pay(item),
                      onDecline: () => _decline(item),
                    ),
                  ),
                  _RequestList(
                    items: _sent,
                    empty: 'Nothing sent yet. Tap "Request money" to ask a friend.',
                    onRefresh: () async => _reload(),
                    builder: (item) => _RequestCard(item: item, incoming: false),
                  ),
                  _MyKeyTab(email: _email, thumbprint: _thumbprint!, onScan: _scan),
                ],
              ),
      ),
    );
  }
}

class _SetupView extends StatelessWidget {
  const _SetupView({required this.error, required this.onRetry});

  final String? error;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(32),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (error == null) ...[
              const CircularProgressIndicator(),
              const SizedBox(height: 20),
              const Text('Preparing this device\'s RSA-2048 key…', style: TextStyle(fontWeight: FontWeight.w700)),
              const SizedBox(height: 6),
              const Text(
                'The first time takes a few seconds. The private key never leaves this phone.',
                textAlign: TextAlign.center,
              ),
            ] else ...[
              MessageBanner(message: error!),
              const SizedBox(height: 12),
              FilledButton(onPressed: onRetry, child: const Text('Try again')),
            ],
          ],
        ),
      ),
    );
  }
}

class _RequestList extends StatelessWidget {
  const _RequestList({required this.items, required this.empty, required this.onRefresh, required this.builder});

  final Future<List<_Item>>? items;
  final String empty;
  final Future<void> Function() onRefresh;
  final Widget Function(_Item) builder;

  @override
  Widget build(BuildContext context) {
    return RefreshIndicator(
      onRefresh: onRefresh,
      child: FutureBuilder<List<_Item>>(
        future: items,
        builder: (context, snap) {
          if (snap.connectionState != ConnectionState.done) return const Center(child: CircularProgressIndicator());
          if (snap.hasError) {
            return ListView(
              padding: const EdgeInsets.all(16),
              children: [MessageBanner(message: '${snap.error}')],
            );
          }
          final list = snap.data!;
          if (list.isEmpty) {
            return ListView(
              padding: const EdgeInsets.all(32),
              children: [
                const SizedBox(height: 40),
                Icon(Icons.lock_person_rounded, size: 64, color: Theme.of(context).colorScheme.primary),
                const SizedBox(height: 16),
                Text(empty, textAlign: TextAlign.center),
              ],
            );
          }
          return ListView(
            padding: const EdgeInsets.fromLTRB(16, 12, 16, 96),
            children: [
              for (final item in list)
                Center(
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 560),
                    child: Padding(padding: const EdgeInsets.only(bottom: 12), child: builder(item)),
                  ),
                ),
            ],
          );
        },
      ),
    );
  }
}

class _RequestCard extends StatelessWidget {
  const _RequestCard({required this.item, required this.incoming, this.onPay, this.onDecline});

  final _Item item;
  final bool incoming;
  final VoidCallback? onPay;
  final VoidCallback? onDecline;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final r = item.request;
    final c = item.opened.content;
    final who = incoming ? r.from : r.to;
    final accent = incoming ? const Color(0xFF00897B) : const Color(0xFF3949AB);
    return Card(
      elevation: 0,
      margin: EdgeInsets.zero,
      color: theme.colorScheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(18)),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                CircleAvatar(
                  backgroundColor: accent.withValues(alpha: 0.15),
                  child: Text(
                    initialOf(who),
                    style: TextStyle(color: accent, fontWeight: FontWeight.w800),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        incoming ? 'From' : 'To',
                        style: TextStyle(fontSize: 12, color: theme.colorScheme.onSurfaceVariant),
                      ),
                      Text(
                        who,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontWeight: FontWeight.w700),
                      ),
                    ],
                  ),
                ),
                StatusChip(status: r.status),
              ],
            ),
            const SizedBox(height: 14),
            if (c != null) ...[
              Text(
                '${Charge.symbols[c.currency] ?? '${c.currency} '}${c.amount}',
                style: theme.textTheme.headlineMedium?.copyWith(fontWeight: FontWeight.w800),
              ),
              if (c.note.isNotEmpty) ...[
                const SizedBox(height: 4),
                Text('"${c.note}"', style: theme.textTheme.bodyLarge?.copyWith(fontStyle: FontStyle.italic)),
              ],
            ] else
              MessageBanner(message: item.opened.error ?? 'Could not open this request'),
            const SizedBox(height: 12),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                SignatureBadge(valid: item.opened.signatureValid),
                if (item.trust != null) TrustBadge(trust: item.trust!),
                const _E2eBadge(),
              ],
            ),
            const SizedBox(height: 8),
            Text('Sent ${formatTime(r.createdAt)}', style: theme.textTheme.bodySmall),
            if (incoming && r.pending && item.opened.ok) ...[
              if (item.trust == KeyTrust.changed) ...[
                const SizedBox(height: 10),
                const MessageBanner(
                  message: 'This person\'s key is different from the one you saw before. Check it with them in person before paying.',
                ),
              ],
              const SizedBox(height: 12),
              Row(
                children: [
                  Expanded(
                    child: OutlinedButton.icon(
                      onPressed: onDecline,
                      icon: const Icon(Icons.close_rounded),
                      label: const Text('Decline'),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: FilledButton.icon(
                      onPressed: onPay,
                      icon: const Icon(Icons.payments_rounded),
                      label: const Text('Pay'),
                    ),
                  ),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _E2eBadge extends StatelessWidget {
  const _E2eBadge();

  @override
  Widget build(BuildContext context) {
    const color = Color(0xFF6A1B9A);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.1),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.3)),
      ),
      child: const Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(Icons.lock_rounded, size: 14, color: color),
          SizedBox(width: 4),
          Text(
            'End-to-end encrypted',
            style: TextStyle(fontSize: 11.5, fontWeight: FontWeight.w700, color: color),
          ),
        ],
      ),
    );
  }
}

/// Choose which vault card pays a request.
class _PickCardSheet extends StatelessWidget {
  const _PickCardSheet({required this.content});

  final PaymentContent content;

  @override
  Widget build(BuildContext context) {
    return SafeArea(
      child: FutureBuilder<List<VaultCard>>(
        future: context.read<ApiClient>().cards(),
        builder: (context, snap) {
          final theme = Theme.of(context);
          return Padding(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(
                  'Pay ${Charge.symbols[content.currency] ?? ''}${content.amount} to ${content.from}',
                  style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w800),
                ),
                const SizedBox(height: 4),
                const Text('Choose a card from your vault'),
                const SizedBox(height: 12),
                if (snap.connectionState != ConnectionState.done)
                  const Padding(
                    padding: EdgeInsets.all(16),
                    child: Center(child: CircularProgressIndicator()),
                  )
                else if (snap.hasError)
                  MessageBanner(message: '${snap.error}')
                else if (snap.data!.where((c) => !c.expired).isEmpty)
                  const MessageBanner(message: 'Add a card in the Card Vault first.', kind: BannerKind.info)
                else
                  for (final card in snap.data!.where((c) => !c.expired))
                    ListTile(
                      leading: const Icon(Icons.credit_card_rounded),
                      title: Text('${card.brand.label} •• ${card.last4}'),
                      subtitle: Text('Expires ${card.expiry}'),
                      trailing: const Icon(Icons.chevron_right_rounded),
                      onTap: () => Navigator.pop(context, card),
                    ),
              ],
            ),
          );
        },
      ),
    );
  }
}

class _MyKeyTab extends StatelessWidget {
  const _MyKeyTab({required this.email, required this.thumbprint, required this.onScan});

  final String email;
  final String thumbprint;
  final VoidCallback onScan;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 20, 16, 96),
      children: [
        Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 420),
            child: Column(
              children: [
                Container(
                  padding: const EdgeInsets.all(20),
                  decoration: BoxDecoration(
                    borderRadius: BorderRadius.circular(24),
                    gradient: const LinearGradient(colors: [Color(0xFF004D40), Color(0xFF00897B)]),
                  ),
                  child: Column(
                    children: [
                      const Text(
                        'Scan to verify me',
                        style: TextStyle(color: Colors.white, fontSize: 18, fontWeight: FontWeight.w800),
                      ),
                      const SizedBox(height: 4),
                      Text(email, style: TextStyle(color: Colors.white.withValues(alpha: 0.85))),
                      const SizedBox(height: 16),
                      Container(
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(color: Colors.white, borderRadius: BorderRadius.circular(16)),
                        child: QrImageView(data: P2pCrypto.qrPayload(email, thumbprint), size: 210),
                      ),
                      const SizedBox(height: 16),
                      Text(
                        'KEY FINGERPRINT',
                        style: TextStyle(color: Colors.white.withValues(alpha: 0.7), fontSize: 11, letterSpacing: 1.2),
                      ),
                      const SizedBox(height: 4),
                      DefaultTextStyle.merge(
                        style: const TextStyle(color: Colors.white),
                        child: FingerprintText(RsaLab.displayThumbprint(thumbprint)),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 16),
                FilledButton.icon(
                  onPressed: onScan,
                  icon: const Icon(Icons.qr_code_scanner_rounded),
                  label: const Text("Scan a friend's code"),
                ),
                const SizedBox(height: 16),
                Text(
                  'Your phone made an RSA-2048 key pair. The private key stays in this phone\'s secure storage; '
                  'only the public key went to the server. When a friend scans this code, their phone checks that '
                  'the server gave them exactly this key, so nobody in the middle can swap it.',
                  textAlign: TextAlign.center,
                  style: theme.textTheme.bodySmall?.copyWith(color: theme.colorScheme.onSurfaceVariant),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}
