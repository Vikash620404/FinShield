import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../../core/api_client.dart';
import '../../core/vault_models.dart';
import '../../widgets/message_banner.dart';
import '../../widgets/payment_card.dart';
import 'add_card_screen.dart';
import 'card_detail_screen.dart';

/// The user's saved cards, always masked. Tap a card to charge or remove it.
class VaultScreen extends StatefulWidget {
  const VaultScreen({super.key});

  @override
  State<VaultScreen> createState() => _VaultScreenState();
}

class _VaultScreenState extends State<VaultScreen> {
  late Future<List<VaultCard>> _cards;

  @override
  void initState() {
    super.initState();
    _cards = context.read<ApiClient>().cards();
  }

  Future<void> _reload() async {
    final next = context.read<ApiClient>().cards();
    setState(() => _cards = next);
    await next.then((_) {}, onError: (_) {});
  }

  Future<void> _add() async {
    final added = await Navigator.of(context).push<VaultCard>(MaterialPageRoute(builder: (_) => const AddCardScreen()));
    if (added != null && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          behavior: SnackBarBehavior.floating,
          content: Text('${added.brand.label} •• ${added.last4} saved. Only its token is on this device.'),
        ),
      );
      _reload();
    }
  }

  Future<void> _open(VaultCard card) async {
    final changed = await Navigator.of(context)
        .push<bool>(MaterialPageRoute(builder: (_) => CardDetailScreen(card: card)));
    if (changed == true && mounted) _reload();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Card Vault')),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: _add,
        icon: const Icon(Icons.add_card),
        label: const Text('Add card'),
      ),
      body: RefreshIndicator(
        onRefresh: _reload,
        child: FutureBuilder<List<VaultCard>>(
          future: _cards,
          builder: (context, snap) {
            if (snap.connectionState != ConnectionState.done) {
              return const Center(child: CircularProgressIndicator());
            }
            if (snap.hasError) {
              return ListView(
                padding: const EdgeInsets.all(16),
                children: [MessageBanner(message: '${snap.error}')],
              );
            }
            final cards = snap.data!;
            if (cards.isEmpty) return const _EmptyVault();
            return ListView(
              padding: const EdgeInsets.fromLTRB(16, 8, 16, 96),
              children: [
                Center(
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 480),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        const _VaultSummary(),
                        const SizedBox(height: 16),
                        for (final c in cards) ...[
                          Semantics(
                            button: true,
                            label: '${c.brand.label} ending ${c.last4}',
                            child: GestureDetector(
                              onTap: () => _open(c),
                              child: Hero(
                                tag: 'card-${c.id}',
                                child: PaymentCardView(
                                  brand: c.brand,
                                  number: c.masked,
                                  holder: c.holder,
                                  expiry: c.expiry,
                                  dimmed: c.expired,
                                  badge: c.expired ? 'Expired' : null,
                                ),
                              ),
                            ),
                          ),
                          const SizedBox(height: 18),
                        ],
                      ],
                    ),
                  ),
                ),
              ],
            );
          },
        ),
      ),
    );
  }
}

class _VaultSummary extends StatelessWidget {
  const _VaultSummary();

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: scheme.secondaryContainer.withValues(alpha: 0.6),
        borderRadius: BorderRadius.circular(14),
      ),
      child: Row(
        children: [
          Icon(Icons.lock_rounded, color: scheme.onSecondaryContainer),
          const SizedBox(width: 12),
          Expanded(
            child: Text(
              'Card numbers are encrypted at rest with AES-256-GCM. This device keeps only tokens and the last 4 digits.',
              style: TextStyle(color: scheme.onSecondaryContainer),
            ),
          ),
        ],
      ),
    );
  }
}

class _EmptyVault extends StatelessWidget {
  const _EmptyVault();

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return ListView(
      padding: const EdgeInsets.all(32),
      children: [
        const SizedBox(height: 40),
        Center(
          child: Container(
            width: 120,
            height: 120,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              gradient: LinearGradient(
                colors: [theme.colorScheme.primaryContainer, theme.colorScheme.tertiaryContainer],
              ),
            ),
            child: Icon(Icons.credit_card_rounded, size: 56, color: theme.colorScheme.primary),
          ),
        ),
        const SizedBox(height: 24),
        Text(
          'Your vault is empty',
          textAlign: TextAlign.center,
          style: theme.textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 8),
        Text(
          'Add a card to see PCI-DSS protection at work. Try the test card 4242 4242 4242 4242 with any future date.',
          textAlign: TextAlign.center,
          style: TextStyle(color: theme.colorScheme.onSurfaceVariant),
        ),
      ],
    );
  }
}
