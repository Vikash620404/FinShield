import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../../core/api_client.dart';
import '../../core/format.dart';
import '../../core/pci/card_utils.dart';
import '../../core/session.dart';
import '../../core/vault_models.dart';
import '../../widgets/payment_card.dart';
import '../offline/offline_screen.dart';
import '../p2p/p2p_screen.dart';
import '../playground/playground_screen.dart';
import '../scanner/scanner_screen.dart';
import '../security/security_center_screen.dart';
import '../vault/vault_screen.dart';

/// Signed-in shell with a bottom bar: Home (header, vault summary, modules), Sessions, Protection.
class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  late Future<List<dynamic>> _sessions;
  late Future<List<VaultCard>> _cards;

  @override
  void initState() {
    super.initState();
    final api = context.read<ApiClient>();
    _sessions = api.sessions();
    _cards = api.cards();
  }

  Future<void> _reload() async {
    final api = context.read<ApiClient>();
    final sessions = api.sessions();
    final cards = api.cards();
    setState(() {
      _sessions = sessions;
      _cards = cards;
    });
    await Future.wait([sessions, cards]).then((_) {}, onError: (_) {});
  }

  Future<void> _openVault() async {
    await Navigator.of(context).push(MaterialPageRoute(builder: (_) => const VaultScreen()));
    if (mounted) _reload();
  }

  void _openScanner() {
    Navigator.of(context).push(MaterialPageRoute(builder: (_) => const ScannerScreen()));
  }

  void _openSecurity() {
    Navigator.of(context).push(MaterialPageRoute(builder: (_) => const SecurityCenterScreen()));
  }

  void _openOffline() {
    Navigator.of(context).push(MaterialPageRoute(builder: (_) => const OfflineScreen()));
  }

  void _openP2p() {
    Navigator.of(context).push(MaterialPageRoute(builder: (_) => const P2pScreen()));
  }

  void _openPlayground() {
    Navigator.of(context).push(MaterialPageRoute(builder: (_) => const PlaygroundScreen()));
  }

  Future<void> _signOutEverywhere() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Sign out of all devices?'),
        content: const Text('Every session, including this one, will need to sign in again.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('Sign out everywhere')),
        ],
      ),
    );
    if (confirmed == true && mounted) {
      await context.read<Session>().signOutEverywhere();
    }
  }

  int _tab = 0;

  void _selectTab(int i) {
    // Fresh session list every time the Sessions tab is opened.
    final sessions = (i == 1 && _tab != 1) ? context.read<ApiClient>().sessions() : null;
    setState(() {
      if (sessions != null) _sessions = sessions;
      _tab = i;
    });
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: IndexedStack(
        index: _tab,
        children: [
          _buildHome(context),
          _TabPage(
            title: 'Active sessions',
            subtitle: 'Devices signed in to your account',
            icon: Icons.devices_rounded,
            onRefresh: () async {
              final s = context.read<ApiClient>().sessions();
              setState(() {
                _sessions = s;
              });
              await s.then((_) {}, onError: (_) {});
            },
            child: _SessionsCard(sessions: _sessions, onSignOutEverywhere: _signOutEverywhere),
          ),
          const _TabPage(
            title: 'How this session is protected',
            subtitle: 'What keeps your sign-in safe',
            icon: Icons.verified_user_rounded,
            child: _ProtectionCard(),
          ),
        ],
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tab,
        onDestinationSelected: _selectTab,
        destinations: const [
          NavigationDestination(icon: Icon(Icons.home_outlined), selectedIcon: Icon(Icons.home_rounded), label: 'Home'),
          NavigationDestination(
            icon: Icon(Icons.devices_outlined),
            selectedIcon: Icon(Icons.devices_rounded),
            label: 'Sessions',
          ),
          NavigationDestination(
            icon: Icon(Icons.shield_outlined),
            selectedIcon: Icon(Icons.shield_rounded),
            label: 'Protection',
          ),
        ],
      ),
    );
  }

  Widget _buildHome(BuildContext context) {
    final session = context.watch<Session>();
    final user = session.user ?? const {};
    return RefreshIndicator(
      onRefresh: _reload,
      child: ListView(
        padding: EdgeInsets.zero,
        children: [
          _Header(
            email: user['email'] as String? ?? '',
            createdAt: user['createdAt'] as int?,
            onSignOut: () => context.read<Session>().signOut(),
          ),
          Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 900),
              child: Padding(
                padding: const EdgeInsets.fromLTRB(16, 0, 16, 24),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Transform.translate(
                      offset: const Offset(0, -36),
                      child: _VaultSummaryCard(cards: _cards, onOpen: _openVault),
                    ),
                    const _SectionTitle('Modules'),
                    _ModuleGrid(
                      onOpenVault: _openVault,
                      onOpenPlayground: _openPlayground,
                      onOpenP2p: _openP2p,
                      onOpenOffline: _openOffline,
                      onOpenScanner: _openScanner,
                      onOpenSecurity: _openSecurity,
                    ),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// A bottom-bar tab: gradient title banner plus one card, pull-to-refresh optional.
class _TabPage extends StatelessWidget {
  const _TabPage({
    required this.title,
    required this.subtitle,
    required this.icon,
    required this.child,
    this.onRefresh,
  });

  final String title;
  final String subtitle;
  final IconData icon;
  final Widget child;
  final Future<void> Function()? onRefresh;

  @override
  Widget build(BuildContext context) {
    final list = ListView(
      physics: const AlwaysScrollableScrollPhysics(),
      padding: EdgeInsets.zero,
      children: [
        Container(
          decoration: const BoxDecoration(
            gradient: LinearGradient(
              begin: Alignment.topLeft,
              end: Alignment.bottomRight,
              colors: [Color(0xFF1A237E), Color(0xFF3949AB), Color(0xFF7C4DFF)],
            ),
            borderRadius: BorderRadius.vertical(bottom: Radius.circular(28)),
          ),
          child: SafeArea(
            bottom: false,
            child: Padding(
              padding: const EdgeInsets.fromLTRB(20, 20, 20, 28),
              child: Row(
                children: [
                  Container(
                    width: 52,
                    height: 52,
                    decoration: BoxDecoration(
                      color: Colors.white.withValues(alpha: 0.15),
                      borderRadius: BorderRadius.circular(16),
                    ),
                    child: Icon(icon, color: Colors.white, size: 28),
                  ),
                  const SizedBox(width: 16),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          title,
                          style: const TextStyle(color: Colors.white, fontSize: 20, fontWeight: FontWeight.w800),
                        ),
                        const SizedBox(height: 4),
                        Text(subtitle, style: TextStyle(color: Colors.white.withValues(alpha: 0.85))),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
        Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 900),
            child: Padding(padding: const EdgeInsets.all(16), child: child),
          ),
        ),
      ],
    );
    return onRefresh == null ? list : RefreshIndicator(onRefresh: onRefresh!, child: list);
  }
}

class _SectionTitle extends StatelessWidget {
  const _SectionTitle(this.text);

  final String text;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 12, left: 4),
      child: Text(text, style: Theme.of(context).textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w800)),
    );
  }
}

/// Gradient header: greeting, account and a "protected" status pill.
class _Header extends StatelessWidget {
  const _Header({required this.email, required this.createdAt, required this.onSignOut});

  final String email;
  final int? createdAt;
  final VoidCallback onSignOut;

  String get _greeting {
    final h = DateTime.now().hour;
    if (h < 12) return 'Good morning';
    if (h < 17) return 'Good afternoon';
    return 'Good evening';
  }

  @override
  Widget build(BuildContext context) {
    const white = Colors.white;
    final name = email.contains('@') ? email.substring(0, email.indexOf('@')) : email;
    return Container(
      decoration: const BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [Color(0xFF1A237E), Color(0xFF3949AB), Color(0xFF7C4DFF)],
        ),
        borderRadius: BorderRadius.vertical(bottom: Radius.circular(28)),
      ),
      child: SafeArea(
        bottom: false,
        child: Padding(
          padding: const EdgeInsets.fromLTRB(20, 8, 8, 60),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  const Icon(Icons.shield_rounded, color: white),
                  const SizedBox(width: 8),
                  const Text(
                    'FinShield',
                    style: TextStyle(color: white, fontSize: 20, fontWeight: FontWeight.w800),
                  ),
                  const Spacer(),
                  IconButton(
                    tooltip: 'Sign out',
                    color: white,
                    icon: const Icon(Icons.logout_rounded),
                    onPressed: onSignOut,
                  ),
                ],
              ),
              const SizedBox(height: 18),
              Row(
                children: [
                  CircleAvatar(
                    radius: 26,
                    backgroundColor: white.withValues(alpha: 0.2),
                    child: Text(
                      email.isEmpty ? '?' : email[0].toUpperCase(),
                      style: const TextStyle(color: white, fontSize: 22, fontWeight: FontWeight.w800),
                    ),
                  ),
                  const SizedBox(width: 14),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text('$_greeting,', style: TextStyle(color: white.withValues(alpha: 0.8))),
                        Text(
                          name,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(color: white, fontSize: 22, fontWeight: FontWeight.w800),
                        ),
                        if (createdAt != null)
                          Text(
                            'Member since ${formatTime(createdAt!)}',
                            style: TextStyle(color: white.withValues(alpha: 0.75), fontSize: 12),
                          ),
                      ],
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 16),
              Padding(
                padding: const EdgeInsets.only(right: 12),
                child: Container(
                  padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                  decoration: BoxDecoration(
                    color: white.withValues(alpha: 0.16),
                    borderRadius: BorderRadius.circular(30),
                  ),
                  child: const Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(Icons.verified_user_rounded, color: Color(0xFF69F0AE), size: 16),
                      SizedBox(width: 6),
                      Flexible(
                        child: Text(
                          'Protected session · RS256 · screen capture blocked',
                          style: TextStyle(color: white, fontSize: 12, fontWeight: FontWeight.w600),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// Floating card under the header: how many cards are in the vault.
class _VaultSummaryCard extends StatelessWidget {
  const _VaultSummaryCard({required this.cards, required this.onOpen});

  final Future<List<VaultCard>> cards;
  final VoidCallback onOpen;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Card(
      elevation: 6,
      shadowColor: Colors.black26,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
      child: InkWell(
        borderRadius: BorderRadius.circular(20),
        onTap: onOpen,
        child: Padding(
          padding: const EdgeInsets.all(18),
          child: FutureBuilder<List<VaultCard>>(
            future: cards,
            builder: (context, snap) {
              final list = snap.data;
              final count = list?.length;
              final String status;
              if (snap.hasError) {
                status = 'Could not load cards';
              } else if (count == null) {
                status = 'Loading…';
              } else if (count == 0) {
                status = 'No cards yet. Add your first one.';
              } else {
                status = '$count card${count == 1 ? '' : 's'} · encrypted with AES-256-GCM';
              }
              return Row(
                children: [
                  _CardStack(cards: list ?? const []),
                  const SizedBox(width: 16),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text('Card Vault', style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w800)),
                        const SizedBox(height: 2),
                        Text(status, style: TextStyle(color: theme.colorScheme.onSurfaceVariant)),
                      ],
                    ),
                  ),
                  Icon(Icons.chevron_right_rounded, color: theme.colorScheme.primary),
                ],
              );
            },
          ),
        ),
      ),
    );
  }
}

/// Up to three small overlapping card faces in brand colours.
class _CardStack extends StatelessWidget {
  const _CardStack({required this.cards});

  final List<VaultCard> cards;

  @override
  Widget build(BuildContext context) {
    final shown = cards.take(3).toList();
    final colors = shown.isEmpty ? [brandGradient(CardBrand.card)] : shown.map((c) => brandGradient(c.brand)).toList();
    return SizedBox(
      width: 64 + (colors.length - 1) * 8,
      height: 44 + (colors.length - 1) * 6,
      child: Stack(
        children: [
          for (final (i, g) in colors.indexed)
            Positioned(
              left: i * 8.0,
              top: i * 6.0,
              child: Container(
                width: 64,
                height: 44,
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(8),
                  gradient: LinearGradient(colors: g),
                  boxShadow: const [BoxShadow(color: Colors.black26, blurRadius: 4, offset: Offset(0, 2))],
                ),
                child: i == colors.length - 1
                    ? Icon(shown.isEmpty ? Icons.add_rounded : Icons.lock_rounded, color: Colors.white, size: 20)
                    : null,
              ),
            ),
        ],
      ),
    );
  }
}

class _Module {
  const _Module(this.icon, this.title, this.subtitle, this.phase, this.color);

  final IconData icon;
  final String title;
  final String subtitle;
  final int phase;
  final Color color;
}

class _ModuleGrid extends StatelessWidget {
  const _ModuleGrid({
    required this.onOpenVault,
    required this.onOpenPlayground,
    required this.onOpenP2p,
    required this.onOpenOffline,
    required this.onOpenScanner,
    required this.onOpenSecurity,
  });

  final VoidCallback onOpenVault;
  final VoidCallback onOpenPlayground;
  final VoidCallback onOpenP2p;
  final VoidCallback onOpenOffline;
  final VoidCallback onOpenScanner;
  final VoidCallback onOpenSecurity;

  static const _modules = [
    _Module(Icons.credit_card_rounded, 'Card Vault', 'PCI-DSS card storage', 2, Color(0xFF3949AB)),
    _Module(Icons.science_rounded, 'Crypto Playground', 'AES, RSA, JWT and attack labs', 3, Color(0xFF8E24AA)),
    _Module(Icons.swap_horiz_rounded, 'P2P Payments', 'End-to-end encrypted requests', 4, Color(0xFF00897B)),
    _Module(Icons.qr_code_2_rounded, 'Offline Pay', 'Signed QR payment tokens', 5, Color(0xFFF4511E)),
    _Module(Icons.manage_search_rounded, 'PCI Scanner', 'Find card data and weak JWTs', 6, Color(0xFF6D4C41)),
    _Module(Icons.verified_user_rounded, 'Security Center', 'Score, checklist, audit log', 6, Color(0xFF2E7D32)),
  ];

  /// The newest phase that is built.
  static const _livePhase = 6;

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, constraints) {
        final columns = constraints.maxWidth >= 720 ? 3 : 2;
        const gap = 12.0;
        final width = (constraints.maxWidth - gap * (columns - 1)) / columns;
        return Wrap(
          spacing: gap,
          runSpacing: gap,
          children: [
            for (final m in _modules)
              SizedBox(
                width: width,
                child: _ModuleTile(
                  module: m,
                  live: m.phase <= _livePhase,
                  onTap: switch (m.title) {
                    'Card Vault' => onOpenVault,
                    'Crypto Playground' => onOpenPlayground,
                    'P2P Payments' => onOpenP2p,
                    'Offline Pay' => onOpenOffline,
                    'PCI Scanner' => onOpenScanner,
                    'Security Center' => onOpenSecurity,
                    _ => null,
                  },
                ),
              ),
          ],
        );
      },
    );
  }
}

class _ModuleTile extends StatelessWidget {
  const _ModuleTile({required this.module, required this.live, this.onTap});

  final _Module module;
  final bool live;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final muted = theme.colorScheme.onSurfaceVariant;
    final color = module.color;
    return Card(
      elevation: 0,
      margin: EdgeInsets.zero,
      color: live ? color.withValues(alpha: 0.08) : theme.colorScheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(18),
        side: BorderSide(color: live ? color.withValues(alpha: 0.35) : theme.colorScheme.outlineVariant),
      ),
      child: InkWell(
        borderRadius: BorderRadius.circular(18),
        onTap:
            onTap ??
            () => ScaffoldMessenger.of(context)
              ..hideCurrentSnackBar()
              ..showSnackBar(
                SnackBar(
                  behavior: SnackBarBehavior.floating,
                  content: Text('${module.title} arrives in phase ${module.phase}.'),
                ),
              ),
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Container(
                    width: 42,
                    height: 42,
                    decoration: BoxDecoration(
                      borderRadius: BorderRadius.circular(12),
                      gradient: LinearGradient(
                        colors: live
                            ? [color, Color.lerp(color, Colors.white, 0.35)!]
                            : [color.withValues(alpha: 0.35), color.withValues(alpha: 0.2)],
                      ),
                    ),
                    child: Icon(module.icon, color: Colors.white),
                  ),
                  const Spacer(),
                  if (!live) Icon(Icons.lock_clock_outlined, size: 18, color: muted),
                ],
              ),
              const SizedBox(height: 12),
              Text(module.title, style: theme.textTheme.titleSmall?.copyWith(fontWeight: FontWeight.w800)),
              const SizedBox(height: 2),
              Text(
                module.subtitle,
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(color: muted),
              ),
              const SizedBox(height: 10),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  color: live ? color : theme.colorScheme.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(20),
                ),
                child: Text(
                  live ? 'Live' : 'Phase ${module.phase}',
                  style: theme.textTheme.labelSmall?.copyWith(
                    color: live ? Colors.white : muted,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _SessionsCard extends StatelessWidget {
  const _SessionsCard({required this.sessions, required this.onSignOutEverywhere});

  final Future<List<dynamic>> sessions;
  final VoidCallback onSignOutEverywhere;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Card(
      elevation: 0,
      margin: EdgeInsets.zero,
      color: scheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(18)),
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 8),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            FutureBuilder<List<dynamic>>(
              future: sessions,
              builder: (context, snap) {
                if (snap.connectionState != ConnectionState.done) {
                  return const Padding(
                    padding: EdgeInsets.all(16),
                    child: Center(child: CircularProgressIndicator()),
                  );
                }
                if (snap.hasError) {
                  return ListTile(leading: const Icon(Icons.error_outline), title: Text('${snap.error}'));
                }
                final rows = snap.data ?? const [];
                return Column(
                  children: [
                    for (final s in rows.cast<Map<String, dynamic>>())
                      ListTile(
                        leading: CircleAvatar(
                          backgroundColor: scheme.primaryContainer,
                          child: Icon(Icons.smartphone_rounded, color: scheme.onPrimaryContainer),
                        ),
                        title: Text(
                          s['device'] as String? ?? 'Unknown device',
                          style: const TextStyle(fontWeight: FontWeight.w600),
                        ),
                        subtitle: Text(
                          'Signed in ${formatTime(s['startedAt'] as int)}'
                          ' · last refresh ${formatTime(s['lastRefreshAt'] as int)}',
                        ),
                      ),
                  ],
                );
              },
            ),
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 4, 16, 8),
              child: Align(
                alignment: Alignment.centerLeft,
                child: OutlinedButton.icon(
                  onPressed: onSignOutEverywhere,
                  icon: const Icon(Icons.phonelink_erase),
                  label: const Text('Sign out of all devices'),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _ProtectionCard extends StatelessWidget {
  const _ProtectionCard();

  static const _points = [
    (Icons.timer_outlined, 'Access token (RS256 JWT) lives in memory only and expires after 15 minutes.'),
    (Icons.key_outlined, 'Refresh token sits in the Keystore / Keychain and works once; each use issues a new one.'),
    (Icons.gpp_maybe_outlined, 'Reusing an old refresh token ends every session from that sign-in.'),
    (Icons.hourglass_bottom, 'You are signed out after 15 minutes without activity.'),
  ];

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Card(
      elevation: 0,
      margin: EdgeInsets.zero,
      color: scheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(18)),
      child: Column(
        children: [
          for (final (icon, text) in _points)
            ListTile(
              leading: Icon(icon, color: scheme.primary),
              title: Text(text),
            ),
        ],
      ),
    );
  }
}
