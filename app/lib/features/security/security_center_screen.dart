import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../../core/api_client.dart';
import '../../core/app_config.dart';
import '../../core/device_security.dart';
import '../../core/format.dart';
import '../../core/net/http_client_factory.dart';
import '../../core/p2p/device_keys.dart';
import '../../core/pci/pci_requirements.dart';
import '../../core/secure_store.dart';
import '../../core/session.dart';
import '../../widgets/message_banner.dart';
import '../auth/settings_screen.dart';

/// Security Center: device score, PCI DSS checklist, audit log and active sessions.
class SecurityCenterScreen extends StatelessWidget {
  const SecurityCenterScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return DefaultTabController(
      length: 4,
      child: Scaffold(
        appBar: AppBar(
          title: const Text('Security Center'),
          bottom: const TabBar(
            isScrollable: true,
            tabAlignment: TabAlignment.start,
            tabs: [
              Tab(icon: Icon(Icons.speed_rounded), text: 'Score'),
              Tab(icon: Icon(Icons.checklist_rounded), text: 'PCI DSS'),
              Tab(icon: Icon(Icons.history_rounded), text: 'Audit log'),
              Tab(icon: Icon(Icons.devices_rounded), text: 'Sessions'),
            ],
          ),
        ),
        body: const TabBarView(children: [_ScoreTab(), _ChecklistTab(), _AuditTab(), _SessionsTab()]),
      ),
    );
  }
}

// ====================================================================== score

class _Check {
  const _Check(this.title, this.passed, this.points, this.detail, {this.fix});

  final String title;

  /// null = cannot be checked on this platform.
  final bool? passed;
  final int points;
  final String detail;
  final String? fix;
}

class _ScoreTab extends StatefulWidget {
  const _ScoreTab();

  @override
  State<_ScoreTab> createState() => _ScoreTabState();
}

class _ScoreTabState extends State<_ScoreTab> {
  late Future<List<_Check>> _checks = _run();

  Future<List<_Check>> _run() async {
    final config = context.read<AppConfig>();
    final store = context.read<KeyValueStore>();
    final session = context.read<Session>();
    final userId = session.user?['id'] as String? ?? 'unknown';
    final device = await const DeviceSecurity().check();
    final hasKey = await DeviceKeys(store).load(userId) != null;
    final canBio = await session.biometric.available();
    final https = config.usesHttps;
    final pinned = https && config.certificatePin != null && pinningSupported;
    return [
      _Check(
        'Device not rooted',
        device.rooted == null ? null : !device.rooted!,
        20,
        device.rooted == true
            ? 'Root signs: ${device.rootReasons.join(', ')}'
            : 'No su binary or test-keys build found',
        fix: 'Use a phone that is not rooted or jailbroken',
      ),
      _Check(
        'Real device (not an emulator)',
        device.emulator == null ? null : !device.emulator!,
        10,
        device.emulator == true ? 'Emulator signs: ${device.emulatorReasons.first}' : 'Looks like physical hardware',
        fix: 'Emulators are fine for testing, not for real money',
      ),
      _Check(
        'Screen lock set',
        device.deviceSecure,
        15,
        device.deviceSecure == true
            ? 'A PIN, pattern, password or biometric protects the phone'
            : 'Anyone holding the phone can open it',
        fix: 'Set a screen lock in Android Settings → Security',
      ),
      _Check(
        'Biometric unlock on',
        canBio || session.biometricEnabled ? session.biometricEnabled : null,
        10,
        session.biometricEnabled
            ? 'The app locks on restart and after 30 s in the background'
            : 'Anyone with the unlocked phone can open the app',
        fix: 'Turn on "Unlock with biometrics" above',
      ),
      _Check(
        'HTTPS to the server',
        https,
        15,
        https ? config.baseUrl : 'Traffic to ${config.baseUrl} is not encrypted by TLS',
        fix: 'Run scripts\\gen-cert.ps1 and use https://10.0.2.2:8443 in Settings',
      ),
      _Check(
        'Certificate pinning',
        pinningSupported ? pinned : null,
        15,
        pinned
            ? 'Only the certificate with the pinned SHA-256 is trusted'
            : 'Any certificate a CA signed would be trusted',
        fix: 'Paste the server certificate fingerprint into Settings',
      ),
      _Check(
        'P2P device key present',
        hasKey,
        10,
        hasKey ? 'RSA-2048 private key in secure storage' : 'Open P2P Payments once to create it',
        fix: 'Open P2P Payments',
      ),
      _Check(
        'Screenshots blocked (FLAG_SECURE)',
        device.platform == 'android' ? device.screenCaptureBlocked : null,
        10,
        'Screens with card data cannot be captured or shown in recent apps',
      ),
      const _Check(
        'Card data encrypted end to end',
        true,
        5,
        'Card details travel in an AES-256-GCM + RSA-OAEP envelope on top of the transport',
      ),
    ];
  }

  @override
  Widget build(BuildContext context) {
    return RefreshIndicator(
      onRefresh: () async {
        final next = _run();
        setState(() => _checks = next);
        await next;
      },
      child: FutureBuilder<List<_Check>>(
        future: _checks,
        builder: (context, snap) {
          if (snap.connectionState != ConnectionState.done) return const Center(child: CircularProgressIndicator());
          if (snap.hasError) {
            return ListView(
              padding: const EdgeInsets.all(16),
              children: [MessageBanner(message: '${snap.error}')],
            );
          }
          final checks = snap.data!;
          final applicable = checks.where((c) => c.passed != null);
          final max = applicable.fold<int>(0, (a, c) => a + c.points);
          final got = applicable.where((c) => c.passed!).fold<int>(0, (a, c) => a + c.points);
          final score = max == 0 ? 0 : (got * 100 / max).round();
          return ListView(
            padding: const EdgeInsets.fromLTRB(16, 20, 16, 32),
            children: [
              Center(child: _Gauge(score: score)),
              const SizedBox(height: 8),
              Center(child: Text('$got of $max points', style: Theme.of(context).textTheme.bodySmall)),
              const SizedBox(height: 16),
              _BiometricSwitch(onChanged: () => setState(() => _checks = _run())),
              const SizedBox(height: 12),
              for (final c in checks) _CheckTile(check: c),
              const SizedBox(height: 8),
              OutlinedButton.icon(
                onPressed: () async {
                  await Navigator.of(context).push(MaterialPageRoute(builder: (_) => const SettingsScreen()));
                  if (mounted) setState(() => _checks = _run());
                },
                icon: const Icon(Icons.settings_rounded),
                label: const Text('Server and pinning settings'),
              ),
            ],
          );
        },
      ),
    );
  }
}

/// "Unlock with biometrics" on / off. Turning it on asks for one successful unlock first.
class _BiometricSwitch extends StatefulWidget {
  const _BiometricSwitch({required this.onChanged});

  final VoidCallback onChanged;

  @override
  State<_BiometricSwitch> createState() => _BiometricSwitchState();
}

class _BiometricSwitchState extends State<_BiometricSwitch> {
  bool _busy = false;

  Future<void> _toggle(bool on) async {
    setState(() => _busy = true);
    final session = context.read<Session>();
    final messenger = ScaffoldMessenger.of(context);
    final error = await session.setBiometricEnabled(on);
    if (!mounted) return;
    setState(() => _busy = false);
    messenger.showSnackBar(
      SnackBar(
        behavior: SnackBarBehavior.floating,
        content: Text(
          error ?? (on ? 'Biometric unlock is on. FinShield now locks when it restarts.' : 'Biometric unlock is off.'),
        ),
      ),
    );
    widget.onChanged();
  }

  @override
  Widget build(BuildContext context) {
    final enabled = context.select<Session, bool>((s) => s.biometricEnabled);
    final scheme = Theme.of(context).colorScheme;
    return Card(
      elevation: 0,
      margin: EdgeInsets.zero,
      color: scheme.primaryContainer.withValues(alpha: 0.5),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
      child: SwitchListTile(
        value: enabled,
        onChanged: _busy ? null : _toggle,
        secondary: Icon(Icons.fingerprint_rounded, size: 32, color: scheme.primary),
        title: const Text('Unlock with biometrics', style: TextStyle(fontWeight: FontWeight.w800)),
        subtitle: const Text('Fingerprint, face or your screen lock: on restart and after 30 s in the background'),
      ),
    );
  }
}

class _Gauge extends StatelessWidget {
  const _Gauge({required this.score});

  final int score;

  @override
  Widget build(BuildContext context) {
    final color = score >= 80
        ? const Color(0xFF2E7D32)
        : score >= 50
        ? const Color(0xFFEF6C00)
        : const Color(0xFFC62828);
    final label = score >= 80
        ? 'Strong'
        : score >= 50
        ? 'Fair'
        : 'At risk';
    return SizedBox(
      width: 190,
      height: 190,
      child: TweenAnimationBuilder<double>(
        tween: Tween(begin: 0, end: score / 100),
        duration: const Duration(milliseconds: 900),
        curve: Curves.easeOutCubic,
        builder: (context, v, _) => CustomPaint(
          painter: _GaugePainter(v, color, Theme.of(context).colorScheme.surfaceContainerHighest),
          child: Center(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  '${(v * 100).round()}',
                  style: TextStyle(fontSize: 48, fontWeight: FontWeight.w900, color: color),
                ),
                Text(
                  label,
                  style: TextStyle(fontWeight: FontWeight.w700, color: color),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _GaugePainter extends CustomPainter {
  _GaugePainter(this.value, this.color, this.track);

  final double value;
  final Color color;
  final Color track;

  @override
  void paint(Canvas canvas, Size size) {
    final rect = Offset.zero & size;
    const start = math.pi * 0.75, sweep = math.pi * 1.5;
    final base = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 16
      ..strokeCap = StrokeCap.round;
    canvas.drawArc(rect.deflate(10), start, sweep, false, base..color = track);
    canvas.drawArc(rect.deflate(10), start, sweep * value, false, base..color = color);
  }

  @override
  bool shouldRepaint(covariant _GaugePainter old) => old.value != value || old.color != color;
}

class _CheckTile extends StatelessWidget {
  const _CheckTile({required this.check});

  final _Check check;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final (IconData icon, Color color) = switch (check.passed) {
      true => (Icons.check_circle_rounded, const Color(0xFF2E7D32)),
      false => (Icons.cancel_rounded, theme.colorScheme.error),
      null => (Icons.help_outline_rounded, Colors.grey),
    };
    return Card(
      elevation: 0,
      margin: const EdgeInsets.only(bottom: 8),
      color: theme.colorScheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
      child: ListTile(
        leading: Icon(icon, color: color, size: 30),
        title: Text(check.title, style: const TextStyle(fontWeight: FontWeight.w700)),
        subtitle: Text(
          check.passed == false && check.fix != null
              ? '${check.detail}\nFix: ${check.fix}'
              : check.passed == null
              ? 'Not available on this platform'
              : check.detail,
        ),
        isThreeLine: check.passed == false && check.fix != null,
        trailing: Text(
          check.passed == true ? '+${check.points}' : '0/${check.points}',
          style: TextStyle(fontWeight: FontWeight.w800, color: color),
        ),
      ),
    );
  }
}

// ====================================================================== checklist

class _ChecklistTab extends StatelessWidget {
  const _ChecklistTab();

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final done = pciRequirements.where((r) => r.status == ReqStatus.implemented).length;
    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 32),
      children: [
        Container(
          padding: const EdgeInsets.all(16),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(18),
            gradient: const LinearGradient(colors: [Color(0xFF1B5E20), Color(0xFF43A047)]),
          ),
          child: Row(
            children: [
              Text(
                '$done/${pciRequirements.length}',
                style: const TextStyle(color: Colors.white, fontSize: 32, fontWeight: FontWeight.w900),
              ),
              const SizedBox(width: 14),
              const Expanded(
                child: Text(
                  'PCI DSS v4.0 app-level requirements met. Network, physical and organisational controls '
                  'are outside a demo app.',
                  style: TextStyle(color: Colors.white),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 14),
        for (final r in pciRequirements)
          Card(
            elevation: 0,
            margin: const EdgeInsets.only(bottom: 8),
            color: theme.colorScheme.surfaceContainerLow,
            shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
            child: ExpansionTile(
              shape: const Border(),
              leading: CircleAvatar(
                radius: 18,
                backgroundColor: (r.status == ReqStatus.implemented ? const Color(0xFF2E7D32) : const Color(0xFFEF6C00))
                    .withValues(alpha: 0.14),
                child: Icon(
                  r.status == ReqStatus.implemented ? Icons.check_rounded : Icons.timelapse_rounded,
                  color: r.status == ReqStatus.implemented ? const Color(0xFF2E7D32) : const Color(0xFFEF6C00),
                ),
              ),
              title: Text('${r.id}  ${r.title}', style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 14)),
              subtitle: Text(r.status == ReqStatus.implemented ? 'Implemented · ${r.module}' : 'Partial · ${r.module}'),
              childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 14),
              expandedAlignment: Alignment.centerLeft,
              children: [Text(r.how)],
            ),
          ),
        Text(
          'Requirement numbers are from PCI DSS v4.0; check them against the official PCI SSC document.',
          style: theme.textTheme.bodySmall?.copyWith(color: theme.colorScheme.onSurfaceVariant),
        ),
      ],
    );
  }
}

// ====================================================================== audit log

class _AuditTab extends StatefulWidget {
  const _AuditTab();

  @override
  State<_AuditTab> createState() => _AuditTabState();
}

class _AuditTabState extends State<_AuditTab> {
  late Future<List<Map<String, dynamic>>> _events = context.read<ApiClient>().auditLog();

  static (IconData, Color, String) _describe(String event) => switch (event) {
    'register' => (Icons.person_add_rounded, const Color(0xFF3949AB), 'Account created'),
    'login' => (Icons.login_rounded, const Color(0xFF2E7D32), 'Signed in'),
    'login_blocked_locked' => (Icons.lock_rounded, const Color(0xFFC62828), 'Sign-in blocked: account locked'),
    'dek_rotated' => (Icons.autorenew_rounded, const Color(0xFF3949AB), 'Encryption key rotated'),
    'login_failed' => (Icons.error_outline_rounded, const Color(0xFFEF6C00), 'Wrong password'),
    'account_locked' => (Icons.lock_clock_rounded, const Color(0xFFC62828), 'Account locked'),
    'refresh_token_reuse' => (Icons.gpp_bad_rounded, const Color(0xFFC62828), 'Stolen token reused: session ended'),
    'logout' => (Icons.logout_rounded, Colors.blueGrey, 'Signed out'),
    'logout_all' => (Icons.phonelink_erase_rounded, Colors.blueGrey, 'Signed out everywhere'),
    'card_added' => (Icons.add_card_rounded, const Color(0xFF3949AB), 'Card added'),
    'card_charged' => (Icons.point_of_sale_rounded, const Color(0xFF00897B), 'Card charged'),
    'card_deleted' => (Icons.credit_card_off_rounded, Colors.blueGrey, 'Card removed'),
    'p2p_key_registered' => (Icons.vpn_key_rounded, const Color(0xFF00897B), 'P2P device key registered'),
    'p2p_key_changed' => (Icons.key_off_rounded, const Color(0xFFEF6C00), 'P2P device key changed'),
    'payment_request_sent' => (Icons.send_rounded, const Color(0xFF00897B), 'Payment request sent'),
    'payment_request_paid' => (Icons.payments_rounded, const Color(0xFF2E7D32), 'Payment request paid'),
    'payment_request_declined' => (Icons.cancel_rounded, Colors.blueGrey, 'Payment request declined'),
    'offline_token_issued' => (Icons.qr_code_2_rounded, const Color(0xFFF4511E), 'Offline code created'),
    'offline_token_redeemed' => (Icons.storefront_rounded, const Color(0xFFF4511E), 'Offline code redeemed'),
    'offline_token_collected' => (Icons.cloud_done_rounded, const Color(0xFFF4511E), 'Offline payment collected'),
    'offline_token_revoked' => (Icons.block_rounded, Colors.blueGrey, 'Offline code revoked'),
    _ => (Icons.info_outline_rounded, Colors.grey, event),
  };

  static String _detail(Map<String, dynamic>? d) {
    if (d == null) return '';
    final parts = <String>[];
    if (d['brand'] != null || d['last4'] != null) parts.add('${d['brand'] ?? 'card'} •• ${d['last4']}');
    if (d['amount'] != null) parts.add('${d['currency'] ?? ''} ${d['amount']}'.trim());
    if (d['status'] != null) parts.add('${d['status']}');
    if (d['to'] != null) parts.add('to ${d['to']}');
    if (d['merchant'] != null) parts.add('at ${d['merchant']}');
    if (d['device'] != null) parts.add('${d['device']}');
    return parts.join(' · ');
  }

  @override
  Widget build(BuildContext context) {
    return RefreshIndicator(
      onRefresh: () async {
        final next = context.read<ApiClient>().auditLog();
        setState(() => _events = next);
        await next.then((_) {}, onError: (_) {});
      },
      child: FutureBuilder<List<Map<String, dynamic>>>(
        future: _events,
        builder: (context, snap) {
          if (snap.connectionState != ConnectionState.done) return const Center(child: CircularProgressIndicator());
          if (snap.hasError) {
            return ListView(
              padding: const EdgeInsets.all(16),
              children: [MessageBanner(message: '${snap.error}')],
            );
          }
          final events = snap.data!;
          return ListView.builder(
            padding: const EdgeInsets.fromLTRB(8, 8, 8, 32),
            itemCount: events.length + 1,
            itemBuilder: (context, i) {
              if (i == 0) {
                return Padding(
                  padding: const EdgeInsets.fromLTRB(8, 4, 8, 8),
                  child: Text(
                    'Your last ${events.length} security events, recorded by the server (PCI DSS 10.2). '
                    'Card events show the last 4 digits only.',
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                );
              }
              final e = events[i - 1];
              final (icon, color, title) = _describe(e['event'] as String);
              final detail = _detail(e['detail'] is Map ? Map<String, dynamic>.from(e['detail'] as Map) : null);
              return ListTile(
                leading: CircleAvatar(
                  backgroundColor: color.withValues(alpha: 0.12),
                  child: Icon(icon, color: color),
                ),
                title: Text(title, style: const TextStyle(fontWeight: FontWeight.w700)),
                subtitle: Text(
                  [if (detail.isNotEmpty) detail, '${formatTime(e['ts'] as int)} · ${e['ip'] ?? ''}'].join('\n'),
                ),
                isThreeLine: detail.isNotEmpty,
              );
            },
          );
        },
      ),
    );
  }
}

// ====================================================================== sessions

class _SessionsTab extends StatefulWidget {
  const _SessionsTab();

  @override
  State<_SessionsTab> createState() => _SessionsTabState();
}

class _SessionsTabState extends State<_SessionsTab> {
  late final Future<List<dynamic>> _sessions = context.read<ApiClient>().sessions();

  Future<void> _signOutEverywhere() async {
    final ok = await showDialog<bool>(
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
    if (ok == true && mounted) await context.read<Session>().signOutEverywhere();
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return FutureBuilder<List<dynamic>>(
      future: _sessions,
      builder: (context, snap) {
        if (snap.connectionState != ConnectionState.done) return const Center(child: CircularProgressIndicator());
        if (snap.hasError) {
          return ListView(
            padding: const EdgeInsets.all(16),
            children: [MessageBanner(message: '${snap.error}')],
          );
        }
        final rows = snap.data!.cast<Map<String, dynamic>>();
        return ListView(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 32),
          children: [
            for (final s in rows)
              Card(
                elevation: 0,
                margin: const EdgeInsets.only(bottom: 8),
                color: scheme.surfaceContainerLow,
                shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
                child: ListTile(
                  leading: CircleAvatar(
                    backgroundColor: scheme.primaryContainer,
                    child: Icon(Icons.smartphone_rounded, color: scheme.onPrimaryContainer),
                  ),
                  title: Text(
                    s['device'] as String? ?? 'Unknown device',
                    style: const TextStyle(fontWeight: FontWeight.w700),
                  ),
                  subtitle: Text(
                    'Signed in ${formatTime(s['startedAt'] as int)}\n'
                    'Last refresh ${formatTime(s['lastRefreshAt'] as int)} · expires ${formatTime(s['expiresAt'] as int)}',
                  ),
                  isThreeLine: true,
                ),
              ),
            const SizedBox(height: 8),
            FilledButton.tonalIcon(
              onPressed: _signOutEverywhere,
              icon: const Icon(Icons.phonelink_erase_rounded),
              label: const Text('Sign out of all devices'),
            ),
            const SizedBox(height: 8),
            Text(
              'Each sign-in has its own refresh-token family. Reusing an old refresh token ends that whole family.',
              style: Theme.of(context).textTheme.bodySmall,
            ),
          ],
        );
      },
    );
  }
}
