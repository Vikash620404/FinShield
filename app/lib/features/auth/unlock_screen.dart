import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../../core/session.dart';
import '../../widgets/auth_layout.dart';

/// Covers the whole app while it is locked. Asks for fingerprint / face (or the phone's screen lock)
/// as soon as it appears; the password is always available as a way out.
class UnlockScreen extends StatefulWidget {
  const UnlockScreen({super.key});

  @override
  State<UnlockScreen> createState() => _UnlockScreenState();
}

class _UnlockScreenState extends State<UnlockScreen> {
  String _method = 'fingerprint';

  @override
  void initState() {
    super.initState();
    final session = context.read<Session>();
    session.biometric.methodLabel().then((m) {
      if (mounted) setState(() => _method = m);
    });
    // Prompt right away, once the lock screen is on screen.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) session.unlock();
    });
  }

  IconData get _icon => switch (_method) {
    'face' => Icons.face_retouching_natural_rounded,
    'fingerprint' => Icons.fingerprint_rounded,
    _ => Icons.lock_open_rounded,
  };

  @override
  Widget build(BuildContext context) {
    final session = context.watch<Session>();
    final theme = Theme.of(context);
    return Scaffold(
      body: DecoratedBox(
        decoration: const BoxDecoration(
          gradient: LinearGradient(
            begin: Alignment.topLeft,
            end: Alignment.bottomRight,
            colors: [Color(0xFF1A237E), Color(0xFF3949AB), Color(0xFF7C4DFF)],
          ),
        ),
        child: SafeArea(
          child: Center(
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(32),
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 380),
                child: Column(
                  children: [
                    const BrandMark(),
                    const SizedBox(height: 40),
                    Container(
                      width: 120,
                      height: 120,
                      decoration: BoxDecoration(shape: BoxShape.circle, color: Colors.white.withValues(alpha: 0.15)),
                      child: Icon(_icon, size: 64, color: Colors.white),
                    ),
                    const SizedBox(height: 24),
                    const Text(
                      'FinShield is locked',
                      style: TextStyle(color: Colors.white, fontSize: 24, fontWeight: FontWeight.w800),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      session.email ?? 'Unlock to continue',
                      style: TextStyle(color: Colors.white.withValues(alpha: 0.85)),
                    ),
                    if (session.lockError != null) ...[
                      const SizedBox(height: 16),
                      Container(
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: Colors.white.withValues(alpha: 0.15),
                          borderRadius: BorderRadius.circular(12),
                        ),
                        child: Text(
                          session.lockError!,
                          textAlign: TextAlign.center,
                          style: const TextStyle(color: Colors.white),
                        ),
                      ),
                    ],
                    const SizedBox(height: 28),
                    SizedBox(
                      width: double.infinity,
                      child: FilledButton.icon(
                        style: FilledButton.styleFrom(
                          backgroundColor: Colors.white,
                          foregroundColor: const Color(0xFF1A237E),
                        ),
                        onPressed: session.authenticating ? null : () => session.unlock(),
                        icon: session.authenticating
                            ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                            : Icon(_icon),
                        label: Text('Unlock with $_method'),
                      ),
                    ),
                    const SizedBox(height: 8),
                    TextButton(
                      style: TextButton.styleFrom(foregroundColor: Colors.white),
                      onPressed: session.authenticating ? null : () => session.usePassword(),
                      child: const Text('Use password instead'),
                    ),
                    const SizedBox(height: 24),
                    Text(
                      'Your session stays sealed until you unlock: the refresh token is only used after this check.',
                      textAlign: TextAlign.center,
                      style: theme.textTheme.bodySmall?.copyWith(color: Colors.white.withValues(alpha: 0.7)),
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
