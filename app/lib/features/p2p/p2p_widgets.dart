import 'package:material_ui/material_ui.dart';

import '../../core/p2p/trusted_keys.dart';

/// Badge showing how far a sender's key is trusted.
class TrustBadge extends StatelessWidget {
  const TrustBadge({super.key, required this.trust});

  final KeyTrust trust;

  @override
  Widget build(BuildContext context) {
    final (IconData icon, String text, Color color) = switch (trust) {
      KeyTrust.verifiedInPerson => (Icons.verified_rounded, 'Verified in person', const Color(0xFF2E7D32)),
      KeyTrust.known => (Icons.key_rounded, 'Known key', const Color(0xFF1565C0)),
      KeyTrust.firstSeen => (Icons.fiber_new_rounded, 'New contact · key remembered', const Color(0xFFEF6C00)),
      KeyTrust.changed => (Icons.warning_amber_rounded, 'Key changed!', Theme.of(context).colorScheme.error),
    };
    return _Pill(icon: icon, text: text, color: color);
  }
}

class SignatureBadge extends StatelessWidget {
  const SignatureBadge({super.key, required this.valid});

  final bool valid;

  @override
  Widget build(BuildContext context) => _Pill(
    icon: valid ? Icons.draw_rounded : Icons.gpp_bad_rounded,
    text: valid ? 'Signature valid' : 'Bad signature',
    color: valid ? const Color(0xFF2E7D32) : Theme.of(context).colorScheme.error,
  );
}

class StatusChip extends StatelessWidget {
  const StatusChip({super.key, required this.status});

  final String status;

  @override
  Widget build(BuildContext context) {
    final (Color color, IconData icon) = switch (status) {
      'paid' => (const Color(0xFF2E7D32), Icons.check_circle_rounded),
      'declined' => (Theme.of(context).colorScheme.error, Icons.cancel_rounded),
      _ => (const Color(0xFFEF6C00), Icons.schedule_rounded),
    };
    return _Pill(icon: icon, text: status[0].toUpperCase() + status.substring(1), color: color);
  }
}

class _Pill extends StatelessWidget {
  const _Pill({required this.icon, required this.text, required this.color});

  final IconData icon;
  final String text;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.35)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 14, color: color),
          const SizedBox(width: 4),
          Flexible(
            child: Text(
              text,
              style: TextStyle(fontSize: 11.5, fontWeight: FontWeight.w700, color: color),
            ),
          ),
        ],
      ),
    );
  }
}

/// A key fingerprint in large monospace groups, for reading out loud.
class FingerprintText extends StatelessWidget {
  const FingerprintText(this.text, {super.key, this.size = 18});

  final String text;
  final double size;

  @override
  Widget build(BuildContext context) {
    return SelectableText(
      text,
      textAlign: TextAlign.center,
      style: TextStyle(fontFamily: 'monospace', fontSize: size, fontWeight: FontWeight.w700, letterSpacing: 1.5),
    );
  }
}

String initialOf(String email) => email.isEmpty ? '?' : email[0].toUpperCase();
