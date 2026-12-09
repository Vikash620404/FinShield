import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:qr_flutter/qr_flutter.dart';

import 'offline_screen.dart' show Countdown, money;

/// The customer's signed payment code, shown big for the merchant to scan.
class TokenQrScreen extends StatelessWidget {
  const TokenQrScreen({super.key, required this.token, required this.row});

  final String token;
  final Map<String, dynamic> row;

  @override
  Widget build(BuildContext context) {
    final expires = DateTime.fromMillisecondsSinceEpoch(row['expiresAt'] as int);
    return Scaffold(
      backgroundColor: const Color(0xFFBF360C),
      appBar: AppBar(
        backgroundColor: Colors.transparent,
        foregroundColor: Colors.white,
        title: const Text('Show this to the shop'),
      ),
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 420),
              child: Column(
                children: [
                  Text(
                    'Up to ${money(row['currency'] as String, row['limit'] as String)}',
                    style: const TextStyle(color: Colors.white, fontSize: 30, fontWeight: FontWeight.w900),
                  ),
                  const SizedBox(height: 4),
                  Text('from ${row['card']}', style: TextStyle(color: Colors.white.withValues(alpha: 0.85))),
                  const SizedBox(height: 20),
                  Container(
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(color: Colors.white, borderRadius: BorderRadius.circular(24)),
                    child: QrImageView(data: token, size: 280, errorCorrectionLevel: QrErrorCorrectLevel.L),
                  ),
                  const SizedBox(height: 16),
                  Countdown(
                    until: expires,
                    style: const TextStyle(color: Colors.white, fontSize: 18, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 16),
                  OutlinedButton.icon(
                    style: OutlinedButton.styleFrom(
                      foregroundColor: Colors.white,
                      side: const BorderSide(color: Colors.white54),
                    ),
                    onPressed: () {
                      Clipboard.setData(ClipboardData(text: token));
                      ScaffoldMessenger.of(context).showSnackBar(
                        const SnackBar(
                          behavior: SnackBarBehavior.floating,
                          content: Text('Code copied: paste it in the merchant tab to try it on one phone'),
                        ),
                      );
                    },
                    icon: const Icon(Icons.copy_rounded),
                    label: const Text('Copy code text'),
                  ),
                  const SizedBox(height: 16),
                  Text(
                    'Signed by FinShield with ES256 (ECDSA P-256). The shop verifies the signature offline, '
                    'and the server accepts this code only once.',
                    textAlign: TextAlign.center,
                    style: TextStyle(color: Colors.white.withValues(alpha: 0.8), fontSize: 12.5),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
