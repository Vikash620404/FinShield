import 'package:material_ui/material_ui.dart';

import 'aes_lab.dart';
import 'attack_lab.dart';
import 'jwt_lab.dart';
import 'rsa_lab.dart';

/// Crypto Playground: AES, RSA, JWT and Attack labs.
class PlaygroundScreen extends StatelessWidget {
  const PlaygroundScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return DefaultTabController(
      length: 4,
      child: Scaffold(
        appBar: AppBar(
          title: const Text('Crypto Playground'),
          bottom: const TabBar(
            tabs: [
              Tab(icon: Icon(Icons.enhanced_encryption_rounded), text: 'AES'),
              Tab(icon: Icon(Icons.vpn_key_rounded), text: 'RSA'),
              Tab(icon: Icon(Icons.token_rounded), text: 'JWT'),
              Tab(icon: Icon(Icons.bug_report_rounded), text: 'Attacks'),
            ],
          ),
        ),
        body: const TabBarView(children: [AesLabTab(), RsaLabTab(), JwtLabTab(), AttackLabTab()]),
      ),
    );
  }
}
