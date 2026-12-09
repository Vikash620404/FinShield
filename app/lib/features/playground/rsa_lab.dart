import 'dart:convert';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../../core/crypto/bytes.dart';
import '../../core/crypto/rsa.dart';
import 'lab_widgets.dart';

/// Generate an RSA-2048 key pair, encrypt with the public key, decrypt with the private key, sign and verify.
class RsaLabTab extends StatefulWidget {
  const RsaLabTab({super.key});

  @override
  State<RsaLabTab> createState() => _RsaLabTabState();
}

class _RsaLabTabState extends State<RsaLabTab> {
  final _message = TextEditingController(text: 'Meet at 6 pm. Bring the invoice.');
  RsaKeys? _keys;
  bool _generating = false;
  Duration? _genTime;
  Uint8List? _ciphertext;
  String? _decrypted;
  String? _decryptError;
  Uint8List? _signature;
  bool? _verified;
  bool _changeBeforeVerify = false;

  static const _color = Color(0xFF00897B);

  @override
  void dispose() {
    _message.dispose();
    super.dispose();
  }

  Future<void> _generate() async {
    setState(() {
      _generating = true;
      _ciphertext = null;
      _decrypted = null;
      _signature = null;
      _verified = null;
    });
    final watch = Stopwatch()..start();
    // Pure-Dart RSA key generation takes a few seconds: keep it off the UI thread.
    final keys = await Isolate.run(() => RsaLab.generate(2048));
    if (!mounted) return;
    setState(() {
      _keys = keys;
      _genTime = watch.elapsed;
      _generating = false;
    });
  }

  void _encrypt() {
    final k = _keys;
    if (k == null) return;
    final msg = Bytes.utf8Bytes(_message.text);
    if (msg.length > RsaLab.maxOaepBytes(k.publicKey)) {
      setState(
        () => _decryptError =
            'RSA-OAEP can encrypt at most ${RsaLab.maxOaepBytes(k.publicKey)} bytes. '
            'That is why FinShield encrypts data with AES and uses RSA only to wrap the AES key.',
      );
      return;
    }
    setState(() {
      _ciphertext = RsaLab.encrypt(k.publicKey, msg);
      _decrypted = null;
      _decryptError = null;
    });
  }

  void _decrypt() {
    final k = _keys, ct = _ciphertext;
    if (k == null || ct == null) return;
    try {
      setState(() => _decrypted = utf8.decode(RsaLab.decrypt(k.privateKey, ct)));
    } catch (_) {
      setState(() => _decryptError = 'Decryption failed');
    }
  }

  void _sign() {
    final k = _keys;
    if (k == null) return;
    setState(() {
      _signature = RsaLab.sign(k.privateKey, Bytes.utf8Bytes(_message.text));
      _verified = null;
    });
  }

  void _verify() {
    final k = _keys, sig = _signature;
    if (k == null || sig == null) return;
    final text = _changeBeforeVerify ? '${_message.text}!' : _message.text;
    setState(() => _verified = RsaLab.verify(k.publicKey, Bytes.utf8Bytes(text), sig));
  }

  @override
  Widget build(BuildContext context) {
    final k = _keys;
    return LabPage(
      children: [
        LabCard(
          icon: Icons.vpn_key_rounded,
          title: 'RSA-2048 key pair',
          subtitle: 'Public key locks or verifies; private key unlocks or signs',
          color: _color,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (k != null) ...[
                ValueBox(label: 'Fingerprint (SHA-256 of modulus)', value: RsaLab.fingerprint(k.publicKey)),
                ValueBox(label: 'Public key (JWK)', value: jsonEncode(RsaLab.toJwk(k.publicKey)), maxLines: 3),
                ValueBox(label: 'Public key (PEM)', value: RsaLab.toPem(k.publicKey), maxLines: 3),
                Text(
                  'Generated in ${_genTime!.inMilliseconds} ms · private key stays in memory, never shown',
                  style: Theme.of(context).textTheme.bodySmall,
                ),
                const SizedBox(height: 12),
              ],
              FilledButton.icon(
                onPressed: _generating ? null : _generate,
                icon: _generating
                    ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                    : const Icon(Icons.auto_awesome_rounded),
                label: Text(
                  _generating ? 'Generating 2048-bit key…' : (k == null ? 'Generate key pair' : 'Generate a new pair'),
                ),
              ),
            ],
          ),
        ),
        if (k != null) ...[
          LabCard(
            icon: Icons.mail_lock_rounded,
            title: 'Encrypt with RSA-OAEP',
            subtitle: 'Anyone with the public key can lock; only the private key unlocks',
            color: _color,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                TextField(
                  controller: _message,
                  maxLines: 2,
                  decoration: const InputDecoration(labelText: 'Message', prefixIcon: Icon(Icons.notes_rounded)),
                  onChanged: (_) => setState(() {
                    _ciphertext = null;
                    _decrypted = null;
                    _signature = null;
                    _verified = null;
                    _decryptError = null;
                  }),
                ),
                const SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      child: FilledButton.tonalIcon(
                        onPressed: _encrypt,
                        icon: const Icon(Icons.lock_rounded),
                        label: const Text('Encrypt'),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: FilledButton.tonalIcon(
                        onPressed: _ciphertext == null ? null : _decrypt,
                        icon: const Icon(Icons.lock_open_rounded),
                        label: const Text('Decrypt'),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                if (_ciphertext != null)
                  ValueBox(
                    label: 'Ciphertext (${_ciphertext!.length} bytes)',
                    value: base64.encode(_ciphertext!),
                    maxLines: 3,
                  ),
                if (_decrypted != null)
                  Verdict(good: true, title: 'Decrypted with the private key', detail: _decrypted),
                if (_decryptError != null)
                  Verdict(good: false, title: 'Cannot encrypt or decrypt', detail: _decryptError),
              ],
            ),
          ),
          LabCard(
            icon: Icons.draw_rounded,
            title: 'Sign and verify (RSA + SHA-256)',
            subtitle: 'The same algorithm the server uses for access tokens (RS256)',
            color: _color,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                FilledButton.tonalIcon(
                  onPressed: _sign,
                  icon: const Icon(Icons.edit_rounded),
                  label: const Text('Sign message'),
                ),
                const SizedBox(height: 12),
                if (_signature != null) ...[
                  ValueBox(label: 'Signature', value: Bytes.b64url(_signature!), maxLines: 3),
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    value: _changeBeforeVerify,
                    onChanged: (v) => setState(() {
                      _changeBeforeVerify = v;
                      _verified = null;
                    }),
                    title: const Text('Change the message by one character before verifying'),
                  ),
                  FilledButton.tonalIcon(
                    onPressed: _verify,
                    icon: const Icon(Icons.fact_check_rounded),
                    label: const Text('Verify with public key'),
                  ),
                  const SizedBox(height: 12),
                  if (_verified == true)
                    const Verdict(
                      good: true,
                      title: 'Signature valid',
                      detail: 'The message is exactly what was signed.',
                    ),
                  if (_verified == false)
                    const Verdict(
                      good: false,
                      title: 'Signature invalid',
                      detail: 'Even a one-character change breaks the signature.',
                    ),
                ],
              ],
            ),
          ),
        ],
        const LabNote(
          'RSA is slow and limited in size, so FinShield never encrypts data with it directly: AES encrypts the '
          'data, and RSA only wraps the 32-byte AES key (the secure envelope used by the Card Vault).',
        ),
      ],
    );
  }
}
