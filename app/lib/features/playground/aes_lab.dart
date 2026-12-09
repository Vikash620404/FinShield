import 'dart:convert';
import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../../core/crypto/aes.dart';
import '../../core/crypto/bytes.dart';
import 'lab_widgets.dart';

/// Encrypt and decrypt text with AES-GCM or AES-CBC, then flip a byte to see which mode notices.
class AesLabTab extends StatefulWidget {
  const AesLabTab({super.key});

  @override
  State<AesLabTab> createState() => _AesLabTabState();
}

class _AesLabTabState extends State<AesLabTab> {
  final _text = TextEditingController(text: 'Pay 100 INR to Ada Lovelace for lunch');
  AesMode _mode = AesMode.gcm;
  late Uint8List _key = AesLab.newKey();
  late Uint8List _iv = AesLab.newIv(_mode);
  AesResult? _result;
  bool _tamper = false;
  AesOpen? _opened;

  static const _color = Color(0xFF8E24AA);

  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  void _setMode(AesMode m) {
    setState(() {
      _mode = m;
      _iv = AesLab.newIv(m);
      _result = null;
      _opened = null;
    });
  }

  void _encrypt() {
    setState(() {
      _result = AesLab.encrypt(_mode, _key, _iv, Bytes.utf8Bytes(_text.text));
      _opened = null;
    });
  }

  void _decrypt() {
    final r = _result;
    if (r == null) return;
    final ct = _tamper ? AesLab.tamper(r.ciphertext, index: 2) : r.ciphertext;
    setState(() => _opened = AesLab.decrypt(r.mode, r.key, r.iv, ct));
  }

  @override
  Widget build(BuildContext context) {
    final r = _result;
    final o = _opened;
    return LabPage(
      children: [
        LabCard(
          icon: Icons.enhanced_encryption_rounded,
          title: 'AES-256 lab',
          subtitle: 'Symmetric encryption: one key locks and unlocks',
          color: _color,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              SegmentedButton<AesMode>(
                segments: const [
                  ButtonSegment(value: AesMode.gcm, label: Text('GCM'), icon: Icon(Icons.verified_user_outlined)),
                  ButtonSegment(value: AesMode.cbc, label: Text('CBC'), icon: Icon(Icons.link_rounded)),
                ],
                selected: {_mode},
                onSelectionChanged: (s) => _setMode(s.first),
              ),
              const SizedBox(height: 14),
              TextField(
                controller: _text,
                minLines: 1,
                maxLines: 3,
                decoration: const InputDecoration(labelText: 'Message', prefixIcon: Icon(Icons.notes_rounded)),
                onChanged: (_) => setState(() {
                  _result = null;
                  _opened = null;
                }),
              ),
              const SizedBox(height: 12),
              ValueBox(label: 'Key (256-bit)', value: Bytes.hex(_key)),
              ValueBox(label: 'IV (${_iv.length} bytes, random)', value: Bytes.hex(_iv)),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  OutlinedButton.icon(
                    onPressed: () => setState(() {
                      _key = AesLab.newKey();
                      _result = null;
                      _opened = null;
                    }),
                    icon: const Icon(Icons.key_rounded),
                    label: const Text('New key'),
                  ),
                  OutlinedButton.icon(
                    onPressed: () => setState(() {
                      _iv = AesLab.newIv(_mode);
                      _result = null;
                      _opened = null;
                    }),
                    icon: const Icon(Icons.casino_outlined),
                    label: const Text('New IV'),
                  ),
                ],
              ),
              const SizedBox(height: 14),
              FilledButton.icon(
                onPressed: _encrypt,
                icon: const Icon(Icons.lock_rounded),
                label: const Text('Encrypt'),
              ),
            ],
          ),
        ),
        if (r != null)
          LabCard(
            icon: Icons.lock_outline_rounded,
            title: 'Ciphertext',
            subtitle: r.mode == AesMode.gcm
                ? '${r.ciphertext.length - 16} bytes of data + 16-byte authentication tag'
                : '${r.ciphertext.length} bytes (padded to 16-byte blocks)',
            color: _color,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                ValueBox(label: 'Hex', value: Bytes.hex(r.ciphertext), maxLines: 3),
                ValueBox(label: 'Base64', value: base64.encode(r.ciphertext), maxLines: 2),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  value: _tamper,
                  onChanged: (v) => setState(() {
                    _tamper = v;
                    _opened = null;
                  }),
                  title: const Text('Tamper: flip one bit before decrypting'),
                  subtitle: const Text('What an attacker on the network could do'),
                ),
                FilledButton.tonalIcon(
                  onPressed: _decrypt,
                  icon: const Icon(Icons.lock_open_rounded),
                  label: const Text('Decrypt'),
                ),
                const SizedBox(height: 14),
                if (o != null) ..._outcome(r.mode, o),
              ],
            ),
          ),
        const LabNote(
          'GCM adds an authentication tag, so any change is caught and nothing is returned. '
          'CBC has no tag: a flipped bit quietly corrupts the result. FinShield uses GCM with a new IV every time.',
        ),
      ],
    );
  }

  List<Widget> _outcome(AesMode mode, AesOpen o) {
    if (o.refused) {
      return [Verdict(good: true, title: 'GCM refused to decrypt', detail: o.error)];
    }
    final text = Bytes.printable(o.plaintext!);
    final same = text == _text.text;
    if (same) {
      return [Verdict(good: true, title: 'Decrypted', detail: text)];
    }
    return [
      Verdict(
        good: false,
        title: mode == AesMode.cbc ? 'CBC returned changed data without noticing' : 'Data changed',
        detail: o.paddingValid ? text : 'Padding broken, raw output: $text',
      ),
    ];
  }
}
