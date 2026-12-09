import 'dart:convert';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/crypto/bytes.dart';
import '../../core/pci/pan_scanner.dart';
import '../../widgets/message_banner.dart';

Color severityColor(BuildContext context, Severity s) => switch (s) {
  Severity.critical => const Color(0xFFC62828),
  Severity.high => const Color(0xFFEF6C00),
  Severity.medium => const Color(0xFFF9A825),
  Severity.low => const Color(0xFF1565C0),
};

/// PCI Scanner: paste text or load a file, see cardholder data and secrets, get a redacted copy.
class ScannerScreen extends StatefulWidget {
  const ScannerScreen({super.key});

  @override
  State<ScannerScreen> createState() => _ScannerScreenState();
}

class _ScannerScreenState extends State<ScannerScreen> {
  final _text = TextEditingController();
  ScanReport? _report;
  RedactMode _mode = RedactMode.mask;
  Redaction? _redaction;
  String? _error;
  String? _fileName;
  bool _scanning = false;

  static const _maxBytes = 1024 * 1024;

  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  Future<void> _scan() async {
    if (_text.text.trim().isEmpty) {
      setState(() => _error = 'Paste some text or load a file first');
      return;
    }
    setState(() {
      _scanning = true;
      _error = null;
    });
    await Future<void>.delayed(const Duration(milliseconds: 16)); // let the spinner paint
    final report = PciScanner.scan(_text.text);
    setState(() {
      _report = report;
      _redaction = PciScanner.redact(report, _mode);
      _scanning = false;
    });
  }

  void _setMode(RedactMode m) {
    setState(() {
      _mode = m;
      if (_report != null) _redaction = PciScanner.redact(_report!, m);
    });
  }

  Future<void> _loadFile() async {
    try {
      final file = await FilePicker.pickFile(
        type: FileType.custom,
        allowedExtensions: const ['txt', 'log', 'csv', 'json', 'yml', 'yaml', 'env', 'md', 'xml', 'conf', 'properties'],
      );
      if (file == null) return;
      final size = await file.length();
      if (size != null && size > _maxBytes) {
        setState(() => _error = 'Files up to 1 MB can be scanned');
        return;
      }
      final bytes = await file.readAsBytes();
      setState(() {
        _text.text = utf8.decode(bytes, allowMalformed: true);
        _fileName = file.name;
        _report = null;
        _redaction = null;
        _error = null;
      });
      await _scan();
    } on PlatformException catch (e) {
      setState(() => _error = 'Could not open the file: ${e.message}');
    }
  }

  void _sample() {
    setState(() {
      _text.text = PciScanner.sample();
      _fileName = null;
      _report = null;
      _redaction = null;
    });
    _scan();
  }

  void _copy(String text, String what) {
    Clipboard.setData(ClipboardData(text: text));
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(SnackBar(behavior: SnackBarBehavior.floating, content: Text('$what copied')));
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final r = _report;
    return Scaffold(
      appBar: AppBar(title: const Text('PCI Scanner')),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 32),
        children: [
          Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 680),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Container(
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      borderRadius: BorderRadius.circular(18),
                      gradient: const LinearGradient(colors: [Color(0xFF3E2723), Color(0xFF6D4C41)]),
                    ),
                    child: const Row(
                      children: [
                        Icon(Icons.manage_search_rounded, color: Colors.white, size: 36),
                        SizedBox(width: 12),
                        Expanded(
                          child: Text(
                            'Finds card numbers, CVVs, track data, weak JWTs, private keys and hard-coded secrets. '
                            'Everything runs on this phone; nothing is uploaded.',
                            style: TextStyle(color: Colors.white),
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 16),
                  if (_error != null) ...[MessageBanner(message: _error!), const SizedBox(height: 12)],
                  TextField(
                    controller: _text,
                    minLines: 6,
                    maxLines: 12,
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5),
                    decoration: InputDecoration(
                      labelText: _fileName == null ? 'Paste logs, tickets, config files…' : 'From $_fileName',
                      alignLabelWithHint: true,
                    ),
                  ),
                  const SizedBox(height: 10),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      FilledButton.icon(
                        onPressed: _scanning ? null : _scan,
                        icon: _scanning
                            ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                            : const Icon(Icons.search_rounded),
                        label: const Text('Scan'),
                      ),
                      OutlinedButton.icon(
                        onPressed: _loadFile,
                        icon: const Icon(Icons.upload_file_rounded),
                        label: const Text('Load file'),
                      ),
                      OutlinedButton.icon(
                        onPressed: _sample,
                        icon: const Icon(Icons.science_outlined),
                        label: const Text('Try a sample'),
                      ),
                    ],
                  ),
                  if (r != null) ...[
                    const SizedBox(height: 20),
                    _Summary(report: r),
                    const SizedBox(height: 12),
                    for (final f in r.findings) _FindingCard(finding: f),
                    if (r.clean) const MessageBanner(kind: BannerKind.info, message: 'No card data or secrets found.'),
                    if (!r.clean && _redaction != null) ...[
                      const SizedBox(height: 12),
                      Text('Redacted copy', style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w800)),
                      const SizedBox(height: 8),
                      SegmentedButton<RedactMode>(
                        segments: const [
                          ButtonSegment(
                            value: RedactMode.mask,
                            label: Text('Mask'),
                            icon: Icon(Icons.visibility_off_rounded),
                          ),
                          ButtonSegment(
                            value: RedactMode.encrypt,
                            label: Text('AES encrypt'),
                            icon: Icon(Icons.lock_rounded),
                          ),
                        ],
                        selected: {_mode},
                        onSelectionChanged: (s) => _setMode(s.first),
                      ),
                      const SizedBox(height: 10),
                      Container(
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: theme.colorScheme.surfaceContainerHighest.withValues(alpha: 0.6),
                          borderRadius: BorderRadius.circular(12),
                        ),
                        child: SelectableText(
                          _redaction!.text,
                          style: const TextStyle(fontFamily: 'monospace', fontSize: 12, height: 1.35),
                        ),
                      ),
                      const SizedBox(height: 8),
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: [
                          OutlinedButton.icon(
                            onPressed: () => _copy(_redaction!.text, 'Redacted copy'),
                            icon: const Icon(Icons.copy_rounded),
                            label: const Text('Copy redacted text'),
                          ),
                          if (_redaction!.key != null)
                            OutlinedButton.icon(
                              onPressed: () => _copy(Bytes.hex(_redaction!.key!), 'AES key'),
                              icon: const Icon(Icons.key_rounded),
                              label: const Text('Copy AES key'),
                            ),
                        ],
                      ),
                      const SizedBox(height: 8),
                      Text(
                        _mode == RedactMode.mask
                            ? 'Card numbers keep only the first 6 and last 4 digits (PCI DSS 3.4.1); CVVs, track data, '
                                  'keys, tokens and secrets are removed.'
                            : 'Each card number is AES-256-GCM encrypted under a fresh key shown only here. Whoever holds '
                                  'the key can restore the numbers; everyone else sees ciphertext. Other secrets are removed.',
                        style: theme.textTheme.bodySmall?.copyWith(color: theme.colorScheme.onSurfaceVariant),
                      ),
                    ],
                  ],
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _Summary extends StatelessWidget {
  const _Summary({required this.report});

  final ScanReport report;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        for (final s in Severity.values)
          Expanded(
            child: Container(
              margin: EdgeInsets.only(right: s == Severity.low ? 0 : 8),
              padding: const EdgeInsets.symmetric(vertical: 12),
              decoration: BoxDecoration(
                color: severityColor(context, s).withValues(alpha: report.count(s) > 0 ? 0.14 : 0.05),
                borderRadius: BorderRadius.circular(14),
              ),
              child: Column(
                children: [
                  Text(
                    '${report.count(s)}',
                    style: TextStyle(fontSize: 24, fontWeight: FontWeight.w900, color: severityColor(context, s)),
                  ),
                  Text(s.name[0].toUpperCase() + s.name.substring(1), style: const TextStyle(fontSize: 12)),
                ],
              ),
            ),
          ),
      ],
    );
  }
}

class _FindingCard extends StatelessWidget {
  const _FindingCard({required this.finding});

  final Finding finding;

  @override
  Widget build(BuildContext context) {
    final color = severityColor(context, finding.severity);
    final theme = Theme.of(context);
    return Card(
      elevation: 0,
      margin: const EdgeInsets.only(bottom: 10),
      color: theme.colorScheme.surfaceContainerLow,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: color.withValues(alpha: 0.35)),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                  decoration: BoxDecoration(color: color, borderRadius: BorderRadius.circular(20)),
                  child: Text(
                    finding.severity.name.toUpperCase(),
                    style: const TextStyle(color: Colors.white, fontSize: 10.5, fontWeight: FontWeight.w800),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(finding.title, style: const TextStyle(fontWeight: FontWeight.w800)),
                ),
                Text('PCI ${finding.requirement}', style: theme.textTheme.labelSmall?.copyWith(color: color)),
              ],
            ),
            const SizedBox(height: 6),
            Text(finding.preview, style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5)),
            const SizedBox(height: 4),
            Text(finding.detail, style: theme.textTheme.bodySmall),
          ],
        ),
      ),
    );
  }
}
