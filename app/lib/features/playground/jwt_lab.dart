import 'dart:convert';

import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../../core/api_client.dart';
import '../../core/crypto/bytes.dart';
import '../../core/crypto/jwt.dart';
import 'lab_widgets.dart';

/// Paste any JWT to read it; verify it against the server's real public key; ask the server itself.
class JwtLabTab extends StatefulWidget {
  const JwtLabTab({super.key});

  @override
  State<JwtLabTab> createState() => _JwtLabTabState();
}

class _JwtLabTabState extends State<JwtLabTab> {
  final _token = TextEditingController();
  DecodedJwt? _decoded;
  String? _parseError;
  JwtCheck? _local;
  int? _serverStatus;
  bool _busy = false;
  String? _error;

  static const _color = Color(0xFF3949AB);
  static const _pretty = JsonEncoder.withIndent('  ');

  @override
  void dispose() {
    _token.dispose();
    super.dispose();
  }

  void _parse(String text) {
    setState(() {
      _local = null;
      _serverStatus = null;
      _error = null;
      if (text.trim().isEmpty) {
        _decoded = null;
        _parseError = null;
        return;
      }
      try {
        _decoded = DecodedJwt.parse(text);
        _parseError = null;
      } on FormatException catch (e) {
        _decoded = null;
        _parseError = e.message;
      }
    });
  }

  void _useMine() {
    final t = context.read<ApiClient>().accessToken;
    if (t == null) {
      setState(() => _error = 'No access token in memory. Sign in again.');
      return;
    }
    _token.text = t;
    _parse(t);
  }

  Future<void> _verify() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    final api = context.read<ApiClient>();
    try {
      final key = await api.jwtSigningKey();
      final local = StrictJwtVerifier(key, issuer: 'finshield-auth', audience: 'finshield-app').verify(_token.text);
      final status = await api.probeToken(_token.text.trim());
      if (!mounted) return;
      setState(() {
        _local = local;
        _serverStatus = status;
      });
    } on ApiException catch (e) {
      if (mounted) setState(() => _error = e.message);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final d = _decoded;
    return LabPage(
      children: [
        LabCard(
          icon: Icons.token_rounded,
          title: 'JWT inspector',
          subtitle: 'Anyone can read a JWT; only the signature makes it trustworthy',
          color: _color,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                controller: _token,
                minLines: 3,
                maxLines: 6,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5),
                decoration: const InputDecoration(labelText: 'Paste a JWT', alignLabelWithHint: true),
                onChanged: _parse,
              ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  OutlinedButton.icon(
                    onPressed: _useMine,
                    icon: const Icon(Icons.person_rounded),
                    label: const Text('Use my access token'),
                  ),
                  OutlinedButton.icon(
                    onPressed: () {
                      _token.clear();
                      _parse('');
                    },
                    icon: const Icon(Icons.clear_rounded),
                    label: const Text('Clear'),
                  ),
                ],
              ),
              if (_parseError != null) ...[
                const SizedBox(height: 12),
                Verdict(good: false, title: 'Not a valid JWT', detail: _parseError),
              ],
              if (_error != null) ...[
                const SizedBox(height: 12),
                Verdict(good: false, title: 'Could not check', detail: _error),
              ],
            ],
          ),
        ),
        if (d != null) ...[
          LabCard(
            icon: Icons.data_object_rounded,
            title: 'Decoded',
            subtitle: 'Header and payload are only base64url, not encrypted',
            color: _color,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _ExpiryChip(jwt: d),
                const SizedBox(height: 10),
                ValueBox(label: 'Header', value: _pretty.convert(d.header), maxLines: 8),
                ValueBox(label: 'Payload', value: _pretty.convert(d.payload), maxLines: 14),
                ValueBox(
                  label: 'Signature (${d.signature.length} bytes)',
                  value: d.signature.isEmpty ? '(empty: unsigned token)' : Bytes.b64url(d.signature),
                  maxLines: 2,
                ),
              ],
            ),
          ),
          LabCard(
            icon: Icons.fact_check_rounded,
            title: 'Verify',
            subtitle: "With the server's published RS256 key, then by the server itself",
            color: _color,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                FilledButton.icon(
                  onPressed: _busy ? null : _verify,
                  icon: _busy
                      ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                      : const Icon(Icons.shield_rounded),
                  label: const Text('Verify signature'),
                ),
                const SizedBox(height: 12),
                if (_local != null)
                  Verdict(
                    good: _local!.accepted,
                    title: _local!.accepted ? 'Valid on this device' : 'Rejected on this device',
                    detail: _local!.reason,
                  ),
                if (_serverStatus != null)
                  Verdict(
                    good: _serverStatus == 200 ? _local?.accepted == true : _local?.accepted != true,
                    title: 'Server answered HTTP $_serverStatus',
                    detail: _serverStatus == 200
                        ? 'The server accepted this token for /api/auth/me.'
                        : 'The server refused this token (generic 401: it never says which check failed).',
                  ),
              ],
            ),
          ),
        ],
        const LabNote(
          'Try editing one letter in the middle part of your token: the payload still decodes, but the signature '
          'check fails on the device and the server answers 401.',
        ),
      ],
    );
  }
}

class _ExpiryChip extends StatelessWidget {
  const _ExpiryChip({required this.jwt});

  final DecodedJwt jwt;

  @override
  Widget build(BuildContext context) {
    final exp = jwt.expiresAt;
    final String text;
    final Color color;
    if (exp == null) {
      text = 'No expiry (exp) claim';
      color = Theme.of(context).colorScheme.error;
    } else {
      final left = exp.difference(DateTime.now());
      if (left.isNegative) {
        text = 'Expired ${_ago(-left)} ago';
        color = Theme.of(context).colorScheme.error;
      } else {
        text = 'Expires in ${_ago(left)}';
        color = Verdict.green;
      }
    }
    return Align(
      alignment: Alignment.centerLeft,
      child: Chip(
        avatar: Icon(Icons.schedule_rounded, color: color, size: 18),
        label: Text('${jwt.alg ?? '?'} · $text'),
      ),
    );
  }

  static String _ago(Duration d) {
    if (d.inDays > 0) return '${d.inDays} d';
    if (d.inHours > 0) return '${d.inHours} h ${d.inMinutes % 60} min';
    if (d.inMinutes > 0) return '${d.inMinutes} min ${d.inSeconds % 60} s';
    return '${d.inSeconds} s';
  }
}
