import 'dart:isolate';

import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import '../../core/api_client.dart';
import '../../core/crypto/attacks.dart';
import '../../core/crypto/bytes.dart';
import '../../core/crypto/jwt.dart';
import '../../core/crypto/rsa.dart';
import 'lab_widgets.dart';

/// One outcome row of an attack run.
class _Row {
  const _Row(this.label, this.good, this.detail);

  final String label;
  final bool good;
  final String detail;
}

class _Attack {
  const _Attack(this.number, this.icon, this.title, this.idea, this.run);

  final int number;
  final IconData icon;
  final String title;
  final String idea;
  final Future<List<_Row>> Function(_AttackContext ctx) run;
}

/// What attacks need: the API (for the real server), the server's JWT key and a local demo key pair.
class _AttackContext {
  _AttackContext(this.api);

  final ApiClient api;
  RsaKeys? _demo;

  Future<RsaKeys> demoKeys() async {
    final cached = _demo;
    if (cached != null) return cached;
    final keys = await Isolate.run(() => RsaLab.generate(2048));
    return _demo = keys;
  }

  /// Claims from the user's real access token, so forged tokens look like theirs.
  Map<String, dynamic> myClaims() {
    final t = api.accessToken;
    if (t == null) return {'sub': 'unknown', 'email': 'someone@example.com'};
    return Map<String, dynamic>.from(DecodedJwt.parse(t).payload);
  }

  Future<_Row> server(String token) async {
    try {
      final status = await api.probeToken(token);
      return _Row(
        'Real FinShield server',
        status == 401,
        'HTTP $status${status == 401 ? ': rejected' : ': accepted!'}',
      );
    } on ApiException catch (e) {
      return _Row('Real FinShield server', false, e.message);
    }
  }
}

/// Seven real attacks (design doc section 11). Each runs against a naive implementation and against FinShield.
class AttackLabTab extends StatefulWidget {
  const AttackLabTab({super.key});

  @override
  State<AttackLabTab> createState() => _AttackLabTabState();
}

class _AttackLabTabState extends State<AttackLabTab> {
  late final _AttackContext _ctx = _AttackContext(context.read<ApiClient>());
  final Map<int, List<_Row>> _results = {};
  final Set<int> _running = {};

  static const _color = Color(0xFFC62828);

  late final List<_Attack> _attacks = [
    _Attack(
      1,
      Icons.repeat_rounded,
      'IV reuse in AES-GCM',
      'Two messages encrypted with the same key and IV. The attacker knows the first message.',
      (ctx) async {
        const known = 'Transfer 100 INR to Ada Lovelace';
        const secret = 'Card PIN 7391, keep it private!!';
        final bad = Attacks.gcmIvReuse(known: known, secret: secret, reuseIv: true);
        final good = Attacks.gcmIvReuse(known: known, secret: secret, reuseIv: false);
        return [
          _Row('Naive: same IV twice', false, 'Recovered the second message: "${bad.recoveredText}"'),
          _Row('FinShield: new random IV', true, 'Same trick gives garbage: "${good.recoveredText}"'),
        ];
      },
    ),
    _Attack(
      2,
      Icons.view_week_rounded,
      'Fixed IV in AES-CBC',
      'Two payments that start with the same words, encrypted with the same key.',
      (ctx) async {
        const a = 'Pay Ada 100 INR on Monday', b = 'Pay Ada 100 INR on Friday';
        final bad = Attacks.cbcFixedIv(first: a, second: b, reuseIv: true);
        final good = Attacks.cbcFixedIv(first: a, second: b, reuseIv: false);
        return [
          _Row(
            'Naive: fixed IV',
            !bad.leaksEquality,
            'First blocks identical: ${Bytes.hex(bad.firstBlock1, max: 8)} = ${Bytes.hex(bad.firstBlock2, max: 8)}. '
                'An observer learns both start the same.',
          ),
          _Row(
            'FinShield: random IV',
            !good.leaksEquality,
            'First blocks differ: ${Bytes.hex(good.firstBlock1, max: 8)} ≠ ${Bytes.hex(good.firstBlock2, max: 8)}',
          ),
        ];
      },
    ),
    _Attack(
      3,
      Icons.no_encryption_gmailerrorred_rounded,
      'JWT "alg": "none"',
      'Forge an unsigned token with your own user id and "role": "admin".',
      (ctx) async {
        final serverKey = await ctx.api.jwtSigningKey();
        final forged = JwtTools.unsigned({...ctx.myClaims(), 'role': 'admin'});
        final naive = NaiveJwtVerifier(serverKey).verify(forged);
        final strict = StrictJwtVerifier(serverKey).verify(forged);
        return [
          _Row('Naive verifier', !naive.accepted, naive.reason),
          _Row('FinShield verifier', !strict.accepted, strict.reason),
          await ctx.server(forged),
        ];
      },
    ),
    _Attack(
      4,
      Icons.swap_horizontal_circle_rounded,
      'Algorithm confusion (RS256 → HS256)',
      "Sign an HS256 token using the server's PUBLIC key as the HMAC secret.",
      (ctx) async {
        final serverKey = await ctx.api.jwtSigningKey();
        final forged = JwtTools.hs256(Bytes.utf8Bytes(RsaLab.toPem(serverKey)), {...ctx.myClaims(), 'role': 'admin'});
        final naive = NaiveJwtVerifier(serverKey).verify(forged);
        final strict = StrictJwtVerifier(serverKey).verify(forged);
        return [
          _Row('Naive verifier', !naive.accepted, naive.reason),
          _Row('FinShield verifier', !strict.accepted, strict.reason),
          await ctx.server(forged),
        ];
      },
    ),
    _Attack(
      5,
      Icons.edit_note_rounded,
      'Payload tampering',
      'Change "amount": 100 to 100000 in a signed token, keeping the old signature.',
      (ctx) async {
        final keys = await ctx.demoKeys();
        final exp = JwtTools.nowSeconds() + 600;
        final real = JwtTools.rs256(keys.privateKey, {'sub': 'u1', 'amount': 100, 'exp': exp});
        final edited = JwtTools.withPayload(real, {'sub': 'u1', 'amount': 100000, 'exp': exp});
        final readOnly = DecodedJwt.parse(edited).payload['amount'];
        final strict = StrictJwtVerifier(keys.publicKey).verify(edited);
        final rows = [
          _Row('Naive: decodes without verifying', false, 'Reads amount = $readOnly and pays it'),
          _Row('FinShield verifier', !strict.accepted, strict.reason),
        ];
        final mine = ctx.api.accessToken;
        if (mine != null) {
          rows.add(await ctx.server(JwtTools.withPayload(mine, {...ctx.myClaims(), 'email': 'admin@finshield.dev'})));
        }
        return rows;
      },
    ),
    _Attack(
      6,
      Icons.history_toggle_off_rounded,
      'Expired token reuse',
      'Replay a correctly signed token that expired an hour ago.',
      (ctx) async {
        final keys = await ctx.demoKeys();
        final old = JwtTools.rs256(keys.privateKey, {'sub': 'u1', 'exp': JwtTools.nowSeconds() - 3600});
        final naive = NaiveJwtVerifier(keys.publicKey).verify(old);
        final strict = StrictJwtVerifier(keys.publicKey).verify(old);
        return [
          _Row('Naive verifier (ignores exp)', !naive.accepted, naive.reason),
          _Row('FinShield verifier', !strict.accepted, '${strict.reason} (30 s clock skew allowed)'),
        ];
      },
    ),
    _Attack(
      7,
      Icons.password_rounded,
      'Weak HMAC secret',
      'An HS256 token signed with "secret123". Try a word list of common secrets.',
      (ctx) async {
        final token = JwtTools.hs256(Bytes.utf8Bytes('secret123'), {'sub': 'u1', 'role': 'user'});
        final r = Attacks.crackHs256(token, Attacks.wordlist);
        return [
          _Row(
            'Naive: HS256 with a weak secret',
            r.secret == null,
            r.secret == null
                ? 'Not cracked'
                : 'Cracked "${r.secret}" after ${r.tries} guesses in ${r.elapsed.inMicroseconds / 1000} ms. '
                      'The attacker can now sign any token.',
          ),
          const _Row(
            'FinShield: RS256',
            true,
            'No shared secret exists to guess: tokens are signed with a 2048-bit RSA private key that never leaves the server.',
          ),
        ];
      },
    ),
  ];

  Future<void> _run(_Attack a) async {
    setState(() => _running.add(a.number));
    try {
      final rows = await a.run(_ctx);
      if (mounted) setState(() => _results[a.number] = rows);
    } catch (e) {
      if (mounted) setState(() => _results[a.number] = [_Row('Could not run', false, '$e')]);
    } finally {
      if (mounted) setState(() => _running.remove(a.number));
    }
  }

  Future<void> _runAll() async {
    for (final a in _attacks) {
      await _run(a);
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final blocked = _results.values.where((rows) => rows.isNotEmpty && rows.skip(1).every((r) => r.good)).length;
    return LabPage(
      children: [
        Container(
          padding: const EdgeInsets.all(18),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(18),
            gradient: const LinearGradient(colors: [Color(0xFF4A148C), Color(0xFFC62828)]),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'Attack lab',
                style: TextStyle(color: Colors.white, fontSize: 22, fontWeight: FontWeight.w800),
              ),
              const SizedBox(height: 4),
              Text(
                'Real attacks, run on this phone and against the real server. A naive implementation falls for each one; FinShield blocks it.',
                style: TextStyle(color: Colors.white.withValues(alpha: 0.85)),
              ),
              const SizedBox(height: 14),
              Row(
                children: [
                  FilledButton.icon(
                    style: FilledButton.styleFrom(
                      backgroundColor: Colors.white,
                      foregroundColor: const Color(0xFFC62828),
                    ),
                    onPressed: _running.isNotEmpty ? null : _runAll,
                    icon: const Icon(Icons.play_arrow_rounded),
                    label: const Text('Run all 7'),
                  ),
                  const SizedBox(width: 12),
                  if (_results.isNotEmpty)
                    Flexible(
                      child: Text(
                        '$blocked / ${_results.length} blocked by FinShield',
                        style: const TextStyle(color: Colors.white, fontWeight: FontWeight.w700),
                      ),
                    ),
                ],
              ),
            ],
          ),
        ),
        for (final a in _attacks)
          LabCard(
            icon: a.icon,
            title: '${a.number}. ${a.title}',
            subtitle: a.idea,
            color: _color,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                for (final r in _results[a.number] ?? const <_Row>[])
                  Verdict(good: r.good, title: r.label, detail: r.detail),
                Align(
                  alignment: Alignment.centerLeft,
                  child: FilledButton.tonalIcon(
                    onPressed: _running.contains(a.number) ? null : () => _run(a),
                    icon: _running.contains(a.number)
                        ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                        : Icon(_results.containsKey(a.number) ? Icons.replay_rounded : Icons.play_arrow_rounded),
                    label: Text(_results.containsKey(a.number) ? 'Run again' : 'Run attack'),
                  ),
                ),
              ],
            ),
          ),
        Text(
          'Red = the attack worked against the naive version. Green = blocked. Forged tokens are also sent to '
          '/api/auth/me on your server; it answers 401 to every one.',
          style: theme.textTheme.bodySmall?.copyWith(color: theme.colorScheme.onSurfaceVariant),
        ),
      ],
    );
  }
}
