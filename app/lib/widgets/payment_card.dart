import 'package:material_ui/material_ui.dart';

import '../core/pci/card_utils.dart';

/// Gradient colours per brand, used by the card face and small brand chips.
List<Color> brandGradient(CardBrand brand) => switch (brand) {
  CardBrand.visa => const [Color(0xFF1A237E), Color(0xFF3949AB), Color(0xFF00ACC1)],
  CardBrand.mastercard => const [Color(0xFF212121), Color(0xFF4E342E), Color(0xFFFF6F00)],
  CardBrand.amex => const [Color(0xFF004D40), Color(0xFF00796B), Color(0xFF4DB6AC)],
  CardBrand.rupay => const [Color(0xFF0D47A1), Color(0xFF1565C0), Color(0xFFF57C00)],
  CardBrand.discover => const [Color(0xFF3E2723), Color(0xFFBF360C), Color(0xFFFFA000)],
  CardBrand.jcb => const [Color(0xFF1B5E20), Color(0xFF283593), Color(0xFFC62828)],
  CardBrand.diners => const [Color(0xFF263238), Color(0xFF455A64), Color(0xFF90A4AE)],
  CardBrand.card => const [Color(0xFF311B92), Color(0xFF5E35B1), Color(0xFFEC407A)],
};

/// A credit-card shaped face: brand gradient, chip, masked number, holder and expiry.
/// Shows only what PCI DSS allows (first 6 / last 4 at most); it never receives a full number
/// except as the user's own typing on the add-card screen.
class PaymentCardView extends StatelessWidget {
  const PaymentCardView({
    super.key,
    required this.brand,
    required this.number,
    required this.holder,
    required this.expiry,
    this.showBack = false,
    this.cvvLength = 0,
    this.dimmed = false,
    this.badge,
  });

  final CardBrand brand;
  final String number;
  final String holder;
  final String expiry;
  final bool showBack;
  final int cvvLength;
  final bool dimmed;
  final String? badge;

  @override
  Widget build(BuildContext context) {
    return AspectRatio(
      aspectRatio: 1.586, // ISO/IEC 7810 ID-1
      child: AnimatedSwitcher(
        duration: const Duration(milliseconds: 350),
        transitionBuilder: (child, anim) => FadeTransition(
          opacity: anim,
          child: ScaleTransition(scale: Tween(begin: 0.96, end: 1.0).animate(anim), child: child),
        ),
        child: showBack ? _back(context) : _front(context),
      ),
    );
  }

  BoxDecoration _decoration() => BoxDecoration(
    borderRadius: BorderRadius.circular(20),
    gradient: LinearGradient(
      begin: Alignment.topLeft,
      end: Alignment.bottomRight,
      colors: dimmed
          ? brandGradient(brand).map((c) => Color.lerp(c, Colors.grey, 0.7)!).toList()
          : brandGradient(brand),
    ),
    boxShadow: [
      BoxShadow(color: brandGradient(brand)[1].withValues(alpha: 0.35), blurRadius: 18, offset: const Offset(0, 10)),
    ],
  );

  Widget _front(BuildContext context) {
    const white = Colors.white;
    final mono = Theme.of(context).textTheme.titleLarge?.copyWith(
      color: white,
      letterSpacing: 2,
      fontWeight: FontWeight.w600,
      fontFeatures: const [FontFeature.tabularFigures()],
    );
    final label = TextStyle(color: white.withValues(alpha: 0.7), fontSize: 10, letterSpacing: 1.2);
    final value = const TextStyle(color: white, fontSize: 14, fontWeight: FontWeight.w600, letterSpacing: 1);
    return Container(
      key: const ValueKey('front'),
      decoration: _decoration(),
      child: Stack(
        children: [
          // Soft decorative circles.
          Positioned(right: -40, top: -50, child: _circle(170, 0.10)),
          Positioned(left: -30, bottom: -70, child: _circle(160, 0.07)),
          Padding(
            padding: const EdgeInsets.fromLTRB(22, 18, 22, 18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    const Icon(Icons.shield_rounded, color: white, size: 20),
                    const SizedBox(width: 6),
                    const Text(
                      'FinShield',
                      style: TextStyle(color: white, fontWeight: FontWeight.w700),
                    ),
                    const Spacer(),
                    if (badge != null)
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                        decoration: BoxDecoration(
                          color: white.withValues(alpha: 0.2),
                          borderRadius: BorderRadius.circular(20),
                        ),
                        child: Text(
                          badge!,
                          style: const TextStyle(color: white, fontSize: 11, fontWeight: FontWeight.w600),
                        ),
                      ),
                  ],
                ),
                const Spacer(),
                Row(
                  children: [
                    _chip(),
                    const SizedBox(width: 10),
                    Icon(Icons.contactless_outlined, color: white.withValues(alpha: 0.85), size: 24),
                  ],
                ),
                const SizedBox(height: 12),
                FittedBox(
                  fit: BoxFit.scaleDown,
                  alignment: Alignment.centerLeft,
                  child: Text(number.isEmpty ? '•••• •••• •••• ••••' : number, style: mono),
                ),
                const Spacer(),
                Row(
                  crossAxisAlignment: CrossAxisAlignment.end,
                  children: [
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('CARD HOLDER', style: label),
                          const SizedBox(height: 2),
                          Text(
                            holder.isEmpty ? 'YOUR NAME' : holder.toUpperCase(),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: value,
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 12),
                    Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text('EXPIRES', style: label),
                        const SizedBox(height: 2),
                        Text(expiry.isEmpty ? 'MM/YY' : expiry, style: value),
                      ],
                    ),
                    const SizedBox(width: 14),
                    _BrandLogo(brand: brand),
                  ],
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _back(BuildContext context) {
    return Container(
      key: const ValueKey('back'),
      decoration: _decoration(),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          const SizedBox(height: 26),
          Container(height: 42, color: Colors.black.withValues(alpha: 0.75)),
          const SizedBox(height: 18),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 22),
            child: Row(
              children: [
                Expanded(
                  child: Container(
                    height: 38,
                    decoration: BoxDecoration(
                      color: Colors.white.withValues(alpha: 0.85),
                      borderRadius: BorderRadius.circular(6),
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Container(
                  height: 38,
                  width: 70,
                  alignment: Alignment.center,
                  decoration: BoxDecoration(color: Colors.white, borderRadius: BorderRadius.circular(6)),
                  child: Text(
                    '•' * (cvvLength == 0 ? 3 : cvvLength),
                    style: const TextStyle(fontSize: 20, letterSpacing: 3, color: Colors.black87),
                  ),
                ),
              ],
            ),
          ),
          const Spacer(),
          Padding(
            padding: const EdgeInsets.fromLTRB(22, 0, 22, 18),
            child: Row(
              children: [
                Icon(Icons.lock_outline, size: 14, color: Colors.white.withValues(alpha: 0.85)),
                const SizedBox(width: 6),
                Expanded(
                  child: Text(
                    'Security code is checked once and never stored',
                    style: TextStyle(color: Colors.white.withValues(alpha: 0.85), fontSize: 11),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  static Widget _circle(double size, double alpha) => Container(
    width: size,
    height: size,
    decoration: BoxDecoration(
      shape: BoxShape.circle,
      color: Colors.white.withValues(alpha: alpha),
    ),
  );

  static Widget _chip() => Container(
    width: 40,
    height: 30,
    decoration: BoxDecoration(
      borderRadius: BorderRadius.circular(6),
      gradient: const LinearGradient(colors: [Color(0xFFFFE082), Color(0xFFFFB300)]),
    ),
    child: CustomPaint(painter: _ChipLines()),
  );
}

class _ChipLines extends CustomPainter {
  @override
  void paint(Canvas canvas, Size size) {
    final p = Paint()
      ..color = const Color(0x55000000)
      ..strokeWidth = 1;
    canvas.drawLine(Offset(0, size.height / 2), Offset(size.width, size.height / 2), p);
    canvas.drawLine(Offset(size.width / 3, 0), Offset(size.width / 3, size.height), p);
    canvas.drawLine(Offset(size.width * 2 / 3, 0), Offset(size.width * 2 / 3, size.height), p);
  }

  @override
  bool shouldRepaint(covariant CustomPainter oldDelegate) => false;
}

/// A simple drawn brand mark (no trademark artwork).
class _BrandLogo extends StatelessWidget {
  const _BrandLogo({required this.brand});

  final CardBrand brand;

  @override
  Widget build(BuildContext context) {
    if (brand == CardBrand.mastercard) {
      return SizedBox(
        width: 44,
        height: 28,
        child: Stack(
          children: [
            Positioned(left: 0, child: _dot(const Color(0xFFEB001B))),
            Positioned(right: 0, child: _dot(const Color(0xFFF79E1B).withValues(alpha: 0.9))),
          ],
        ),
      );
    }
    final text = switch (brand) {
      CardBrand.visa => 'VISA',
      CardBrand.amex => 'AMEX',
      CardBrand.rupay => 'RuPay',
      CardBrand.discover => 'DISCOVER',
      CardBrand.jcb => 'JCB',
      CardBrand.diners => 'DINERS',
      _ => '',
    };
    if (text.isEmpty) return const Icon(Icons.credit_card, color: Colors.white);
    return Text(
      text,
      style: const TextStyle(
        color: Colors.white,
        fontSize: 18,
        fontWeight: FontWeight.w900,
        fontStyle: FontStyle.italic,
        letterSpacing: 0.5,
      ),
    );
  }

  static Widget _dot(Color c) => Container(
    width: 28,
    height: 28,
    decoration: BoxDecoration(shape: BoxShape.circle, color: c),
  );
}
