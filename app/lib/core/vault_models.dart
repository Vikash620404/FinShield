import 'pci/card_utils.dart';

/// A card as the app sees it: a token plus masked details. The full number never comes back.
class VaultCard {
  VaultCard({
    required this.id,
    required this.brand,
    required this.last4,
    required this.masked,
    required this.holder,
    required this.expMonth,
    required this.expYear,
    required this.expired,
    required this.createdAt,
  });

  factory VaultCard.fromJson(Map<String, dynamic> j) => VaultCard(
    id: j['id'] as String,
    brand: CardBrand.fromName(j['brand'] as String?),
    last4: j['last4'] as String,
    masked: j['masked'] as String,
    holder: j['holder'] as String? ?? '',
    expMonth: j['expMonth'] as int,
    expYear: j['expYear'] as int,
    expired: j['expired'] as bool? ?? false,
    createdAt: j['createdAt'] as int? ?? 0,
  );

  final String id;
  final CardBrand brand;
  final String last4;
  final String masked;
  final String holder;
  final int expMonth;
  final int expYear;
  final bool expired;
  final int createdAt;

  String get expiry => '${expMonth.toString().padLeft(2, '0')}/${(expYear % 100).toString().padLeft(2, '0')}';
}

class Charge {
  Charge({
    required this.id,
    required this.amount,
    required this.currency,
    required this.status,
    required this.createdAt,
    this.authCode,
    this.reason,
  });

  factory Charge.fromJson(Map<String, dynamic> j) => Charge(
    id: j['id'] as String,
    amount: j['amount'] as String,
    currency: j['currency'] as String,
    status: j['status'] as String,
    authCode: j['authCode'] as String?,
    reason: j['reason'] as String?,
    createdAt: j['createdAt'] as int,
  );

  final String id;
  final String amount;
  final String currency;
  final String status;
  final String? authCode;
  final String? reason;
  final int createdAt;

  bool get approved => status == 'approved';

  static const symbols = {'INR': '₹', 'USD': r'$', 'EUR': '€', 'GBP': '£'};

  String get display => '${symbols[currency] ?? '$currency '}$amount';
}
