import 'dart:convert';

import '../secure_store.dart';

/// A payment the merchant accepted offline, waiting to be redeemed online.
class QueuedRedemption {
  QueuedRedemption({
    required this.jti,
    required this.token,
    required this.amount,
    required this.currency,
    required this.payer,
    required this.merchant,
    required this.acceptedAt,
    this.status = 'pending',
    this.detail,
  });

  factory QueuedRedemption.fromJson(Map<String, dynamic> j) => QueuedRedemption(
    jti: j['jti'] as String,
    token: j['token'] as String,
    amount: j['amount'] as String,
    currency: j['currency'] as String,
    payer: j['payer'] as String,
    merchant: j['merchant'] as String,
    acceptedAt: j['acceptedAt'] as int,
    status: j['status'] as String? ?? 'pending',
    detail: j['detail'] as String?,
  );

  final String jti;
  final String token;
  final String amount;
  final String currency;
  final String payer;
  final String merchant;
  final int acceptedAt;

  /// pending | redeemed | failed
  String status;
  String? detail;

  Map<String, dynamic> toJson() => {
    'jti': jti,
    'token': token,
    'amount': amount,
    'currency': currency,
    'payer': payer,
    'merchant': merchant,
    'acceptedAt': acceptedAt,
    'status': status,
    'detail': detail,
  };
}

/// Everything Offline Pay keeps on the device, in secure storage:
/// the server's cached public key, the spent list, the merchant's queue and the customer's own codes.
class OfflineStore {
  OfflineStore(this.store, this.userId);

  final KeyValueStore store;
  final String userId;

  static const _jwkKey = 'offline_server_jwk';
  static const _spentKey = 'offline_spent';
  String get _queueKey => 'offline_queue_$userId';
  String get _tokensKey => 'offline_my_tokens_$userId';
  String get _shopKey => 'offline_shop_$userId';

  Future<Map<String, dynamic>?> cachedServerJwk() async {
    final raw = await store.read(_jwkKey);
    return raw == null ? null : Map<String, dynamic>.from(jsonDecode(raw) as Map);
  }

  Future<void> cacheServerJwk(Map<String, dynamic> jwk) => store.write(_jwkKey, jsonEncode(jwk));

  /// Token ids accepted on this device (with their expiry), so the same code cannot be used twice here.
  Future<Set<String>> spent() async {
    final raw = await store.read(_spentKey);
    if (raw == null) return {};
    final map = Map<String, dynamic>.from(jsonDecode(raw) as Map);
    return map.keys.toSet();
  }

  Future<void> markSpent(String jti, DateTime expiresAt) async {
    final raw = await store.read(_spentKey);
    final map = raw == null ? <String, dynamic>{} : Map<String, dynamic>.from(jsonDecode(raw) as Map);
    // Forget entries a week past expiry: the server refuses those anyway.
    final cutoff = DateTime.now().subtract(const Duration(days: 7)).millisecondsSinceEpoch;
    map.removeWhere((_, v) => v is int && v < cutoff);
    map[jti] = expiresAt.millisecondsSinceEpoch;
    await store.write(_spentKey, jsonEncode(map));
  }

  Future<List<QueuedRedemption>> queue() async {
    final raw = await store.read(_queueKey);
    if (raw == null) return [];
    return (jsonDecode(raw) as List)
        .map((e) => QueuedRedemption.fromJson(Map<String, dynamic>.from(e as Map)))
        .toList();
  }

  Future<void> saveQueue(List<QueuedRedemption> items) =>
      store.write(_queueKey, jsonEncode(items.map((e) => e.toJson()).toList()));

  /// The customer's own codes (jti → token), so a QR can be shown again later.
  Future<Map<String, String>> myTokens() async {
    final raw = await store.read(_tokensKey);
    return raw == null ? {} : Map<String, String>.from(jsonDecode(raw) as Map);
  }

  Future<void> saveMyToken(String jti, String token) async {
    final all = await myTokens();
    all[jti] = token;
    await store.write(_tokensKey, jsonEncode(all));
  }

  Future<String?> shopName() => store.read(_shopKey);

  Future<void> saveShopName(String name) => store.write(_shopKey, name);
}
