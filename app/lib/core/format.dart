const _months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/// Epoch milliseconds -> "23 Nov 2026, 18:32" in local time.
String formatTime(int epochMillis) {
  final t = DateTime.fromMillisecondsSinceEpoch(epochMillis);
  String two(int n) => n.toString().padLeft(2, '0');
  return '${t.day} ${_months[t.month - 1]} ${t.year}, ${two(t.hour)}:${two(t.minute)}';
}
