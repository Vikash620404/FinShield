import 'package:material_ui/material_ui.dart';
import 'package:provider/provider.dart';

import 'core/api_client.dart';
import 'core/app_config.dart';
import 'core/net/http_client_factory.dart';
import 'core/secure_store.dart';
import 'core/session.dart';
import 'features/auth/login_screen.dart';
import 'features/auth/unlock_screen.dart';
import 'features/home/home_screen.dart';

final _navigatorKey = GlobalKey<NavigatorState>();

/// Kept for the life of the app: tells the session when the app goes to / returns from the background.
// ignore: unused_element
AppLifecycleListener? _lifecycle;

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();

  final store = SecureStore();
  final config = AppConfig(store);
  await config.load();
  final api = ApiClient(config: config, store: store, httpClient: createHttpClient(config));
  final session = Session(api: api, store: store)
    // Signed out (idle timeout, revoked session, ...): drop any pushed screens.
    ..onSignedOut = () => _navigatorKey.currentState?.popUntil((route) => route.isFirst);

  runApp(
    MultiProvider(
      providers: [
        ChangeNotifierProvider.value(value: config),
        Provider<KeyValueStore>.value(value: store),
        Provider.value(value: api),
        ChangeNotifierProvider.value(value: session),
      ],
      child: const FinShieldApp(),
    ),
  );

  _lifecycle = AppLifecycleListener(onPause: session.appPaused, onResume: session.appResumed);
  session.start();
}

class FinShieldApp extends StatelessWidget {
  const FinShieldApp({super.key});

  @override
  Widget build(BuildContext context) {
    // Any tap anywhere restarts the 15-minute idle timer.
    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: (_) => context.read<Session>().userActivity(),
      child: MaterialApp(
        title: 'FinShield',
        navigatorKey: _navigatorKey,
        debugShowCheckedModeBanner: false,
        theme: _theme(Brightness.light),
        darkTheme: _theme(Brightness.dark),
        home: const AuthGate(),
        // The lock screen covers everything, including pushed screens, which are kept underneath.
        builder: (context, child) => Stack(
          children: [
            child ?? const SizedBox.shrink(),
            if (context.select<Session, bool>((s) => s.locked)) const UnlockScreen(),
          ],
        ),
      ),
    );
  }
}

/// Shows the right screen for the current sign-in state.
class AuthGate extends StatelessWidget {
  const AuthGate({super.key});

  @override
  Widget build(BuildContext context) {
    final status = context.select<Session, AuthStatus>((s) => s.status);
    return switch (status) {
      AuthStatus.starting => const _Splash(),
      AuthStatus.signedOut => const LoginScreen(),
      AuthStatus.signedIn => const HomeScreen(),
    };
  }
}

class _Splash extends StatelessWidget {
  const _Splash();

  @override
  Widget build(BuildContext context) {
    return const Scaffold(body: Center(child: CircularProgressIndicator()));
  }
}

ThemeData _theme(Brightness brightness) {
  final scheme = ColorScheme.fromSeed(seedColor: const Color(0xFF3949AB), brightness: brightness);
  return ThemeData(
    colorScheme: scheme,
    useMaterial3: true,
    appBarTheme: AppBarTheme(
      centerTitle: false,
      backgroundColor: scheme.surface,
      surfaceTintColor: Colors.transparent,
      titleTextStyle: TextStyle(color: scheme.onSurface, fontSize: 20, fontWeight: FontWeight.w800),
    ),
    snackBarTheme: SnackBarThemeData(shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12))),
    floatingActionButtonTheme: FloatingActionButtonThemeData(
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(18)),
    ),
    inputDecorationTheme: InputDecorationTheme(
      border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
      filled: true,
      fillColor: scheme.surfaceContainerHighest.withValues(alpha: 0.35),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        minimumSize: const Size(64, 52),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
        textStyle: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
      ),
    ),
  );
}
