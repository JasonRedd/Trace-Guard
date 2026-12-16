/// TRACEGUARD Flutter client.
///
/// The app opens on a welcome screen. After sign-in (login, register or an
/// invite code) the session token is kept in secure storage and the five
/// data tabs open: anomalies, approvals, footprints, attack paths and the
/// incident report. Admins and owners also get a Team screen from the account
/// menu. Nothing runs by itself, and the executor is simulated.
library;

import 'package:flutter/material.dart';

import 'api_client.dart';
import 'models.dart';
import 'screens/home_shell.dart';
import 'screens/onboarding_screen.dart';
import 'screens/welcome_screen.dart';
import 'session_store.dart';

void main() {
  runApp(const TraceguardApp());
}

class TraceguardApp extends StatelessWidget {
  const TraceguardApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'TRACEGUARD',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        useMaterial3: true,
        colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xFF3355CC)),
        scaffoldBackgroundColor: const Color(0xFFF6F7FB),
      ),
      home: const AuthGate(),
    );
  }
}

/// Decides between the welcome/login flow and the signed-in app.
class AuthGate extends StatefulWidget {
  const AuthGate({super.key});

  @override
  State<AuthGate> createState() => _AuthGateState();
}

class _AuthGateState extends State<AuthGate> {
  final SessionStore _store = SessionStore();
  ApiClient? _api;
  MeInfo? _me;
  bool _loading = true;
  bool _onboardingDone = true;
  String? _notice;

  @override
  void initState() {
    super.initState();
    _restore();
  }

  Future<void> _restore() async {
    final token = await _store.readToken();
    if (token == null || token.isEmpty) {
      if (mounted) setState(() => _loading = false);
      return;
    }
    final api = ApiClient(token: token, onUnauthorized: _sessionEnded);
    try {
      final me = await api.me();
      if (!mounted) return;
      final needed = await _onboardingNeeded(api);
      if (!mounted) return;
      setState(() {
        _api = api;
        _me = me;
        _onboardingDone = !needed;
        _loading = false;
      });
    } catch (_) {
      // The stored token is no longer valid (expired, revoked or logged out).
      await _store.clear();
      if (mounted) setState(() => _loading = false);
    }
  }

  void _sessionEnded() {
    if (!mounted) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _signedOut('Your session ended. Sign in again.');
    });
  }

  Future<void> _signedIn(AuthSession session) async {
    await _store.writeToken(session.token);
    final api = ApiClient(token: session.token, onUnauthorized: _sessionEnded);
    MeInfo me;
    try {
      me = await api.me();
    } catch (_) {
      me = MeInfo(
        user: session.user,
        organisation: session.organisation,
        permissions: const [],
      );
    }
    if (!mounted) return;
    final needed = await _onboardingNeeded(api);
    if (!mounted) return;
    setState(() {
      _api = api;
      _me = me;
      _onboardingDone = !needed;
      _notice = null;
    });
  }

  /// Onboarding is only for a user who has not finished it and whose
  /// organisation has no data yet.
  Future<bool> _onboardingNeeded(ApiClient api) async {
    final done = await _store.onboardingDone();
    if (done) return false;
    final hasData = await api.organisationHasData();
    if (hasData) {
      await _store.setOnboardingDone();
      return false;
    }
    return true;
  }

  Future<void> _signOut() async {
    try {
      await _api?.logout();
    } catch (_) {
      // Even if the server call fails, clear the local session.
    }
    await _signedOut(null);
  }

  Future<void> _signedOut(String? notice) async {
    await _store.clear();
    if (!mounted) return;
    setState(() {
      _api = null;
      _me = null;
      _notice = notice;
    });
  }

  @override
  Widget build(BuildContext context) {
    if (_loading) {
      return const Scaffold(
        body: Center(child: CircularProgressIndicator()),
      );
    }
    final api = _api;
    final me = _me;
    if (api == null || me == null) {
      return WelcomeScreen(onSignedIn: _signedIn, notice: _notice);
    }
    if (!_onboardingDone) {
      return OnboardingScreen(
        api: api,
        me: me,
        onDone: () async {
          await _store.setOnboardingDone();
          if (!mounted) return;
          setState(() => _onboardingDone = true);
        },
      );
    }
    return HomeShell(
      key: ValueKey(me.user.id),
      api: api,
      me: me,
      onSignOut: _signOut,
    );
  }
}
