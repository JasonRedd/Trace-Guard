import 'package:flutter/material.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'api_client.dart';
import 'models.dart';
import 'screens/home_shell.dart';
import 'screens/onboarding_screen.dart';
import 'screens/welcome_screen.dart';
import 'session_store.dart';

void main() {
  runApp(const TraceGuardApp());
}

class TraceGuardApp extends StatelessWidget {
  const TraceGuardApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'TRACEGUARD',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xFF1A2340)),
        useMaterial3: true,
      ),
      home: const AuthGate(),
    );
  }
}

class AuthGate extends StatefulWidget {
  const AuthGate({super.key});

  @override
  State<AuthGate> createState() => _AuthGateState();
}

class _AuthGateState extends State<AuthGate> {
  final _store = SessionStore();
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
    if (token == null) {
      if (mounted) setState(() => _loading = false);
      return;
    }
    final api = ApiClient(token: token, onUnauthorized: _onUnauthorized);
    try {
      final me = await api.me();
      if (!mounted) return;
      final done = await _store.onboardingDone();
      if (!mounted) return;
      setState(() {
        _api = api;
        _me = me;
        _onboardingDone = done;
        _loading = false;
      });
    } catch (_) {
      await _store.clear();
      if (mounted) setState(() => _loading = false);
    }
  }

  void _onUnauthorized() {
    _store.clear();
    if (mounted) {
      setState(() {
        _api = null;
        _me = null;
        _notice = 'Your session ended. Please sign in again.';
      });
    }
  }

  Future<void> _signedIn(ApiClient api, MeInfo me) async {
    await _store.writeToken(api.token!);
    if (!mounted) return;
    final done = await _store.onboardingDone();
    if (!mounted) return;
    setState(() {
      _api = api;
      _me = me;
      _onboardingDone = done;
      _notice = null;
    });
  }

  Future<void> _signOut() async {
    await _store.clear();
    if (mounted) {
      setState(() {
        _api = null;
        _me = null;
        _notice = 'Signed out.';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_loading) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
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
      api: api,
      me: me,
      onSignOut: _signOut,
    );
  }
}
