/// Welcome screen: the first screen when nobody is signed in.
///
/// Sign in, create an account, or enter a one-time invite code.
library;

import 'package:flutter/material.dart';

import '../models.dart';
import 'accept_invite_screen.dart';
import 'login_screen.dart';
import 'register_screen.dart';

class WelcomeScreen extends StatelessWidget {
  const WelcomeScreen({super.key, required this.onSignedIn, this.notice});

  /// Called with a new session after login, register or invite acceptance.
  final ValueChanged<AuthSession> onSignedIn;

  /// Optional message, for example when a session ended.
  final String? notice;

  void _open(BuildContext context, Widget screen) {
    Navigator.of(context).push(MaterialPageRoute(builder: (_) => screen));
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 420),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Icon(Icons.shield_outlined, size: 72, color: theme.colorScheme.primary),
                  const SizedBox(height: 16),
                  Text(
                    'TRACEGUARD',
                    textAlign: TextAlign.center,
                    style: theme.textTheme.headlineMedium?.copyWith(
                      fontWeight: FontWeight.bold,
                      letterSpacing: 2,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    'Security operations for your organisation.\n'
                    'See what changed, decide what to do, and keep a record of it.',
                    textAlign: TextAlign.center,
                    style: theme.textTheme.bodyMedium?.copyWith(color: Colors.black54),
                  ),
                  if (notice != null) ...[
                    const SizedBox(height: 20),
                    Container(
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: Colors.orange.shade50,
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(color: Colors.orange.shade200),
                      ),
                      child: Text(notice!, textAlign: TextAlign.center),
                    ),
                  ],
                  const SizedBox(height: 32),
                  FilledButton(
                    onPressed: () => _open(
                      context,
                      LoginScreen(onSignedIn: onSignedIn),
                    ),
                    child: const Padding(
                      padding: EdgeInsets.symmetric(vertical: 12),
                      child: Text('Sign in'),
                    ),
                  ),
                  const SizedBox(height: 12),
                  OutlinedButton(
                    onPressed: () => _open(
                      context,
                      RegisterScreen(onSignedIn: onSignedIn),
                    ),
                    child: const Padding(
                      padding: EdgeInsets.symmetric(vertical: 12),
                      child: Text('Create an organisation'),
                    ),
                  ),
                  const SizedBox(height: 8),
                  TextButton(
                    onPressed: () => _open(
                      context,
                      AcceptInviteScreen(onSignedIn: onSignedIn),
                    ),
                    child: const Text('I have an invite code'),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
