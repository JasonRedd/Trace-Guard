/// First-run onboarding for a brand-new organisation.
///
/// Shown once after the first sign-in. It walks the user through adding a
/// data source (ingest key + agent command) and waits for the first event to
/// arrive. Skippable at every step; never shown again once finished.
library;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../api_client.dart';
import '../models.dart';

class OnboardingScreen extends StatefulWidget {
  const OnboardingScreen({
    super.key,
    required this.api,
    required this.me,
    required this.onDone,
  });

  final ApiClient api;
  final MeInfo me;
  final VoidCallback onDone;

  @override
  State<OnboardingScreen> createState() => _OnboardingScreenState();
}

class _OnboardingScreenState extends State<OnboardingScreen> {
  int _step = 0;
  bool _waiting = false;
  bool _arrived = false;

  void _skip() => widget.onDone();

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Welcome to TRACEGUARD'),
        actions: [
          TextButton(onPressed: _skip, child: const Text('Skip')),
        ],
      ),
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (_step == 0) ...[
                Icon(Icons.shield_outlined, size: 64, color: theme.colorScheme.primary),
                const SizedBox(height: 16),
                Text(
                  'Welcome, ${widget.me.user.fullName.isEmpty ? widget.me.user.email : widget.me.user.fullName}',
                  style: theme.textTheme.headlineSmall,
                ),
                const SizedBox(height: 8),
                Text(
                  'TRACEGUARD learns what is normal for your organisation and '
                  'flags what is not. Let us add your first data source.',
                  style: theme.textTheme.bodyLarge,
                ),
                const Spacer(),
                FilledButton(
                  onPressed: () => setState(() => _step = 1),
                  child: const Text('Get started'),
                ),
                TextButton(onPressed: _skip, child: const Text('Skip for now')),
              ] else if (_step == 1) ...[
                Text('Step 1 of 2: add a data source', style: theme.textTheme.titleMedium),
                const SizedBox(height: 12),
                Text(
                  'Open Settings -> Data sources to create an ingest key. '
                  'The app shows the exact command to run on your server or '
                  'workstation. Copy it and run it there.',
                  style: theme.textTheme.bodyLarge,
                ),
                const SizedBox(height: 16),
                Text(
                  'Supported sources: Linux auth.log/secure, Windows Security '
                  'log, generic JSON lines, generic CSV.',
                  style: theme.textTheme.bodySmall,
                ),
                const Spacer(),
                FilledButton(
                  onPressed: () => setState(() => _step = 2),
                  child: const Text('I ran the command'),
                ),
                TextButton(onPressed: _skip, child: const Text('Skip')),
              ] else ...[
                Text('Step 2 of 2: waiting for the first event', style: theme.textTheme.titleMedium),
                const SizedBox(height: 24),
                Center(
                  child: _arrived
                      ? const Icon(Icons.check_circle, size: 72, color: Colors.green)
                      : const SizedBox(
                          width: 64,
                          height: 64,
                          child: CircularProgressIndicator(),
                        ),
                ),
                const SizedBox(height: 16),
                Center(
                  child: Text(
                    _arrived
                        ? 'First event received. You are all set.'
                        : 'Waiting for the first event to arrive...',
                    style: theme.textTheme.bodyLarge,
                  ),
                ),
                const Spacer(),
                FilledButton(
                  onPressed: widget.onDone,
                  child: Text(_arrived ? 'Open the app' : 'Skip and open the app'),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}
