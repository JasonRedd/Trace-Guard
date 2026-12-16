/// First-run onboarding for a brand-new organisation.
///
/// Shown once after the first sign-in. It walks the user through adding a
/// data source (ingest key + agent command) and waits for the first event to
/// arrive. Skippable at every step; never shown once finished or when the
/// organisation already has data.
library;

import 'dart:async';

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
  static const _pollEvery = Duration(seconds: 5);
  static const _waitLimit = Duration(minutes: 3);

  int _step = 0;
  final _name = TextEditingController(text: 'First data source');
  CreatedIngestKey? _created;
  bool _creating = false;
  String? _error;
  bool _waiting = false;
  bool _arrived = false;
  int _eventCount = 0;
  Timer? _timer;
  DateTime? _deadline;

  bool get _canCreateKey => widget.me.can('manage_ingest_keys');

  @override
  void dispose() {
    _timer?.cancel();
    _name.dispose();
    super.dispose();
  }

  void _skip() {
    _timer?.cancel();
    widget.onDone();
  }

  String _agentCommand() {
    final secret = _created?.apiKey ?? '<PASTE_YOUR_KEY_HERE>';
    return 'git clone https://github.com/JasonRedd/Trace-Guard.git\n'
        'cd Trace-Guard/agent\n'
        'cp config.example.json agent.json\n'
        '# Open agent.json in a text editor. Set these two lines:\n'
        '#   "api_base_url": "${widget.api.baseUrl}"\n'
        '#   "api_key": "$secret"\n'
        '# Keep only the source for this machine (linux_auth for Linux).\n'
        'python3 run_agent.py --config agent.json';
  }

  Future<void> _copyCommand() async {
    await Clipboard.setData(ClipboardData(text: _agentCommand()));
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      const SnackBar(content: Text('Agent command copied.')),
    );
  }

  Future<void> _createKey() async {
    final name = _name.text.trim();
    if (name.isEmpty) {
      setState(() => _error = 'Give the data source a name.');
      return;
    }
    setState(() {
      _creating = true;
      _error = null;
    });
    try {
      final created = await widget.api.createIngestKey(name);
      if (!mounted) return;
      setState(() => _created = created);
    } catch (e) {
      if (!mounted) return;
      setState(() => _error = e is ApiException ? e.message : '$e');
    } finally {
      if (mounted) setState(() => _creating = false);
    }
  }

  void _startWaiting() {
    setState(() {
      _step = 2;
      _waiting = true;
      _deadline = DateTime.now().add(_waitLimit);
    });
    _pollOnce();
    _timer?.cancel();
    _timer = Timer.periodic(_pollEvery, (_) => _pollOnce());
  }

  Future<void> _pollOnce() async {
    if (!mounted || _arrived) return;
    final deadline = _deadline;
    if (deadline != null && DateTime.now().isAfter(deadline)) {
      _timer?.cancel();
      if (mounted) setState(() => _waiting = false);
      return;
    }
    var count = 0;
    try {
      final keys = await widget.api.fetchIngestKeys();
      for (final key in keys) {
        count += key.eventsReceived;
      }
    } catch (_) {
      // Try the anomalies endpoint as a fallback signal.
    }
    if (count == 0) {
      try {
        final anomalies = await widget.api.fetchAnomalies();
        count = anomalies.length;
      } catch (_) {
        // Still waiting or offline; the next poll tries again.
      }
    }
    if (!mounted) return;
    if (count > 0) {
      _timer?.cancel();
      setState(() {
        _eventCount = count;
        _arrived = true;
        _waiting = false;
      });
    }
  }

  Widget _commandCard(ThemeData theme) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: const Color(0xFFF1F3F4),
        borderRadius: BorderRadius.circular(6),
      ),
      child: SelectableText(
        _agentCommand(),
        style: const TextStyle(fontFamily: 'monospace', fontSize: 12, height: 1.35),
      ),
    );
  }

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
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (_step == 0) ...[
                Icon(Icons.shield_outlined,
                    size: 64, color: theme.colorScheme.primary),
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
                const SizedBox(height: 32),
                FilledButton(
                  onPressed: () => setState(() => _step = 1),
                  child: const Text('Get started'),
                ),
                TextButton(onPressed: _skip, child: const Text('Skip for now')),
              ] else if (_step == 1) ...[
                Text('Step 1 of 2: add a data source',
                    style: theme.textTheme.titleMedium),
                const SizedBox(height: 12),
                if (_canCreateKey) ...[
                  TextField(
                    controller: _name,
                    enabled: _created == null && !_creating,
                    decoration: const InputDecoration(
                      labelText: 'Data source name',
                      hintText: 'For example: web-01 Linux',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 8),
                  if (_created == null)
                    FilledButton(
                      onPressed: _creating ? null : _createKey,
                      child: _creating
                          ? const SizedBox(
                              width: 18,
                              height: 18,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Text('Create data source'),
                    ),
                ] else
                  Text(
                    'Ask an owner or admin to create the first ingest key in '
                    'Settings -> Data sources.',
                    style: theme.textTheme.bodyLarge,
                  ),
                if (_error != null) ...[
                  const SizedBox(height: 8),
                  Text(_error!, style: TextStyle(color: theme.colorScheme.error)),
                ],
                if (_created != null) ...[
                  const SizedBox(height: 12),
                  Text(
                    'Copy this key now. It is shown only once.',
                    style: theme.textTheme.bodySmall,
                  ),
                  const SizedBox(height: 4),
                  SelectableText(
                    _created!.apiKey,
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  const SizedBox(height: 12),
                  Row(
                    children: [
                      Expanded(
                        child: Text('Run this on your machine',
                            style: theme.textTheme.titleSmall),
                      ),
                      TextButton.icon(
                        onPressed: _copyCommand,
                        icon: const Icon(Icons.copy, size: 16),
                        label: const Text('Copy'),
                      ),
                    ],
                  ),
                  const SizedBox(height: 4),
                  _commandCard(theme),
                  const SizedBox(height: 12),
                ],
                const SizedBox(height: 12),
                Text(
                  'Supported sources: Linux auth.log/secure, Windows Security '
                  'log, generic JSON lines, generic CSV.',
                  style: theme.textTheme.bodySmall,
                ),
                const SizedBox(height: 24),
                FilledButton(
                  onPressed: _created == null && !_canCreateKey
                      ? () => setState(() => _step = 2)
                      : _startWaiting,
                  child: const Text('I ran the command'),
                ),
                TextButton(onPressed: _skip, child: const Text('Skip')),
              ] else ...[
                Text('Step 2 of 2: waiting for the first event',
                    style: theme.textTheme.titleMedium),
                const SizedBox(height: 24),
                Center(
                  child: _arrived
                      ? const Icon(Icons.check_circle,
                          size: 72, color: Color(0xFF5E774E))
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
                        ? '$_eventCount event${_eventCount == 1 ? '' : 's'} received. You are all set.'
                        : _waiting
                            ? 'Waiting for the first event to arrive...'
                            : 'Still no event. Check the agent and try again later.',
                    style: theme.textTheme.bodyLarge,
                    textAlign: TextAlign.center,
                  ),
                ),
                if (_created != null) ...[
                  const SizedBox(height: 20),
                  Row(
                    children: [
                      Expanded(
                        child: Text('Agent command',
                            style: theme.textTheme.titleSmall),
                      ),
                      TextButton.icon(
                        onPressed: _copyCommand,
                        icon: const Icon(Icons.copy, size: 16),
                        label: const Text('Copy'),
                      ),
                    ],
                  ),
                  _commandCard(theme),
                ],
                const SizedBox(height: 24),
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
