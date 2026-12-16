/// Data sources screen: admins and owners manage ingest API keys.
///
/// An ingest key lets a collector agent send real events with
/// `POST /api/ingest`. The screen:
///  * lists the keys of the organisation (name, prefix, last seen, events),
///  * creates a key and shows the plain key one time,
///  * shows the install and run commands for Linux and Windows with copy,
///  * revokes a key after a confirmation.
library;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../api_client.dart';
import '../models.dart';
import '../ui.dart';

class DataSourcesScreen extends StatefulWidget {
  const DataSourcesScreen({super.key, required this.api, required this.me});

  final ApiClient api;
  final MeInfo me;

  @override
  State<DataSourcesScreen> createState() => _DataSourcesScreenState();
}

class _DataSourcesScreenState extends State<DataSourcesScreen> {
  late Future<List<IngestKey>> _future;

  @override
  void initState() {
    super.initState();
    _future = widget.api.fetchIngestKeys();
  }

  void _reload() {
    setState(() {
      _future = widget.api.fetchIngestKeys();
    });
  }

  void _snack(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(message)));
  }

  Future<void> _createKey() async {
    final created = await showDialog<CreatedIngestKey>(
      context: context,
      builder: (_) => _CreateKeyDialog(api: widget.api),
    );
    if (created == null) return;
    _reload();
    if (!mounted) return;
    await showDialog<void>(
      context: context,
      builder: (_) => KeySetupDialog(
        api: widget.api,
        ingestKey: created.key,
        apiKey: created.apiKey,
      ),
    );
  }

  Future<void> _showSetup(IngestKey key) async {
    await showDialog<void>(
      context: context,
      builder: (_) => KeySetupDialog(api: widget.api, ingestKey: key),
    );
  }

  Future<void> _revoke(IngestKey key) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Revoke this key?'),
        content: Text(
          'The agent that uses "${key.name}" (${key.prefix}…) stops sending '
          'events at once. This cannot be undone. Create a new key and update '
          'the agent config if you need to send events again.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(context).colorScheme.error,
            ),
            onPressed: () => Navigator.of(context).pop(true),
            child: const Text('Revoke key'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    try {
      await widget.api.revokeIngestKey(key.id);
      _snack('Key "${key.name}" is revoked.');
      _reload();
    } catch (error) {
      _snack('$error');
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Data sources'),
        actions: [
          IconButton(
            tooltip: 'Refresh',
            onPressed: _reload,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: _createKey,
        icon: const Icon(Icons.vpn_key_outlined),
        label: const Text('Create key'),
      ),
      body: FutureBuilder<List<IngestKey>>(
        future: _future,
        builder: (context, snapshot) {
          if (snapshot.connectionState == ConnectionState.waiting) {
            return const Center(child: CircularProgressIndicator());
          }
          if (snapshot.hasError) {
            return Center(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Text('Could not load the keys: ${snapshot.error}'),
              ),
            );
          }
          final keys = snapshot.data ?? const <IngestKey>[];
          if (keys.isEmpty) {
            return Center(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(Icons.sensors_outlined,
                        size: 48, color: theme.colorScheme.primary),
                    const SizedBox(height: 12),
                    Text('No ingest keys yet', style: theme.textTheme.titleMedium),
                    const SizedBox(height: 8),
                    const Text(
                      'Create a key, then run the TRACEGUARD agent on the '
                      'Windows or Linux machine whose logs you want to send.',
                      textAlign: TextAlign.center,
                    ),
                  ],
                ),
              ),
            );
          }
          return ListView.separated(
            padding: const EdgeInsets.fromLTRB(12, 12, 12, 96),
            itemCount: keys.length,
            separatorBuilder: (_, __) => const SizedBox(height: 8),
            itemBuilder: (context, index) => _KeyCard(
              ingestKey: keys[index],
              onSetup: () => _showSetup(keys[index]),
              onRevoke: () => _revoke(keys[index]),
            ),
          );
        },
      ),
    );
  }
}

class _KeyCard extends StatelessWidget {
  const _KeyCard({required this.ingestKey, required this.onSetup, required this.onRevoke});

  final IngestKey ingestKey;
  final VoidCallback onSetup;
  final VoidCallback onRevoke;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final active = !ingestKey.isRevoked;
    final agent = [
      if (ingestKey.agentHostname != null && ingestKey.agentHostname!.isNotEmpty)
        ingestKey.agentHostname!,
      if (ingestKey.agentVersion != null && ingestKey.agentVersion!.isNotEmpty)
        'agent ${ingestKey.agentVersion}',
    ].join(' · ');
    return Card(
      margin: EdgeInsets.zero,
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(
                  active ? Icons.sensors : Icons.sensors_off,
                  color: active ? const Color(0xFF2E7D32) : Colors.black38,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    ingestKey.name,
                    style: theme.textTheme.titleMedium
                        ?.copyWith(fontWeight: FontWeight.w600),
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                Chip(
                  label: Text(active ? 'Active' : 'Revoked'),
                  backgroundColor: active
                      ? const Color(0xFFE6F4EA)
                      : theme.colorScheme.surfaceContainerHighest,
                  visualDensity: VisualDensity.compact,
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              'Key prefix: ${ingestKey.prefix}…   ·   Created ${formatTimestamp(ingestKey.createdAt)}',
              style: theme.textTheme.bodySmall,
            ),
            const SizedBox(height: 4),
            Text(
              'Last seen: ${ingestKey.lastSeenAt == null ? 'never' : formatTimestamp(ingestKey.lastSeenAt!)}',
              style: theme.textTheme.bodySmall,
            ),
            Text(
              'Events received: ${ingestKey.eventsReceived}',
              style: theme.textTheme.bodySmall,
            ),
            if (agent.isNotEmpty) ...[
              const SizedBox(height: 4),
              Text('Agent: $agent', style: theme.textTheme.bodySmall),
            ],
            if (ingestKey.isRevoked) ...[
              const SizedBox(height: 4),
              Text(
                'Revoked ${formatTimestamp(ingestKey.revokedAt!)}',
                style: theme.textTheme.bodySmall
                    ?.copyWith(color: theme.colorScheme.error),
              ),
            ],
            const SizedBox(height: 4),
            Row(
              mainAxisAlignment: MainAxisAlignment.end,
              children: [
                TextButton.icon(
                  onPressed: onSetup,
                  icon: const Icon(Icons.terminal, size: 18),
                  label: const Text('Setup commands'),
                ),
                if (active)
                  TextButton.icon(
                    onPressed: onRevoke,
                    icon: const Icon(Icons.block, size: 18),
                    label: const Text('Revoke'),
                  ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

/// Shows the plain ingestKey (when it is new) and the command to run the agent.
class KeySetupDialog extends StatelessWidget {
  const KeySetupDialog({
    super.key,
    required this.api,
    required this.ingestKey,
    this.apiKey,
  });

  final ApiClient api;
  final IngestKey ingestKey;

  /// The plain ingestKey. Null when the dialog is opened again later: the server
  /// keeps only a hash, so the ingestKey can not be shown a second time.
  final String? apiKey;

  String _linuxCommands() {
    final secret = apiKey ?? '<PASTE_YOUR_KEY_HERE>';
    return 'git clone https://github.com/JasonRedd/Trace-Guard.git\n'
        'cd Trace-Guard/agent\n'
        'cp config.example.json agent.json\n'
        '# Open agent.json in a text editor. Set these two lines:\n'
        '#   "api_base_url": "${api.baseUrl}"\n'
        '#   "api_key": "$secret"\n'
        '# Keep only the source for this machine (linux_auth for Linux).\n'
        'python3 run_agent.py --config agent.json';
  }

  String _windowsCommands() {
    final secret = apiKey ?? '<PASTE_YOUR_KEY_HERE>';
    return 'git clone https://github.com/JasonRedd/Trace-Guard.git\n'
        'cd Trace-Guard\\agent\n'
        'Copy-Item config.example.json agent.json\n'
        'notepad agent.json\n'
        '# In Notepad, set these two lines (then save and close):\n'
        '#   "api_base_url": "${api.baseUrl}"\n'
        '#   "api_key": "$secret"\n'
        '# Keep only the source for this machine (windows_security for Windows).\n'
        'python run_agent.py --config agent.json';
  }

  Future<void> _copy(BuildContext context, String text, String what) async {
    await Clipboard.setData(ClipboardData(text: text));
    if (!context.mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('$what copied.')),
    );
  }

  Widget _commandBlock(
    BuildContext context, {
    required String title,
    required String commands,
    required String copyLabel,
  }) {
    final theme = Theme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                title,
                style: theme.textTheme.titleSmall,
                overflow: TextOverflow.ellipsis,
              ),
            ),
            TextButton.icon(
              onPressed: () => _copy(context, commands, '$title commands'),
              icon: const Icon(Icons.copy, size: 16),
              label: Text(copyLabel),
            ),
          ],
        ),
        Container(
          width: double.infinity,
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: const Color(0xFFF1F3F4),
            borderRadius: BorderRadius.circular(6),
          ),
          child: SelectableText(
            commands,
            style: const TextStyle(fontFamily: 'monospace', fontSize: 12, height: 1.35),
          ),
        ),
        const SizedBox(height: 12),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final linux = _linuxCommands();
    final windows = _windowsCommands();
    return AlertDialog(
      title: Text('Connect an agent: ${ingestKey.name}'),
      content: SizedBox(
        width: 560,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (apiKey != null) ...[
                const Text(
                  'Copy this key now. It is shown only once and cannot be '
                  'shown again. Keep it secret: it can send events to your '
                  'organisation.',
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    Expanded(
                      child: Container(
                        padding: const EdgeInsets.all(8),
                        decoration: BoxDecoration(
                          color: const Color(0xFFFFF8E1),
                          borderRadius: BorderRadius.circular(6),
                        ),
                        child: SelectableText(
                          apiKey!,
                          style: const TextStyle(
                            fontFamily: 'monospace',
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                      ),
                    ),
                    IconButton(
                      tooltip: 'Copy key',
                      onPressed: () => _copy(context, apiKey!, 'Key'),
                      icon: const Icon(Icons.copy),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
              ] else ...[
                Text(
                  'The key secret is not shown again. If you lost it, create a '
                  'new key and revoke this one. Replace <PASTE_YOUR_KEY_HERE> '
                  'in the commands below with your saved key.',
                  style: theme.textTheme.bodySmall,
                ),
                const SizedBox(height: 12),
              ],
              Text(
                'The agent needs Python 3.10 or newer. It uses only the '
                'standard library. Run it on the machine whose logs you want '
                'to send.',
                style: theme.textTheme.bodySmall,
              ),
              const SizedBox(height: 12),
              _commandBlock(
                context,
                title: 'Linux',
                commands: linux,
                copyLabel: 'Copy',
              ),
              _commandBlock(
                context,
                title: 'Windows (PowerShell)',
                commands: windows,
                copyLabel: 'Copy',
              ),
              Text(
                'On Windows, open PowerShell with "Run as administrator" so '
                'the agent can read the Security event log.',
                style: theme.textTheme.bodySmall,
              ),
            ],
          ),
        ),
      ),
      actions: [
        FilledButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Close'),
        ),
      ],
    );
  }
}

class _CreateKeyDialog extends StatefulWidget {
  const _CreateKeyDialog({required this.api});

  final ApiClient api;

  @override
  State<_CreateKeyDialog> createState() => _CreateKeyDialogState();
}

class _CreateKeyDialogState extends State<_CreateKeyDialog> {
  final _name = TextEditingController();
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final name = _name.text.trim();
    if (name.isEmpty) {
      setState(() => _error = 'Give the key a name, for example "web-01 Linux".');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final created = await widget.api.createIngestKey(name);
      if (!mounted) return;
      Navigator.of(context).pop(created);
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _error = error is ApiException ? error.message : '$error';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Create an ingest key'),
      content: SizedBox(
        width: 380,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            TextField(
              controller: _name,
              autofocus: true,
              decoration: const InputDecoration(
                labelText: 'Key name',
                hintText: 'For example: web-01 Linux',
                border: OutlineInputBorder(),
              ),
              onSubmitted: (_) => _busy ? null : _submit(),
            ),
            const SizedBox(height: 8),
            Text(
              'Use one key per machine or agent. You can revoke a key at any '
              'time without that affecting other keys.',
              style: Theme.of(context).textTheme.bodySmall,
            ),
            if (_error != null) ...[
              const SizedBox(height: 12),
              Text(
                _error!,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            ],
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: _busy ? null : () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: _busy ? null : _submit,
          child: _busy
              ? const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Create key'),
        ),
      ],
    );
  }
}
