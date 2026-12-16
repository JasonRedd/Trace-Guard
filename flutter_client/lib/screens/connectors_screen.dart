/// Connectors screen: owners and admins manage real-action connectors.
///
/// A connector turns an approved proposal into a real action: a webhook POST
/// or one allowlisted local command. Everything stays off by default: a new
/// connector is disabled and in dry-run mode, and `EXECUTION_DRY_RUN` must
/// also be false before anything real is sent.
library;

import 'dart:convert';

import 'package:flutter/material.dart';

import '../api_client.dart';
import '../models.dart';
import '../ui.dart';

class ConnectorsScreen extends StatefulWidget {
  const ConnectorsScreen({super.key, required this.api, required this.me});

  final ApiClient api;
  final MeInfo me;

  @override
  State<ConnectorsScreen> createState() => _ConnectorsScreenState();
}

class _ConnectorsScreenState extends State<ConnectorsScreen> {
  late Future<List<Connector>> _future;

  @override
  void initState() {
    super.initState();
    _future = widget.api.fetchConnectors();
  }

  void _reload() {
    setState(() {
      _future = widget.api.fetchConnectors();
    });
  }

  void _snack(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(message)));
  }

  Future<void> _create() async {
    final created = await showDialog<Connector>(
      context: context,
      builder: (_) => _CreateConnectorDialog(api: widget.api),
    );
    if (created == null) return;
    _reload();
    _snack('Connector "${created.name}" created.');
  }

  Future<void> _toggleEnabled(Connector c) async {
    try {
      await widget.api.updateConnector(c.id, enabled: !c.enabled);
      _reload();
    } catch (error) {
      _snack('$error');
    }
  }

  Future<void> _toggleDryRun(Connector c) async {
    try {
      await widget.api.updateConnector(c.id, dryRun: !c.dryRun);
      _reload();
    } catch (error) {
      _snack('$error');
    }
  }

  Future<void> _toggleAnalysts(Connector c) async {
    try {
      await widget.api.updateConnector(c.id, allowAnalysts: !c.allowAnalysts);
      _reload();
    } catch (error) {
      _snack('$error');
    }
  }

  Future<void> _test(Connector c) async {
    try {
      final result = await widget.api.testConnector(c.id);
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        builder: (_) => _TestResultDialog(result: result),
      );
      _reload();
    } catch (error) {
      _snack('$error');
    }
  }

  Future<void> _delete(Connector c) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Delete this connector?'),
        content: Text(
          'Connector "${c.name}" will be removed. Old executions keep its '
          'name and id in the audit trail.',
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
            child: const Text('Delete'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    try {
      await widget.api.deleteConnector(c.id);
      _snack('Connector "${c.name}" deleted.');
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
        title: const Text('Connectors'),
        actions: [
          IconButton(tooltip: 'Refresh', onPressed: _reload, icon: const Icon(Icons.refresh)),
        ],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: _create,
        icon: const Icon(Icons.add_link),
        label: const Text('Add connector'),
      ),
      body: FutureBuilder<List<Connector>>(
        future: _future,
        builder: (context, snapshot) {
          if (snapshot.connectionState == ConnectionState.waiting) {
            return const Center(child: CircularProgressIndicator());
          }
          if (snapshot.hasError) {
            return Center(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Text('Could not load connectors: ${snapshot.error}'),
              ),
            );
          }
          final connectors = snapshot.data ?? const <Connector>[];
          if (connectors.isEmpty) {
            return Center(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(Icons.link_off, size: 48, color: theme.colorScheme.primary),
                    const SizedBox(height: 12),
                    Text('No connectors yet', style: theme.textTheme.titleMedium),
                    const SizedBox(height: 8),
                    const Text(
                      'Add a webhook or an allowlisted command connector. '
                      'Connectors start disabled and in dry-run mode.',
                      textAlign: TextAlign.center,
                    ),
                  ],
                ),
              ),
            );
          }
          return ListView.separated(
            padding: const EdgeInsets.fromLTRB(12, 12, 12, 96),
            itemCount: connectors.length,
            separatorBuilder: (_, __) => const SizedBox(height: 8),
            itemBuilder: (context, index) {
              final c = connectors[index];
              return _ConnectorCard(
                connector: c,
                onToggleEnabled: () => _toggleEnabled(c),
                onToggleDryRun: () => _toggleDryRun(c),
                onToggleAnalysts: () => _toggleAnalysts(c),
                onTest: () => _test(c),
                onDelete: () => _delete(c),
              );
            },
          );
        },
      ),
    );
  }
}

class _ConnectorCard extends StatelessWidget {
  const _ConnectorCard({
    required this.connector,
    required this.onToggleEnabled,
    required this.onToggleDryRun,
    required this.onToggleAnalysts,
    required this.onTest,
    required this.onDelete,
  });

  final Connector connector;
  final VoidCallback onToggleEnabled;
  final VoidCallback onToggleDryRun;
  final VoidCallback onToggleAnalysts;
  final VoidCallback onTest;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final active = connector.enabled;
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
                  connector.isWebhook ? Icons.webhook : Icons.terminal,
                  color: active ? const Color(0xFF2E7D32) : Colors.black38,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    connector.name,
                    style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w600),
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                Chip(
                  label: Text(connector.type),
                  visualDensity: VisualDensity.compact,
                ),
                const SizedBox(width: 6),
                Chip(
                  label: Text(active ? 'Enabled' : 'Disabled'),
                  backgroundColor: active
                      ? const Color(0xFFE6F4EA)
                      : theme.colorScheme.surfaceContainerHighest,
                  visualDensity: VisualDensity.compact,
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text('Dry run: ${connector.dryRun ? "on" : "off"}',
                style: theme.textTheme.bodySmall),
            if (connector.isWebhook) ...[
              Text('URL: ${connector.config["url"] ?? ""}',
                  style: theme.textTheme.bodySmall),
            ] else ...[
              Text('Template: ${connector.config["template"] ?? ""}',
                  style: theme.textTheme.bodySmall),
            ],
            Text('Allow analysts: ${connector.allowAnalysts ? "yes" : "no"}',
                style: theme.textTheme.bodySmall),
            if (connector.lastTestedAt != null) ...[
              const SizedBox(height: 4),
              Text(
                'Last test: ${connector.lastTestSuccess == true ? "ok" : "failed"} '
                'at ${formatTimestamp(connector.lastTestedAt!)}',
                style: theme.textTheme.bodySmall,
              ),
              if (connector.lastTestMessage != null &&
                  connector.lastTestMessage!.isNotEmpty)
                Text(connector.lastTestMessage!,
                    style: theme.textTheme.bodySmall),
            ],
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 4,
              children: [
                FilterChip(
                  label: const Text('Enabled'),
                  selected: connector.enabled,
                  onSelected: (_) => onToggleEnabled(),
                ),
                FilterChip(
                  label: const Text('Dry run'),
                  selected: connector.dryRun,
                  onSelected: (_) => onToggleDryRun(),
                ),
                FilterChip(
                  label: const Text('Allow analysts'),
                  selected: connector.allowAnalysts,
                  onSelected: (_) => onToggleAnalysts(),
                ),
                TextButton.icon(
                  onPressed: onTest,
                  icon: const Icon(Icons.play_arrow, size: 18),
                  label: const Text('Test'),
                ),
                TextButton.icon(
                  onPressed: onDelete,
                  icon: const Icon(Icons.delete_outline, size: 18),
                  label: const Text('Delete'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _CreateConnectorDialog extends StatefulWidget {
  const _CreateConnectorDialog({required this.api});

  final ApiClient api;

  @override
  State<_CreateConnectorDialog> createState() => _CreateConnectorDialogState();
}

class _CreateConnectorDialogState extends State<_CreateConnectorDialog> {
  final _name = TextEditingController();
  String _type = 'webhook';

  // Webhook fields.
  final _url = TextEditingController();
  String _method = 'POST';
  final _timeout = TextEditingController(text: '5');
  final _headers = TextEditingController(text: '{}');
  final _secretHeaders = TextEditingController(text: '{}');
  final _body = TextEditingController();

  // Command fields.
  String _template = 'echo';
  final _cmdTimeout = TextEditingController(text: '10');

  bool _enabled = false;
  bool _dryRun = true;
  bool _allowAnalysts = false;
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _name.dispose();
    _url.dispose();
    _timeout.dispose();
    _headers.dispose();
    _secretHeaders.dispose();
    _body.dispose();
    _cmdTimeout.dispose();
    super.dispose();
  }

  Map<String, dynamic>? _parseJson(String text, String label) {
    final trimmed = text.trim();
    if (trimmed.isEmpty) return null;
    try {
      final decoded = jsonDecode(trimmed);
      if (decoded is Map<String, dynamic>) return decoded;
      if (decoded is Map) return Map<String, dynamic>.from(decoded);
      throw FormatException('$label must be a JSON object.');
    } catch (e) {
      throw FormatException('$label: $e');
    }
  }

  Future<void> _submit() async {
    final name = _name.text.trim();
    if (name.isEmpty) {
      setState(() => _error = 'Give the connector a name.');
      return;
    }
    Map<String, dynamic> config;
    try {
      if (_type == 'webhook') {
        final url = _url.text.trim();
        if (url.isEmpty) {
          setState(() => _error = 'A webhook URL is required.');
          return;
        }
        final timeout = double.tryParse(_timeout.text.trim()) ?? 5;
        final headers = _parseJson(_headers.text, 'Headers') ?? <String, dynamic>{};
        final secretHeaders =
            _parseJson(_secretHeaders.text, 'Secret headers') ?? <String, dynamic>{};
        final bodyText = _body.text.trim();
        dynamic body;
        if (bodyText.isNotEmpty) {
          try {
            body = jsonDecode(bodyText);
          } catch (_) {
            body = bodyText;
          }
        }
        config = <String, dynamic>{
          'url': url,
          'method': _method,
          'timeout_seconds': timeout,
          'headers': headers,
          'secret_headers': secretHeaders,
          if (body != null) 'body': body,
        };
      } else {
        final timeout = double.tryParse(_cmdTimeout.text.trim()) ?? 10;
        config = <String, dynamic>{
          'template': _template,
          'timeout_seconds': timeout,
        };
      }
    } catch (e) {
      setState(() => _error = '$e');
      return;
    }

    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final created = await widget.api.createConnector(
        type: _type,
        name: name,
        config: config,
        enabled: _enabled,
        dryRun: _dryRun,
        allowAnalysts: _allowAnalysts,
      );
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
      title: const Text('Add a connector'),
      content: SizedBox(
        width: 520,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                controller: _name,
                autofocus: true,
                decoration: const InputDecoration(
                  labelText: 'Name',
                  hintText: 'For example: edge firewall webhook',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              DropdownButtonFormField<String>(
                value: _type,
                decoration: const InputDecoration(
                  labelText: 'Type',
                  border: OutlineInputBorder(),
                ),
                items: const [
                  DropdownMenuItem(value: 'webhook', child: Text('Webhook (HTTP)')),
                  DropdownMenuItem(value: 'command', child: Text('Local command')),
                ],
                onChanged: (v) => setState(() => _type = v ?? 'webhook'),
              ),
              const SizedBox(height: 12),
              if (_type == 'webhook') ...[
                TextField(
                  controller: _url,
                  decoration: const InputDecoration(
                    labelText: 'URL',
                    hintText: 'https://firewall.example.com/api/action',
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 12),
                DropdownButtonFormField<String>(
                  value: _method,
                  decoration: const InputDecoration(
                    labelText: 'Method',
                    border: OutlineInputBorder(),
                  ),
                  items: const [
                    DropdownMenuItem(value: 'POST', child: Text('POST')),
                    DropdownMenuItem(value: 'PUT', child: Text('PUT')),
                    DropdownMenuItem(value: 'PATCH', child: Text('PATCH')),
                  ],
                  onChanged: (v) => setState(() => _method = v ?? 'POST'),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _timeout,
                  decoration: const InputDecoration(
                    labelText: 'Timeout (seconds)',
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _headers,
                  maxLines: 3,
                  decoration: const InputDecoration(
                    labelText: 'Headers (JSON)',
                    hintText: '{"X-Traceguard": "action"}',
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _secretHeaders,
                  maxLines: 3,
                  decoration: const InputDecoration(
                    labelText: 'Secret headers (JSON, write-only)',
                    hintText: '{"Authorization": "Bearer ..."}',
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _body,
                  maxLines: 4,
                  decoration: const InputDecoration(
                    labelText: 'Body template (JSON or text, optional)',
                    hintText: '{"action": "{{action_type}}", "target": "{{target}}"}',
                    border: OutlineInputBorder(),
                  ),
                ),
              ] else ...[
                DropdownButtonFormField<String>(
                  value: _template,
                  decoration: const InputDecoration(
                    labelText: 'Command template',
                    border: OutlineInputBorder(),
                  ),
                  items: const [
                    DropdownMenuItem(value: 'echo', child: Text('echo (safe test)')),
                    DropdownMenuItem(value: 'resolve_host', child: Text('resolve_host')),
                  ],
                  onChanged: (v) => setState(() => _template = v ?? 'echo'),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _cmdTimeout,
                  decoration: const InputDecoration(
                    labelText: 'Timeout (seconds)',
                    border: OutlineInputBorder(),
                  ),
                ),
              ],
              const SizedBox(height: 12),
              SwitchListTile(
                title: const Text('Enabled'),
                subtitle: const Text('Off by default. A command connector needs an owner.'),
                value: _enabled,
                onChanged: (v) => setState(() => _enabled = v),
              ),
              SwitchListTile(
                title: const Text('Dry run'),
                subtitle: const Text('On by default. Nothing is sent or run while on.'),
                value: _dryRun,
                onChanged: (v) => setState(() => _dryRun = v),
              ),
              SwitchListTile(
                title: const Text('Allow analysts to run'),
                value: _allowAnalysts,
                onChanged: (v) => setState(() => _allowAnalysts = v),
              ),
              if (_error != null) ...[
                const SizedBox(height: 8),
                Text(
                  _error!,
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ],
            ],
          ),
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
              : const Text('Create'),
        ),
      ],
    );
  }
}

class _TestResultDialog extends StatelessWidget {
  const _TestResultDialog({required this.result});

  final ConnectorTestResult result;

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text('Test: ${result.name}'),
      content: SizedBox(
        width: 520,
        child: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('Status: ${result.status} (${result.success ? "ok" : "failed"})'),
              Text('Dry run: ${result.dryRun ? "yes" : "no"}'),
              Text('Duration: ${result.durationMs} ms'),
              const SizedBox(height: 8),
              Text(result.message),
              if (result.error != null && result.error!.isNotEmpty) ...[
                const SizedBox(height: 8),
                Text('Error: ${result.error}',
                    style: TextStyle(color: Theme.of(context).colorScheme.error)),
              ],
              if (result.request != null) ...[
                const SizedBox(height: 8),
                const Text('Request:'),
                SelectableText(const JsonEncoder.withIndent('  ').convert(result.request)),
              ],
              if (result.response != null) ...[
                const SizedBox(height: 8),
                const Text('Response:'),
                SelectableText(const JsonEncoder.withIndent('  ').convert(result.response)),
              ],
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
