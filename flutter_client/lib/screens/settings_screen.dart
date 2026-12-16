/// Settings screen: profile, organisation, security and notifications.
///
/// Organisation, security management and notifications are shown to owners
/// and admins. Every signed-in user can edit their own name and sign out.
library;

import 'package:flutter/material.dart';

import '../api_client.dart';
import '../models.dart';
import 'connectors_screen.dart';

class SettingsScreen extends StatefulWidget {
  const SettingsScreen({
    super.key,
    required this.api,
    required this.me,
    required this.onSignOut,
  });

  final ApiClient api;
  final MeInfo me;
  final Future<void> Function() onSignOut;

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  final _name = TextEditingController();
  bool _busy = false;
  String? _message;

  bool get _canManage => widget.me.can('manage_users');
  bool get _canManageConnectors =>
      widget.me.can('manage_connectors') || widget.me.can('manage_users');

  @override
  void initState() {
    super.initState();
    _name.text = widget.me.user.fullName;
  }

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  Future<void> _saveName() async {
    setState(() {
      _busy = true;
      _message = null;
    });
    try {
      await widget.api.updateUser(widget.me.user.id, fullName: _name.text.trim());
      if (!mounted) return;
      setState(() => _message = 'Profile updated.');
    } catch (e) {
      if (!mounted) return;
      setState(() => _message = '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  void _openConnectors() {
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => ConnectorsScreen(api: widget.api, me: widget.me),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(title: const Text('Settings')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Text('Profile', style: theme.textTheme.titleMedium),
          const SizedBox(height: 8),
          if (_canManage) ...[
            TextField(
              controller: _name,
              decoration: const InputDecoration(
                labelText: 'Full name',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 8),
            FilledButton(
              onPressed: _busy ? null : _saveName,
              child: _busy
                  ? const SizedBox(
                      width: 18,
                      height: 18,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Text('Save name'),
            ),
          ] else
            Text(
              widget.me.user.fullName.isEmpty
                  ? 'No name set.'
                  : widget.me.user.fullName,
              style: theme.textTheme.bodyLarge,
            ),
          if (_message != null) ...[
            const SizedBox(height: 8),
            Text(_message!, style: TextStyle(color: theme.colorScheme.primary)),
          ],
          const SizedBox(height: 8),
          Text('Signed in as ${widget.me.user.email}',
              style: theme.textTheme.bodySmall),
          Text('Role: ${widget.me.user.role}', style: theme.textTheme.bodySmall),
          const Divider(height: 32),
          Text('Security', style: theme.textTheme.titleMedium),
          const SizedBox(height: 8),
          const ListTile(
            contentPadding: EdgeInsets.zero,
            leading: Icon(Icons.lock_reset),
            title: Text('Change password'),
            subtitle: Text('Contact an admin for a new one-time invite code.'),
          ),
          const ListTile(
            contentPadding: EdgeInsets.zero,
            leading: Icon(Icons.devices),
            title: Text('Active sessions'),
            subtitle: Text('Sign out revokes this session on the server.'),
          ),
          if (_canManage) ...[
            const Divider(height: 32),
            Text('Organisation', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            Text(widget.me.organisation.name, style: theme.textTheme.bodyLarge),
            const SizedBox(height: 4),
            Text(
              'Organisation name and time zone are set on the server by the owner.',
              style: theme.textTheme.bodySmall,
            ),
            const SizedBox(height: 8),
            if (_canManageConnectors)
              ListTile(
                contentPadding: EdgeInsets.zero,
                leading: const Icon(Icons.link_outlined),
                title: const Text('Connectors'),
                subtitle: const Text('Webhook and command actions for this organisation.'),
                trailing: const Icon(Icons.chevron_right),
                onTap: _openConnectors,
              ),
            const Divider(height: 32),
            Text('Notifications', style: theme.textTheme.titleMedium),
            const SizedBox(height: 8),
            const SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: Text('Email on new anomaly'),
              subtitle: Text('Requires SMTP configured on the server.'),
              value: false,
              onChanged: null,
            ),
          ],
          const Divider(height: 32),
          FilledButton.tonal(
            onPressed: widget.onSignOut,
            child: const Text('Sign out'),
          ),
          const SizedBox(height: 16),
        ],
      ),
    );
  }
}
