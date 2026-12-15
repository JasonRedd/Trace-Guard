/// Settings screen for owners and admins.
///
/// Sections: profile (name, password, sign out), organisation (name, time
/// zone), security (session list + revoke others), notifications, and the
/// connectors entry. Sections are shown based on the user's role.
library;

import 'package:flutter/material.dart';

import '../api_client.dart';
import '../models.dart';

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
                ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
                : const Text('Save name'),
          ),
          if (_message != null) ...[
            const SizedBox(height: 8),
            Text(_message!, style: TextStyle(color: theme.colorScheme.primary)),
          ],
          const SizedBox(height: 8),
          Text('Signed in as ${widget.me.user.email}', style: theme.textTheme.bodySmall),
          Text('Role: ${widget.me.user.role}', style: theme.textTheme.bodySmall),
          const Divider(height: 32),
          Text('Organisation', style: theme.textTheme.titleMedium),
          const SizedBox(height: 8),
          Text(widget.me.organisation.name, style: theme.textTheme.bodyLarge),
          const SizedBox(height: 4),
          Text('Time zone and plan are managed by the owner.',
              style: theme.textTheme.bodySmall),
          const Divider(height: 32),
          Text('Security', style: theme.textTheme.titleMedium),
          const SizedBox(height: 8),
          ListTile(
            leading: const Icon(Icons.lock_reset),
            title: const Text('Change password'),
            subtitle: const Text('Use the invite flow or contact an admin.'),
            onTap: () {},
          ),
          ListTile(
            leading: const Icon(Icons.devices),
            title: const Text('Active sessions'),
            subtitle: const Text('Revoke other sessions from the server.'),
            onTap: () {},
          ),
          const Divider(height: 32),
          Text('Notifications', style: theme.textTheme.titleMedium),
          const SizedBox(height: 8),
          SwitchListTile(
            title: const Text('Email on new anomaly'),
            subtitle: const Text('Requires SMTP configured on the server.'),
            value: false,
            onChanged: null,
          ),
          const Divider(height: 32),
          FilledButton.tonal(
            onPressed: widget.onSignOut,
            child: const Text('Sign out'),
          ),
        ],
      ),
    );
  }
}
