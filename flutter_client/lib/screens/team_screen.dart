/// Team screen: admins and owners list users, add users and turn access off.
///
/// Adding a user does not send email. The server returns a one-time invite
/// code; the admin copies it and shares it. The new user sets a password on
/// the "I have an invite code" screen (or with POST /api/auth/accept-invite).
library;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../api_client.dart';
import '../models.dart';

class TeamScreen extends StatefulWidget {
  const TeamScreen({super.key, required this.api, required this.me});

  final ApiClient api;
  final MeInfo me;

  @override
  State<TeamScreen> createState() => _TeamScreenState();
}

class _TeamScreenState extends State<TeamScreen> {
  late Future<List<AuthUser>> _future;

  @override
  void initState() {
    super.initState();
    _future = widget.api.fetchUsers();
  }

  void _reload() {
    setState(() {
      _future = widget.api.fetchUsers();
    });
  }

  void _snack(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(message)));
  }

  Future<void> _toggleActive(AuthUser user) async {
    try {
      await widget.api.updateUser(user.id, isActive: !user.isActive);
      _snack(user.isActive
          ? '${user.email} can no longer sign in.'
          : '${user.email} can sign in again.');
      _reload();
    } catch (error) {
      _snack('$error');
    }
  }

  Future<void> _addUser() async {
    final created = await showDialog<CreatedUserInvite>(
      context: context,
      builder: (_) => _AddUserDialog(api: widget.api, me: widget.me),
    );
    if (created == null) return;
    _reload();
    if (!mounted) return;
    await showDialog<void>(
      context: context,
      builder: (_) => AlertDialog(
        title: const Text('Invite created'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Share this one-time code with ${created.user.email}. '
              'They enter it on "I have an invite code" and choose a password. '
              'The code stops working after the first use.',
            ),
            const SizedBox(height: 12),
            SelectableText(
              created.inviteToken,
              style: const TextStyle(fontFamily: 'monospace', fontWeight: FontWeight.bold),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () {
              Clipboard.setData(ClipboardData(text: created.inviteToken));
              Navigator.of(context).pop();
              _snack('Invite code copied.');
            },
            child: const Text('Copy code'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(context).pop(),
            child: const Text('Close'),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Team'),
        actions: [
          IconButton(
            tooltip: 'Refresh',
            onPressed: _reload,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: _addUser,
        icon: const Icon(Icons.person_add_alt),
        label: const Text('Add user'),
      ),
      body: FutureBuilder<List<AuthUser>>(
        future: _future,
        builder: (context, snapshot) {
          if (snapshot.connectionState == ConnectionState.waiting) {
            return const Center(child: CircularProgressIndicator());
          }
          if (snapshot.hasError) {
            return Center(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Text('Could not load the team: ${snapshot.error}'),
              ),
            );
          }
          final users = snapshot.data ?? const <AuthUser>[];
          return ListView.separated(
            padding: const EdgeInsets.fromLTRB(12, 12, 12, 96),
            itemCount: users.length,
            separatorBuilder: (_, __) => const Divider(height: 1),
            itemBuilder: (context, index) {
              final user = users[index];
              final isMe = user.id == widget.me.user.id;
              final canToggle = !isMe &&
                  !(user.role == 'owner' && widget.me.user.role != 'owner');
              final status = !user.isActive
                  ? 'Not active yet'
                  : 'Active';
              return ListTile(
                leading: CircleAvatar(
                  child: Text(user.email.isEmpty ? '?' : user.email[0].toUpperCase()),
                ),
                title: Text(user.email),
                subtitle: Text(
                  [
                    if (user.fullName.isNotEmpty) user.fullName,
                    'Role: ${user.role}',
                    status,
                    if (isMe) 'you',
                  ].join(' · '),
                ),
                trailing: canToggle
                    ? TextButton(
                        onPressed: () => _toggleActive(user),
                        child: Text(user.isActive ? 'Deactivate' : 'Activate'),
                      )
                    : null,
              );
            },
          );
        },
      ),
    );
  }
}

class _AddUserDialog extends StatefulWidget {
  const _AddUserDialog({required this.api, required this.me});

  final ApiClient api;
  final MeInfo me;

  @override
  State<_AddUserDialog> createState() => _AddUserDialogState();
}

class _AddUserDialogState extends State<_AddUserDialog> {
  final _email = TextEditingController();
  final _fullName = TextEditingController();
  String _role = 'viewer';
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _email.dispose();
    _fullName.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final email = _email.text.trim();
    if (email.isEmpty || !email.contains('@') || !email.contains('.')) {
      setState(() => _error = 'Enter a valid email address.');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final created = await widget.api.createUser(
        email: email,
        fullName: _fullName.text.trim(),
        role: _role,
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
    final roles = widget.me.user.role == 'owner'
        ? const ['viewer', 'analyst', 'admin', 'owner']
        : const ['viewer', 'analyst', 'admin'];
    return AlertDialog(
      title: const Text('Add a user'),
      content: SizedBox(
        width: 380,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            TextField(
              controller: _email,
              keyboardType: TextInputType.emailAddress,
              decoration: const InputDecoration(
                labelText: 'Work email',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _fullName,
              decoration: const InputDecoration(
                labelText: 'Full name (optional)',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            DropdownButtonFormField<String>(
              value: _role,
              decoration: const InputDecoration(
                labelText: 'Role',
                border: OutlineInputBorder(),
              ),
              items: [
                for (final role in roles)
                  DropdownMenuItem(value: role, child: Text(role)),
              ],
              onChanged: _busy ? null : (value) => setState(() => _role = value ?? 'viewer'),
            ),
            const SizedBox(height: 8),
            Text(
              'Viewer reads only. Analyst can approve, reject and run actions. '
              'Admin also manages users and ingest keys. Owner also changes '
              'the plan and can delete the organisation.',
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
              : const Text('Create invite'),
        ),
      ],
    );
  }
}
