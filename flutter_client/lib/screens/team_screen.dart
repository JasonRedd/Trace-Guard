/// Team screen: admins and owners list users, add users, change roles and
/// turn access off. Pending invites are shown separately.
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

  Future<void> _changeRole(AuthUser user) async {
    final roles = widget.me.user.role == 'owner'
        ? const ['viewer', 'analyst', 'admin', 'owner']
        : const ['viewer', 'analyst', 'admin'];
    final chosen = await showDialog<String>(
      context: context,
      builder: (context) {
        String selected = user.role;
        return AlertDialog(
          title: Text('Change role for ${user.email}'),
          content: StatefulBuilder(
            builder: (context, setState) => DropdownButtonFormField<String>(
              initialValue: selected,
              items: [for (final r in roles) DropdownMenuItem(value: r, child: Text(r))],
              onChanged: (v) => setState(() => selected = v ?? selected),
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
            FilledButton(onPressed: () => Navigator.pop(context, selected), child: const Text('Save')),
          ],
        );
      },
    );
    if (chosen == null || chosen == user.role) return;
    try {
      await widget.api.updateUser(user.id, role: chosen);
      _snack('Role updated to $chosen.');
      _reload();
    } catch (e) {
      _snack('$e');
    }
  }

  Future<void> _toggleActive(AuthUser user) async {
    try {
      await widget.api.updateUser(user.id, isActive: !user.isActive);
      _snack(user.isActive ? '${user.email} deactivated.' : '${user.email} activated.');
      _reload();
    } catch (e) {
      _snack('$e');
    }
  }

  Future<void> _remove(AuthUser user) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Remove member?'),
        content: Text('Deactivate ${user.email}? They will no longer be able to sign in.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('Remove')),
        ],
      ),
    );
    if (ok != true) return;
    await _toggleActive(user);
  }

  Future<void> _resendInvite(AuthUser user) async {
    try {
      final created = await widget.api.resendInvite(user.id);
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        builder: (_) => AlertDialog(
          title: const Text('New invite code'),
          content: SelectableText(
            created.inviteToken,
            style: const TextStyle(fontFamily: 'monospace', fontWeight: FontWeight.bold),
          ),
          actions: [
            TextButton(
              onPressed: () {
                Clipboard.setData(ClipboardData(text: created.inviteToken));
                Navigator.of(context).pop();
                _snack('Invite code copied.');
              },
              child: const Text('Copy'),
            ),
            FilledButton(onPressed: () => Navigator.of(context).pop(), child: const Text('Close')),
          ],
        ),
      );
    } catch (e) {
      _snack('$e');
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
            Text('Share this one-time code with ${created.user.email}.'),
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
          FilledButton(onPressed: () => Navigator.of(context).pop(), child: const Text('Close')),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final isOwner = widget.me.user.role == 'owner';
    return Scaffold(
      appBar: AppBar(
        title: const Text('Team'),
        actions: [
          IconButton(tooltip: 'Refresh', onPressed: _reload, icon: const Icon(Icons.refresh)),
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
            return Center(child: Text('Could not load the team: ${snapshot.error}'));
          }
          final users = snapshot.data ?? const <AuthUser>[];
          final active = users.where((u) => u.isActive).toList();
          final pending = users.where((u) => !u.isActive).toList();
          return ListView(
            padding: const EdgeInsets.fromLTRB(12, 12, 12, 96),
            children: [
              if (pending.isNotEmpty) ...[
                Text('Pending invites', style: Theme.of(context).textTheme.titleSmall),
                const SizedBox(height: 8),
                for (final u in pending)
                  _UserTile(
                    user: u,
                    isMe: u.id == widget.me.user.id,
                    isOwner: isOwner,
                    onChangeRole: () => _changeRole(u),
                    onResend: () => _resendInvite(u),
                    onRemove: () => _remove(u),
                  ),
                const Divider(height: 24),
              ],
              Text('Members', style: Theme.of(context).textTheme.titleSmall),
              const SizedBox(height: 8),
              for (final u in active)
                _UserTile(
                  user: u,
                  isMe: u.id == widget.me.user.id,
                  isOwner: isOwner,
                  onChangeRole: () => _changeRole(u),
                  onResend: null,
                  onRemove: () => _remove(u),
                ),
              if (users.isEmpty)
                const Padding(
                  padding: EdgeInsets.all(24),
                  child: Text('No users yet. Add the first one.'),
                ),
            ],
          );
        },
      ),
    );
  }
}

class _UserTile extends StatelessWidget {
  const _UserTile({
    required this.user,
    required this.isMe,
    required this.isOwner,
    required this.onChangeRole,
    required this.onResend,
    required this.onRemove,
  });

  final AuthUser user;
  final bool isMe;
  final bool isOwner;
  final VoidCallback onChangeRole;
  final VoidCallback? onResend;
  final VoidCallback onRemove;

  @override
  Widget build(BuildContext context) {
    final canChangeRole = !isMe && (isOwner || user.role != 'owner');
    final canRemove = !isMe && !(user.role == 'owner' && !isOwner);
    return Card(
      margin: const EdgeInsets.only(bottom: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          ListTile(
            leading: CircleAvatar(
              child: Text(user.email.isEmpty ? '?' : user.email[0].toUpperCase()),
            ),
            title: Text(user.email, overflow: TextOverflow.ellipsis),
            subtitle: Text(
              [
                if (user.fullName.isNotEmpty) user.fullName,
                'Role: ${user.role}',
                if (isMe) 'you',
              ].join(' · '),
              overflow: TextOverflow.ellipsis,
            ),
          ),
          if (canChangeRole || onResend != null || canRemove)
            Padding(
              padding: const EdgeInsets.fromLTRB(8, 0, 8, 4),
              child: Wrap(
                alignment: WrapAlignment.end,
                spacing: 4,
                children: [
                  if (canChangeRole)
                    TextButton(onPressed: onChangeRole, child: const Text('Role')),
                  if (onResend != null)
                    TextButton(onPressed: onResend, child: const Text('Resend')),
                  if (canRemove)
                    TextButton(onPressed: onRemove, child: const Text('Remove')),
                ],
              ),
            ),
        ],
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
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _error = e is ApiException ? e.message : '$e';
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
              decoration: const InputDecoration(labelText: 'Work email', border: OutlineInputBorder()),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _fullName,
              decoration: const InputDecoration(labelText: 'Full name (optional)', border: OutlineInputBorder()),
            ),
            const SizedBox(height: 12),
            DropdownButtonFormField<String>(
              initialValue: _role,
              decoration: const InputDecoration(labelText: 'Role', border: OutlineInputBorder()),
              items: [for (final role in roles) DropdownMenuItem(value: role, child: Text(role))],
              onChanged: _busy ? null : (value) => setState(() => _role = value ?? 'viewer'),
            ),
            if (_error != null) ...[
              const SizedBox(height: 12),
              Text(_error!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
            ],
          ],
        ),
      ),
      actions: [
        TextButton(onPressed: _busy ? null : () => Navigator.of(context).pop(), child: const Text('Cancel')),
        FilledButton(
          onPressed: _busy ? null : _submit,
          child: _busy
              ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))
              : const Text('Create invite'),
        ),
      ],
    );
  }
}