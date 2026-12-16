/// Home shell: five tabs - anomalies, approvals, footprints, paths, report.
///
/// A slim account bar at the top shows the organisation and the signed-in
/// user. Its menu opens the Team screen (admins and owners only) and has the
/// Sign out action. Each screen keeps its own Scaffold, so it looks the same
/// whether it is opened from the tab bar or pushed on top of another screen.
library;

import 'package:flutter/material.dart';

import '../api_client.dart';
import '../models.dart';
import 'anomaly_list_screen.dart';
import 'approval_queue_screen.dart';
import 'attack_path_list_screen.dart';
import 'connectors_screen.dart';
import 'data_sources_screen.dart';
import 'footprint_list_screen.dart';
import 'report_screen.dart';
import 'settings_screen.dart';
import 'team_screen.dart';

class HomeShell extends StatefulWidget {
  const HomeShell({
    super.key,
    required this.api,
    required this.me,
    required this.onSignOut,
  });

  final ApiClient api;
  final MeInfo me;
  final Future<void> Function() onSignOut;

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> {
  int _index = 0;
  int _reportToken = 0;

  void _openTeam() {
    Navigator.of(context).push(
      MaterialPageRoute(
        builder: (_) => TeamScreen(api: widget.api, me: widget.me),
      ),
    );
  }

  void _openDataSources() {
    Navigator.of(context).push(
      MaterialPageRoute(
        builder: (_) => DataSourcesScreen(api: widget.api, me: widget.me),
      ),
    );
  }

  void _openConnectors() {
    Navigator.of(context).push(
      MaterialPageRoute(
        builder: (_) => ConnectorsScreen(api: widget.api, me: widget.me),
      ),
    );
  }

  void _openSettings() {
    Navigator.of(context).push(
      MaterialPageRoute(
        builder: (_) => SettingsScreen(
          api: widget.api,
          me: widget.me,
          onSignOut: widget.onSignOut,
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final canManage = widget.me.can('manage_users');
    final canManageKeys = widget.me.can('manage_ingest_keys');
    final canManageConnectors =
        widget.me.can('manage_connectors') || widget.me.can('manage_users');
    return Scaffold(
      body: Column(
        children: [
          Material(
            color: Colors.white,
            elevation: 1,
            child: SafeArea(
              bottom: false,
              child: Padding(
                padding: const EdgeInsets.fromLTRB(12, 4, 4, 4),
                child: Row(
                  children: [
                    Icon(Icons.shield_outlined, color: theme.colorScheme.primary, size: 22),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        'TRACEGUARD',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: theme.textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.bold,
                          letterSpacing: 1.5,
                        ),
                      ),
                    ),
                    PopupMenuButton<String>(
                      tooltip: 'Account',
                      onSelected: (value) {
                        if (value == 'team') _openTeam();
                        if (value == 'data_sources') _openDataSources();
                        if (value == 'connectors') _openConnectors();
                        if (value == 'settings') _openSettings();
                        if (value == 'signout') widget.onSignOut();
                      },
                      itemBuilder: (context) => [
                        PopupMenuItem<String>(
                          enabled: false,
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              Text(
                                widget.me.user.email,
                                style: theme.textTheme.bodyMedium?.copyWith(
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                              Text(
                                '${widget.me.organisation.name} · ${widget.me.user.role}',
                                style: theme.textTheme.bodySmall,
                              ),
                            ],
                          ),
                        ),
                        const PopupMenuDivider(),
                        if (canManage)
                          const PopupMenuItem<String>(
                            value: 'team',
                            child: ListTile(
                              dense: true,
                              contentPadding: EdgeInsets.zero,
                              leading: Icon(Icons.group_outlined),
                              title: Text('Team'),
                            ),
                          ),
                        if (canManageKeys)
                          const PopupMenuItem<String>(
                            value: 'data_sources',
                            child: ListTile(
                              dense: true,
                              contentPadding: EdgeInsets.zero,
                              leading: Icon(Icons.sensors_outlined),
                              title: Text('Data sources'),
                            ),
                          ),
                        if (canManageConnectors)
                          const PopupMenuItem<String>(
                            value: 'connectors',
                            child: ListTile(
                              dense: true,
                              contentPadding: EdgeInsets.zero,
                              leading: Icon(Icons.link_outlined),
                              title: Text('Connectors'),
                            ),
                          ),
                        const PopupMenuItem<String>(
                          value: 'settings',
                          child: ListTile(
                            dense: true,
                            contentPadding: EdgeInsets.zero,
                            leading: Icon(Icons.settings_outlined),
                            title: Text('Settings'),
                          ),
                        ),
                        const PopupMenuItem<String>(
                          value: 'signout',
                          child: ListTile(
                            dense: true,
                            contentPadding: EdgeInsets.zero,
                            leading: Icon(Icons.logout),
                            title: Text('Sign out'),
                          ),
                        ),
                      ],
                      child: Padding(
                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Icon(Icons.account_circle_outlined, color: theme.colorScheme.primary),
                            const SizedBox(width: 6),
                            ConstrainedBox(
                              constraints: const BoxConstraints(maxWidth: 150),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.end,
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  Text(
                                    widget.me.organisation.name,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: theme.textTheme.labelLarge,
                                  ),
                                  Text(
                                    widget.me.user.email,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: theme.textTheme.labelSmall?.copyWith(
                                      color: Colors.black54,
                                    ),
                                  ),
                                ],
                              ),
                            ),
                            const Icon(Icons.arrow_drop_down, size: 20),
                          ],
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
          Expanded(
            child: MediaQuery.removePadding(
              context: context,
              removeTop: true,
              child: IndexedStack(
                index: _index,
                children: [
                  AnomalyListScreen(api: widget.api),
                  ApprovalQueueScreen(api: widget.api),
                  FootprintListScreen(api: widget.api),
                  AttackPathListScreen(api: widget.api),
                  ReportScreen(api: widget.api, refreshToken: _reportToken),
                ],
              ),
            ),
          ),
        ],
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _index,
        onDestinationSelected: (index) => setState(() {
          _index = index;
          // Opening the report refreshes it, so a new execution shows up.
          if (index == 4) _reportToken++;
        }),
        destinations: const [
          NavigationDestination(
            icon: Icon(Icons.warning_amber_outlined),
            selectedIcon: Icon(Icons.warning_amber),
            label: 'Anomalies',
          ),
          NavigationDestination(
            icon: Icon(Icons.fact_check_outlined),
            selectedIcon: Icon(Icons.fact_check),
            label: 'Approvals',
          ),
          NavigationDestination(
            icon: Icon(Icons.fingerprint_outlined),
            selectedIcon: Icon(Icons.fingerprint),
            label: 'Footprint',
          ),
          NavigationDestination(
            icon: Icon(Icons.route_outlined),
            selectedIcon: Icon(Icons.route),
            label: 'Paths',
          ),
          NavigationDestination(
            icon: Icon(Icons.description_outlined),
            selectedIcon: Icon(Icons.description),
            label: 'Report',
          ),
        ],
      ),
    );
  }
}
