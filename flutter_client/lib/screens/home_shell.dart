import 'package:flutter/material.dart';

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

  bool get canManageUsers => widget.me.can('manage_users');
  bool get canManageConnectors =>
      widget.me.can('manage_connectors') || widget.me.can('manage_users');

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
    final screens = <Widget>[
      AnomalyListScreen(api: widget.api),
      ApprovalQueueScreen(api: widget.api),
      FootprintListScreen(api: widget.api),
      AttackPathListScreen(api: widget.api),
      ReportScreen(api: widget.api),
    ];
    return Scaffold(
      appBar: AppBar(
        title: Row(
          children: [
            const Icon(Icons.shield_outlined),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                widget.me.organisation.name,
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ],
        ),
        actions: [
          PopupMenuButton<String>(
            onSelected: (value) {
              if (value == 'team') _openTeam();
              if (value == 'datasources') _openDataSources();
              if (value == 'connectors') _openConnectors();
              if (value == 'settings') _openSettings();
              if (value == 'signout') widget.onSignOut();
            },
            itemBuilder: (_) => [
              PopupMenuItem<String>(
                value: 'profile',
                enabled: false,
                child: Text(widget.me.user.email),
              ),
              if (canManageUsers)
                const PopupMenuItem<String>(
                  value: 'team',
                  child: ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    leading: Icon(Icons.group_outlined),
                    title: Text('Team'),
                  ),
                ),
              if (canManageUsers)
                const PopupMenuItem<String>(
                  value: 'datasources',
                  child: ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    leading: Icon(Icons.storage_outlined),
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
              const PopupMenuDivider(),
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
          ),
        ],
      ),
      body: screens[_index],
      bottomNavigationBar: NavigationBar(
        selectedIndex: _index,
        onDestinationSelected: (i) => setState(() => _index = i),
        destinations: const [
          NavigationDestination(icon: Icon(Icons.warning_amber_outlined), label: 'Anomalies'),
          NavigationDestination(icon: Icon(Icons.fact_check_outlined), label: 'Approvals'),
          NavigationDestination(icon: Icon(Icons.hub_outlined), label: 'Footprint'),
          NavigationDestination(icon: Icon(Icons.route_outlined), label: 'Paths'),
          NavigationDestination(icon: Icon(Icons.description_outlined), label: 'Report'),
        ],
      ),
    );
  }
}
