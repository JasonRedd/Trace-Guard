/// Home shell: four tabs - anomalies, approvals, footprints and paths.
///
/// Both screens keep their own Scaffold, so they look the same whether they
/// are opened from the tab bar or pushed on top of another screen.
library;

import 'package:flutter/material.dart';

import '../api_client.dart';
import 'anomaly_list_screen.dart';
import 'approval_queue_screen.dart';
import 'attack_path_list_screen.dart';
import 'footprint_list_screen.dart';

class HomeShell extends StatefulWidget {
  const HomeShell({super.key, required this.api});

  final ApiClient api;

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> {
  int _index = 0;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: IndexedStack(
        index: _index,
        children: [
          AnomalyListScreen(api: widget.api),
          ApprovalQueueScreen(api: widget.api),
          FootprintListScreen(api: widget.api),
          AttackPathListScreen(api: widget.api),
        ],
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _index,
        onDestinationSelected: (index) => setState(() => _index = index),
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
        ],
      ),
    );
  }
}
