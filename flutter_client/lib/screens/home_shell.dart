/// Home shell: five tabs - anomalies, approvals, footprints, paths, report.
///
/// Each screen keeps its own Scaffold, so it looks the same whether it is
/// opened from the tab bar or pushed on top of another screen.
library;

import 'package:flutter/material.dart';

import '../api_client.dart';
import 'anomaly_list_screen.dart';
import 'approval_queue_screen.dart';
import 'attack_path_list_screen.dart';
import 'footprint_list_screen.dart';
import 'report_screen.dart';

class HomeShell extends StatefulWidget {
  const HomeShell({super.key, required this.api});

  final ApiClient api;

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> {
  int _index = 0;
  int _reportToken = 0;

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
          ReportScreen(api: widget.api, refreshToken: _reportToken),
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
