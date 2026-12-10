/// TRACEGUARD Flutter client, Milestone 4.
///
/// Tabs for the anomaly list, the approval queue, the footprint view and the
/// attack paths. The queue can approve or reject a proposed containment
/// action, and every proposal has an audit trail. An attack path draws its
/// chain as a vertical timeline. Nothing is executed automatically.
library;

import 'package:flutter/material.dart';

import 'api_client.dart';
import 'screens/home_shell.dart';

void main() {
  runApp(const TraceguardApp());
}

class TraceguardApp extends StatelessWidget {
  const TraceguardApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'TRACEGUARD',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        useMaterial3: true,
        colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xFF3355CC)),
        scaffoldBackgroundColor: const Color(0xFFF6F7FB),
      ),
      home: HomeShell(api: ApiClient()),
    );
  }
}
