/// TRACEGUARD Flutter client, Milestone 3.
///
/// Tabs for the anomaly list, the approval queue and the footprint view. The
/// queue can approve or reject a proposed containment action, and every
/// proposal has an audit trail. Nothing is executed automatically.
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
