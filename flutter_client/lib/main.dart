/// TRACEGUARD Flutter client, Milestone 5.
///
/// Tabs for the anomaly list, the approval queue, the footprint view, the
/// attack paths and the incident report. The queue can approve or reject a
/// proposed containment action, and an approved action has a Run button that
/// shows its stored result. An attack path draws its chain as a vertical
/// timeline. Nothing runs by itself, and the executor is simulated.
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
