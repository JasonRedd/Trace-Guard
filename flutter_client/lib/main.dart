/// TRACEGUARD Flutter client, Milestone 1.
///
/// Two screens: the anomaly list and the anomaly detail with evidence.
/// Detection only - there are no block or contain buttons.
library;

import 'package:flutter/material.dart';

import 'api_client.dart';
import 'screens/anomaly_list_screen.dart';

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
      home: AnomalyListScreen(api: ApiClient()),
    );
  }
}
