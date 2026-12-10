/// Attack Paths screen: linked chains of findings, highest risk first.
library;

import 'package:flutter/material.dart';

import '../api_client.dart';
import '../models.dart';
import '../ui.dart';
import 'attack_path_detail_screen.dart';

class AttackPathListScreen extends StatefulWidget {
  const AttackPathListScreen({super.key, required this.api});

  final ApiClient api;

  @override
  State<AttackPathListScreen> createState() => _AttackPathListScreenState();
}

class _AttackPathListScreenState extends State<AttackPathListScreen> {
  late Future<List<AttackPathSummary>> _future;

  @override
  void initState() {
    super.initState();
    _future = widget.api.fetchAttackPaths();
  }

  void _reload() {
    setState(() {
      _future = widget.api.fetchAttackPaths();
    });
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Attack Paths'),
        actions: [
          IconButton(
            tooltip: 'Refresh',
            onPressed: _reload,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: FutureBuilder<List<AttackPathSummary>>(
        future: _future,
        builder: (context, snapshot) {
          if (snapshot.connectionState == ConnectionState.waiting) {
            return const Center(child: CircularProgressIndicator());
          }
          if (snapshot.hasError) {
            return Center(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Icon(Icons.cloud_off, size: 40),
                    const SizedBox(height: 12),
                    const Text('Cannot reach the TRACEGUARD API.'),
                    const SizedBox(height: 6),
                    Text('${snapshot.error}', textAlign: TextAlign.center),
                    const SizedBox(height: 12),
                    FilledButton(onPressed: _reload, child: const Text('Retry')),
                  ],
                ),
              ),
            );
          }
          final paths = snapshot.data ?? const <AttackPathSummary>[];
          if (paths.isEmpty) {
            return const Center(
              child: Text('No attack path yet. Run the engine first.'),
            );
          }
          return RefreshIndicator(
            onRefresh: () async {
              final future = widget.api.fetchAttackPaths();
              setState(() => _future = future);
              await future;
            },
            child: ListView.separated(
              padding: const EdgeInsets.all(12),
              itemCount: paths.length,
              separatorBuilder: (_, __) => const SizedBox(height: 8),
              itemBuilder: (context, index) {
                final path = paths[index];
                return _PathCard(
                  path: path,
                  onTap: () {
                    Navigator.of(context).push(
                      MaterialPageRoute<void>(
                        builder: (_) => AttackPathDetailScreen(
                          api: widget.api,
                          pathId: path.id,
                        ),
                      ),
                    );
                  },
                );
              },
            ),
          );
        },
      ),
    );
  }
}

class _PathCard extends StatelessWidget {
  const _PathCard({required this.path, required this.onTap});

  final AttackPathSummary path;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final color = severityColor(path.severity);
    return Card(
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        child: Padding(
          padding: const EdgeInsets.all(14),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text(
                      path.title,
                      style: const TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 3,
                    ),
                    decoration: BoxDecoration(
                      color: color.withValues(alpha: 0.12),
                      borderRadius: BorderRadius.circular(6),
                      border: Border.all(color: color.withValues(alpha: 0.5)),
                    ),
                    child: Text(
                      path.severity.toUpperCase(),
                      style: TextStyle(
                        color: color,
                        fontWeight: FontWeight.w700,
                        fontSize: 11,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 6),
              Text(
                'Risk ${path.riskScore.toStringAsFixed(0)} • '
                '${path.stepCount} steps • ${path.status}',
                style: Theme.of(context).textTheme.bodySmall,
              ),
              const SizedBox(height: 6),
              Text(
                path.techniques.isEmpty
                    ? 'No technique'
                    : path.techniques.join(' → '),
                style: const TextStyle(
                  fontFamily: 'monospace',
                  fontSize: 12,
                ),
              ),
              const SizedBox(height: 6),
              Text(
                '${formatTimestamp(path.startTime)} → '
                '${formatTimestamp(path.endTime)}',
                style: Theme.of(context).textTheme.labelSmall,
              ),
            ],
          ),
        ),
      ),
    );
  }
}
