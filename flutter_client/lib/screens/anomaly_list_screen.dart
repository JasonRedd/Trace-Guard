/// Anomaly list screen: severity filters, rescore action and the list itself.
library;

import 'package:flutter/material.dart';

import '../api_client.dart';
import '../models.dart';
import '../ui.dart';
import 'anomaly_detail_screen.dart';

class AnomalyListScreen extends StatefulWidget {
  const AnomalyListScreen({super.key, required this.api});

  final ApiClient api;

  @override
  State<AnomalyListScreen> createState() => _AnomalyListScreenState();
}

class _AnomalyListScreenState extends State<AnomalyListScreen> {
  static const _filters = <String?>[null, 'critical', 'high', 'medium', 'low'];

  late Future<List<Anomaly>> _future;
  String? _severity;
  bool _runningEngine = false;

  @override
  void initState() {
    super.initState();
    _future = widget.api.fetchAnomalies();
  }

  void _reload() {
    setState(() {
      _future = widget.api.fetchAnomalies(severity: _severity);
    });
  }

  Future<void> _runEngine() async {
    setState(() => _runningEngine = true);
    try {
      final found = await widget.api.runEngine();
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Engine run complete: $found anomalies.')),
      );
      _reload();
    } catch (error) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Could not run the engine: $error')),
      );
    } finally {
      if (mounted) setState(() => _runningEngine = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('TRACEGUARD'),
        actions: [
          IconButton(
            tooltip: 'Rescore events',
            onPressed: _runningEngine ? null : _runEngine,
            icon: _runningEngine
                ? const SizedBox(
                    width: 20,
                    height: 20,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Icon(Icons.play_circle_outline),
          ),
          IconButton(
            tooltip: 'Refresh',
            onPressed: _reload,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: Column(
        children: [
          _FilterBar(
            selected: _severity,
            onSelected: (value) {
              _severity = value;
              _reload();
            },
          ),
          Expanded(
            child: FutureBuilder<List<Anomaly>>(
              future: _future,
              builder: (context, snapshot) {
                if (snapshot.connectionState == ConnectionState.waiting) {
                  return const Center(child: CircularProgressIndicator());
                }
                if (snapshot.hasError) {
                  return _ErrorState(
                    message: '${snapshot.error}',
                    onRetry: _reload,
                  );
                }
                final anomalies = snapshot.data ?? const <Anomaly>[];
                if (anomalies.isEmpty) {
                  return const Center(
                    child: Text('No anomalies for this filter.'),
                  );
                }
                return RefreshIndicator(
                  onRefresh: () async {
                    final future = widget.api.fetchAnomalies(severity: _severity);
                    setState(() => _future = future);
                    await future;
                  },
                  child: ListView.separated(
                    padding: const EdgeInsets.all(12),
                    itemCount: anomalies.length,
                    separatorBuilder: (_, __) => const SizedBox(height: 8),
                    itemBuilder: (context, index) => _AnomalyCard(
                      anomaly: anomalies[index],
                      onTap: () {
                        Navigator.of(context).push(
                          MaterialPageRoute<void>(
                            builder: (_) => AnomalyDetailScreen(
                              api: widget.api,
                              anomalyId: anomalies[index].id,
                            ),
                          ),
                        );
                      },
                    ),
                  ),
                );
              },
            ),
          ),
        ],
      ),
    );
  }
}

class _FilterBar extends StatelessWidget {
  const _FilterBar({required this.selected, required this.onSelected});

  final String? selected;
  final ValueChanged<String?> onSelected;

  @override
  Widget build(BuildContext context) {
    return SingleChildScrollView(
      scrollDirection: Axis.horizontal,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      child: Row(
        children: [
          for (final filter in _AnomalyListScreenState._filters)
            Padding(
              padding: const EdgeInsets.only(right: 8),
              child: ChoiceChip(
                label: Text(filter == null
                    ? 'All'
                    : filter[0].toUpperCase() + filter.substring(1)),
                selected: selected == filter,
                onSelected: (_) => onSelected(filter),
              ),
            ),
        ],
      ),
    );
  }
}

class _AnomalyCard extends StatelessWidget {
  const _AnomalyCard({required this.anomaly, required this.onTap});

  final Anomaly anomaly;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final color = severityColor(anomaly.severity);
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
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                    decoration: BoxDecoration(
                      color: color.withValues(alpha: 0.12),
                      borderRadius: BorderRadius.circular(6),
                      border: Border.all(color: color.withValues(alpha: 0.5)),
                    ),
                    child: Text(
                      anomaly.severity.toUpperCase(),
                      style: TextStyle(
                        color: color,
                        fontWeight: FontWeight.w700,
                        fontSize: 11,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      anomaly.title,
                      style: Theme.of(context).textTheme.titleSmall,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                  Text(
                    'Score ${anomaly.score.toStringAsFixed(0)}',
                    style: Theme.of(context)
                        .textTheme
                        .labelMedium
                        ?.copyWith(color: color, fontWeight: FontWeight.w700),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              Text(
                '${anomaly.entityType}: ${anomaly.entityKey}',
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5),
              ),
              const SizedBox(height: 6),
              Text(
                anomaly.reason,
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: Theme.of(context).textTheme.bodySmall,
              ),
              const SizedBox(height: 6),
              Text(
                formatTimestamp(anomaly.detectedAt),
                style: Theme.of(context).textTheme.labelSmall,
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _ErrorState extends StatelessWidget {
  const _ErrorState({required this.message, required this.onRetry});

  final String message;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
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
            Text(message, textAlign: TextAlign.center),
            const SizedBox(height: 12),
            FilledButton(onPressed: onRetry, child: const Text('Retry')),
          ],
        ),
      ),
    );
  }
}
