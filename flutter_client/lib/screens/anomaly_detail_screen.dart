/// Anomaly detail screen: score, reason, evidence and the source event.
library;

import 'dart:convert';

import 'package:flutter/material.dart';

import '../api_client.dart';
import '../models.dart';
import '../ui.dart';

class AnomalyDetailScreen extends StatefulWidget {
  const AnomalyDetailScreen({
    super.key,
    required this.api,
    required this.anomalyId,
  });

  final ApiClient api;
  final int anomalyId;

  @override
  State<AnomalyDetailScreen> createState() => _AnomalyDetailScreenState();
}

class _AnomalyDetailScreenState extends State<AnomalyDetailScreen> {
  late Future<AnomalyDetail> _future;

  @override
  void initState() {
    super.initState();
    _future = widget.api.fetchAnomaly(widget.anomalyId);
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Anomaly evidence')),
      body: FutureBuilder<AnomalyDetail>(
        future: _future,
        builder: (context, snapshot) {
          if (snapshot.connectionState == ConnectionState.waiting) {
            return const Center(child: CircularProgressIndicator());
          }
          if (snapshot.hasError) {
            return Center(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Text('Could not load this anomaly: ${snapshot.error}'),
              ),
            );
          }
          final detail = snapshot.data!;
          return ListView(
            padding: const EdgeInsets.all(16),
            children: [
              _Header(anomaly: detail.anomaly),
              const SizedBox(height: 16),
              _Section(
                title: 'Why it was flagged',
                child: Text(detail.anomaly.reason),
              ),
              const SizedBox(height: 12),
              _Section(
                title: 'Evidence',
                child: Column(
                  children: [
                    for (final entry in detail.evidence.entries)
                      _EvidenceRow(keyName: entry.key, value: entry.value),
                  ],
                ),
              ),
              if (detail.event != null) ...[
                const SizedBox(height: 12),
                _Section(
                  title: 'Source event',
                  child: Column(
                    children: [
                      for (final entry in detail.event!.entries)
                        _EvidenceRow(keyName: entry.key, value: entry.value),
                    ],
                  ),
                ),
              ],
              if (detail.relatedEvents.isNotEmpty) ...[
                const SizedBox(height: 12),
                _Section(
                  title: 'Related events (${detail.relatedEvents.length})',
                  child: Column(
                    children: [
                      for (final event in detail.relatedEvents)
                        ListTile(
                          dense: true,
                          contentPadding: EdgeInsets.zero,
                          leading: const Icon(Icons.article_outlined, size: 18),
                          title: Text(
                            '${event['event_type']}  #${event['id']}',
                            style: const TextStyle(fontSize: 13),
                          ),
                          subtitle: Text('${event['timestamp']}'),
                        ),
                    ],
                  ),
                ),
              ],
            ],
          );
        },
      ),
    );
  }
}

class _Header extends StatelessWidget {
  const _Header({required this.anomaly});

  final Anomaly anomaly;

  @override
  Widget build(BuildContext context) {
    final color = severityColor(anomaly.severity);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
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
                const Spacer(),
                Text(
                  'Score ${anomaly.score.toStringAsFixed(1)} / 100',
                  style: TextStyle(color: color, fontWeight: FontWeight.w700),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Text(anomaly.title, style: Theme.of(context).textTheme.titleLarge),
            const SizedBox(height: 4),
            Text(
              '${anomaly.entityType}: ${anomaly.entityKey}',
              style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
            ),
            const SizedBox(height: 8),
            Text(
              'Detected ${formatTimestamp(anomaly.detectedAt)} - status ${anomaly.status}',
              style: Theme.of(context).textTheme.bodySmall,
            ),
          ],
        ),
      ),
    );
  }
}

class _Section extends StatelessWidget {
  const _Section({required this.title, required this.child});

  final String title;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              title,
              style: Theme.of(context)
                  .textTheme
                  .titleSmall
                  ?.copyWith(fontWeight: FontWeight.w700),
            ),
            const SizedBox(height: 10),
            child,
          ],
        ),
      ),
    );
  }
}

/// One evidence key/value line. Maps and lists are shown as JSON.
class _EvidenceRow extends StatelessWidget {
  const _EvidenceRow({required this.keyName, required this.value});

  final String keyName;
  final dynamic value;

  String get _display {
    if (value == null) return '-';
    if (value is Map || value is List) return const JsonEncoder.withIndent('  ').convert(value);
    return '$value';
  }

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 190,
            child: Text(
              keyName,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
            ),
          ),
          Expanded(
            child: SelectableText(
              _display,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
            ),
          ),
        ],
      ),
    );
  }
}
