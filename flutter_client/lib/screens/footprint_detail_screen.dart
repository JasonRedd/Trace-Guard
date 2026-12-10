/// Footprint detail: known edges against new edges for one entity.
library;

import 'package:flutter/material.dart';

import '../api_client.dart';
import '../models.dart';
import '../ui.dart';

class FootprintDetailScreen extends StatefulWidget {
  const FootprintDetailScreen({
    super.key,
    required this.api,
    required this.entityKey,
  });

  final ApiClient api;
  final String entityKey;

  @override
  State<FootprintDetailScreen> createState() => _FootprintDetailScreenState();
}

class _FootprintDetailScreenState extends State<FootprintDetailScreen> {
  late Future<FootprintDetail> _future;

  @override
  void initState() {
    super.initState();
    _future = widget.api.fetchFootprint(widget.entityKey);
  }

  void _reload() {
    setState(() {
      _future = widget.api.fetchFootprint(widget.entityKey);
    });
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: Text(widget.entityKey),
        actions: [
          IconButton(
            tooltip: 'Refresh',
            onPressed: _reload,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: FutureBuilder<FootprintDetail>(
        future: _future,
        builder: (context, snapshot) {
          if (snapshot.connectionState == ConnectionState.waiting) {
            return const Center(child: CircularProgressIndicator());
          }
          if (snapshot.hasError) {
            return Center(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Text('${snapshot.error}', textAlign: TextAlign.center),
              ),
            );
          }
          final detail = snapshot.data;
          if (detail == null) {
            return const Center(child: Text('Footprint not found.'));
          }
          return ListView(
            padding: const EdgeInsets.all(12),
            children: [
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(14),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '${detail.entityType} ${detail.entityKey}',
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 15,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        '${detail.knownCount} known edges • '
                        '${detail.newCount} new edges',
                        style: Theme.of(context).textTheme.bodySmall,
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 16),
              _SectionTitle(
                title: 'New edges',
                count: detail.newEdges.length,
              ),
              if (detail.newEdges.isEmpty)
                const Padding(
                  padding: EdgeInsets.symmetric(vertical: 8),
                  child: Text('No new edges. The footprint is stable.'),
                )
              else
                for (final edge in detail.newEdges) _EdgeTile(edge: edge),
              const SizedBox(height: 16),
              _SectionTitle(
                title: 'Known edges',
                count: detail.knownEdges.length,
              ),
              if (detail.knownEdges.isEmpty)
                const Padding(
                  padding: EdgeInsets.symmetric(vertical: 8),
                  child: Text('No known edges yet.'),
                )
              else
                for (final edge in detail.knownEdges) _EdgeTile(edge: edge),
            ],
          );
        },
      ),
    );
  }
}

class _SectionTitle extends StatelessWidget {
  const _SectionTitle({required this.title, required this.count});

  final String title;
  final int count;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 8, left: 2),
      child: Text(
        '$title ($count)',
        style: Theme.of(context)
            .textTheme
            .titleSmall
            ?.copyWith(fontWeight: FontWeight.w700),
      ),
    );
  }
}

class _EdgeTile extends StatelessWidget {
  const _EdgeTile({required this.edge});

  final FootprintEdge edge;

  @override
  Widget build(BuildContext context) {
    final color = edge.isNew ? severityColor('critical') : severityColor('low');
    final details = edge.edgeKind == 'host_to_destination'
        ? '${formatBytes(edge.totalBytes)} • seen ${edge.count}x '
            '(${edge.learnedCount} learned, ${edge.detectionCount} detected)'
        : 'seen ${edge.count}x (${edge.learnedCount} learned, '
            '${edge.detectionCount} detected)';
    return Card(
      margin: const EdgeInsets.only(bottom: 8),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Container(
                  padding:
                      const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
                  decoration: BoxDecoration(
                    color: color.withValues(alpha: 0.12),
                    borderRadius: BorderRadius.circular(5),
                    border: Border.all(color: color.withValues(alpha: 0.5)),
                  ),
                  child: Text(
                    edge.kindLabel.toUpperCase(),
                    style: TextStyle(
                      color: color,
                      fontSize: 10.5,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    edge.target,
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 13,
                    ),
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(details, style: Theme.of(context).textTheme.bodySmall),
            const SizedBox(height: 4),
            Text(
              'First ${formatTimestamp(edge.firstSeen)} • '
              'last ${formatTimestamp(edge.lastSeen)}',
              style: Theme.of(context).textTheme.labelSmall,
            ),
          ],
        ),
      ),
    );
  }
}
