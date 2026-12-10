/// Footprint screen: every entity and the size of its learned footprint.
library;

import 'package:flutter/material.dart';

import '../api_client.dart';
import '../models.dart';
import '../ui.dart';
import 'footprint_detail_screen.dart';

class FootprintListScreen extends StatefulWidget {
  const FootprintListScreen({super.key, required this.api});

  final ApiClient api;

  @override
  State<FootprintListScreen> createState() => _FootprintListScreenState();
}

class _FootprintListScreenState extends State<FootprintListScreen> {
  late Future<List<FootprintSummary>> _future;

  @override
  void initState() {
    super.initState();
    _future = widget.api.fetchFootprints();
  }

  void _reload() {
    setState(() {
      _future = widget.api.fetchFootprints();
    });
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Footprint'),
        actions: [
          IconButton(
            tooltip: 'Refresh',
            onPressed: _reload,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: FutureBuilder<List<FootprintSummary>>(
        future: _future,
        builder: (context, snapshot) {
          if (snapshot.connectionState == ConnectionState.waiting) {
            return const Center(child: CircularProgressIndicator());
          }
          if (snapshot.hasError) {
            return _ErrorState(message: '${snapshot.error}', onRetry: _reload);
          }
          final entities = snapshot.data ?? const <FootprintSummary>[];
          if (entities.isEmpty) {
            return const Center(
              child: Text('No footprint yet. Run the engine first.'),
            );
          }
          return RefreshIndicator(
            onRefresh: () async {
              final future = widget.api.fetchFootprints();
              setState(() => _future = future);
              await future;
            },
            child: ListView.separated(
              padding: const EdgeInsets.all(12),
              itemCount: entities.length,
              separatorBuilder: (_, __) => const SizedBox(height: 8),
              itemBuilder: (context, index) {
                final entity = entities[index];
                return _EntityCard(
                  entity: entity,
                  onTap: () {
                    Navigator.of(context).push(
                      MaterialPageRoute<void>(
                        builder: (_) => FootprintDetailScreen(
                          api: widget.api,
                          entityKey: entity.entityKey,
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

class _EntityCard extends StatelessWidget {
  const _EntityCard({required this.entity, required this.onTap});

  final FootprintSummary entity;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final hasNew = entity.newEdges > 0;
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
                      entity.entityKey,
                      style: const TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 15,
                        fontWeight: FontWeight.w600,
                      ),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                  if (hasNew)
                    Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 3,
                      ),
                      decoration: BoxDecoration(
                        color: severityColor('critical').withValues(alpha: 0.12),
                        borderRadius: BorderRadius.circular(6),
                        border: Border.all(
                          color: severityColor('critical').withValues(alpha: 0.5),
                        ),
                      ),
                      child: Text(
                        '${entity.newEdges} NEW',
                        style: TextStyle(
                          color: severityColor('critical'),
                          fontWeight: FontWeight.w700,
                          fontSize: 11,
                        ),
                      ),
                    ),
                ],
              ),
              const SizedBox(height: 6),
              Text(
                '${entity.entityType} • ${entity.knownEdges} known of '
                '${entity.totalEdges} edges',
                style: Theme.of(context).textTheme.bodySmall,
              ),
              const SizedBox(height: 6),
              Text(
                'Last seen ${formatTimestamp(entity.lastSeen)}',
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
