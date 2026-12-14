/// Incident report: one page for the whole case.
///
/// The screen shows the report summary, the counts, each attack path with its
/// steps, the executions and the audit trail in time order. It reads
/// `GET /api/reports/incident`; the Markdown version is on the same data.
library;

import 'package:flutter/material.dart';

import '../api_client.dart';
import '../models.dart';
import '../ui.dart';

class ReportScreen extends StatefulWidget {
  const ReportScreen({super.key, required this.api, this.refreshToken = 0});

  final ApiClient api;

  /// The home shell increments this when the tab is opened, so the report
  /// shows the current data after the analyst approves or runs an action.
  final int refreshToken;

  @override
  State<ReportScreen> createState() => _ReportScreenState();
}

class _ReportScreenState extends State<ReportScreen> {
  late Future<IncidentReport> _future;

  @override
  void initState() {
    super.initState();
    _future = widget.api.fetchIncidentReport();
  }

  @override
  void didUpdateWidget(covariant ReportScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.refreshToken != widget.refreshToken) {
      _future = widget.api.fetchIncidentReport();
    }
  }

  void _reload() {
    setState(() {
      _future = widget.api.fetchIncidentReport();
    });
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Incident report'),
        actions: [
          IconButton(
            tooltip: 'Refresh',
            onPressed: _reload,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: FutureBuilder<IncidentReport>(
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
                    const Icon(Icons.report_off, size: 40),
                    const SizedBox(height: 12),
                    const Text('Cannot load the incident report.'),
                    const SizedBox(height: 6),
                    Text('${snapshot.error}', textAlign: TextAlign.center),
                    const SizedBox(height: 12),
                    FilledButton(onPressed: _reload, child: const Text('Retry')),
                  ],
                ),
              ),
            );
          }
          final report = snapshot.data!;
          return RefreshIndicator(
            onRefresh: () async {
              final future = widget.api.fetchIncidentReport();
              setState(() => _future = future);
              await future;
            },
            child: ListView(
              padding: const EdgeInsets.all(12),
              children: [
                _SummaryCard(report: report),
                const SizedBox(height: 10),
                _CountsCard(report: report),
                const SizedBox(height: 10),
                _PathsCard(report: report),
                const SizedBox(height: 10),
                _ExecutionsCard(report: report),
                const SizedBox(height: 10),
                _AuditCard(report: report),
                const SizedBox(height: 16),
              ],
            ),
          );
        },
      ),
    );
  }
}

class _SummaryCard extends StatelessWidget {
  const _SummaryCard({required this.report});

  final IncidentReport report;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              report.title,
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 4),
            Text(
              'Built ${formatTimestamp(report.generatedAt)}',
              style: Theme.of(context).textTheme.labelSmall,
            ),
            const SizedBox(height: 10),
            Text(report.summary),
            const SizedBox(height: 10),
            const Wrap(
              spacing: 8,
              runSpacing: 4,
              children: [
                _Tag(
                  icon: Icons.science_outlined,
                  label: 'Executor: simulated',
                ),
                _Tag(
                  icon: Icons.hourglass_empty,
                  label: 'Dry run by default',
                ),
              ],
            ),
            if (report.startTime != null && report.endTime != null) ...[
              const SizedBox(height: 8),
              Text(
                'Time range: ${formatTimestamp(report.startTime!)} '
                'to ${formatTimestamp(report.endTime!)}',
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _Tag extends StatelessWidget {
  const _Tag({required this.icon, required this.label});

  final IconData icon;
  final String label;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      decoration: BoxDecoration(
        color: Colors.black.withValues(alpha: 0.05),
        borderRadius: BorderRadius.circular(6),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 14),
          const SizedBox(width: 4),
          Text(label, style: const TextStyle(fontSize: 11)),
        ],
      ),
    );
  }
}

class _CountsCard extends StatelessWidget {
  const _CountsCard({required this.report});

  final IncidentReport report;

  @override
  Widget build(BuildContext context) {
    final items = [
      ('Events', 'events'),
      ('Anomalies', 'anomalies'),
      ('Attack paths', 'attack_paths'),
      ('Proposals', 'proposals'),
      ('Executions', 'executions'),
      ('Audit rows', 'audit_rows'),
    ];
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Counts', style: Theme.of(context).textTheme.titleSmall),
            const SizedBox(height: 10),
            Wrap(
              spacing: 18,
              runSpacing: 10,
              children: [
                for (final item in items)
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '${report.counts[item.$2] ?? 0}',
                        style: Theme.of(context)
                            .textTheme
                            .titleMedium
                            ?.copyWith(fontWeight: FontWeight.w700),
                      ),
                      Text(
                        item.$1,
                        style: Theme.of(context).textTheme.labelSmall,
                      ),
                    ],
                  ),
              ],
            ),
            const Divider(height: 22),
            Text(
              'Decisions: '
              '${report.decisionCounts['pending'] ?? 0} pending, '
              '${report.decisionCounts['approved'] ?? 0} approved, '
              '${report.decisionCounts['rejected'] ?? 0} rejected, '
              '${report.decisionCounts['executed'] ?? 0} executed.',
              style: Theme.of(context).textTheme.bodySmall,
            ),
            const SizedBox(height: 4),
            Text(
              'Executions: '
              '${report.executionCounts['succeeded'] ?? 0} succeeded, '
              '${report.executionCounts['failed'] ?? 0} failed, '
              '${report.executionCounts['dry_run'] ?? 0} dry run.',
              style: Theme.of(context).textTheme.bodySmall,
            ),
            if (report.bySeverity.isNotEmpty) ...[
              const SizedBox(height: 8),
              Text(
                'Findings by severity: '
                '${report.bySeverity.entries.where((e) => e.value > 0).map((e) => '${e.value} ${e.key}').join(', ')}.',
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _PathsCard extends StatelessWidget {
  const _PathsCard({required this.report});

  final IncidentReport report;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Attack paths (${report.paths.length})',
              style: Theme.of(context).textTheme.titleSmall,
            ),
            const SizedBox(height: 6),
            if (report.paths.isEmpty)
              const Text('No attack paths were linked.')
            else
              for (final path in report.paths) _PathBlock(path: path),
          ],
        ),
      ),
    );
  }
}

class _PathBlock extends StatelessWidget {
  const _PathBlock({required this.path});

  final ReportPath path;

  @override
  Widget build(BuildContext context) {
    final color = severityColor(path.severity);
    return Padding(
      padding: const EdgeInsets.only(top: 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  path.title,
                  style: Theme.of(context)
                      .textTheme
                      .titleSmall
                      ?.copyWith(fontWeight: FontWeight.w700),
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  color: color.withValues(alpha: 0.12),
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(color: color.withValues(alpha: 0.5)),
                ),
                child: Text(
                  '${path.riskScore.toStringAsFixed(0)} ${path.severity.toUpperCase()}',
                  style: TextStyle(
                    color: color,
                    fontWeight: FontWeight.w700,
                    fontSize: 11,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 2),
          Text(
            '${path.stepCount} steps - ${formatTimestamp(path.startTime)} '
            'to ${formatTimestamp(path.endTime)}',
            style: Theme.of(context).textTheme.labelSmall,
          ),
          const SizedBox(height: 6),
          for (final step in path.steps)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 4),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  CircleAvatar(
                    radius: 10,
                    backgroundColor: color.withValues(alpha: 0.15),
                    child: Text(
                      '${step.stepOrder}',
                      style: TextStyle(fontSize: 10, color: color),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          '${step.techniqueId} ${step.techniqueName}',
                          style: const TextStyle(
                            fontWeight: FontWeight.w600,
                            fontSize: 13,
                          ),
                        ),
                        Text(
                          '${step.entityType}:${step.entityKey} - '
                          '${formatTimestamp(step.occurredAt)}',
                          style: Theme.of(context).textTheme.labelSmall,
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          const Divider(height: 18),
        ],
      ),
    );
  }
}

class _ExecutionsCard extends StatelessWidget {
  const _ExecutionsCard({required this.report});

  final IncidentReport report;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Executions (${report.executions.length})',
              style: Theme.of(context).textTheme.titleSmall,
            ),
            const SizedBox(height: 6),
            if (report.executions.isEmpty)
              const Text('No action was executed.')
            else
              for (final execution in report.executions)
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 5),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(
                        execution.success
                            ? Icons.verified_outlined
                            : Icons.error_outline,
                        size: 18,
                        color: execution.success
                            ? const Color(0xFF2E7D32)
                            : const Color(0xFFB3261E),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'Proposal #${execution.proposalId} - '
                              '${execution.status}'
                              '${execution.dryRun ? ' (dry run)' : ' (simulated)'}',
                              style: const TextStyle(
                                fontWeight: FontWeight.w600,
                                fontSize: 13,
                              ),
                            ),
                            Text(
                              execution.message,
                              style: Theme.of(context).textTheme.bodySmall,
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
          ],
        ),
      ),
    );
  }
}

class _AuditCard extends StatelessWidget {
  const _AuditCard({required this.report});

  final IncidentReport report;

  @override
  Widget build(BuildContext context) {
    final rows = report.auditTrail;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Audit trail (${rows.length})',
              style: Theme.of(context).textTheme.titleSmall,
            ),
            const SizedBox(height: 6),
            if (rows.isEmpty)
              const Text('No activity yet.')
            else
              for (final row in rows)
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 4),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(
                        row.kind == 'execution'
                            ? Icons.play_circle_outline
                            : Icons.history,
                        size: 17,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'Proposal #${row.proposalId}: ${row.action}',
                              style: const TextStyle(
                                fontWeight: FontWeight.w600,
                                fontSize: 13,
                              ),
                            ),
                            Text(
                              '${row.actor} - ${formatTimestamp(row.time)}',
                              style: Theme.of(context).textTheme.labelSmall,
                            ),
                            if (row.detail != null && row.detail!.isNotEmpty)
                              Text(
                                row.detail!,
                                style: Theme.of(context).textTheme.bodySmall,
                              ),
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
          ],
        ),
      ),
    );
  }
}
