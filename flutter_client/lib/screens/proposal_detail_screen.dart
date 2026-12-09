/// Proposal detail: the action, the decision state and the audit trail.
library;

import 'package:flutter/material.dart';

import '../api_client.dart';
import '../models.dart';
import '../ui.dart';

class ProposalDetailScreen extends StatefulWidget {
  const ProposalDetailScreen({
    super.key,
    required this.api,
    required this.proposalId,
  });

  final ApiClient api;
  final int proposalId;

  @override
  State<ProposalDetailScreen> createState() => _ProposalDetailScreenState();
}

class _ProposalDetailScreenState extends State<ProposalDetailScreen> {
  late Future<ProposalDetail> _future;

  @override
  void initState() {
    super.initState();
    _future = widget.api.fetchProposal(widget.proposalId);
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Proposal and audit trail')),
      body: FutureBuilder<ProposalDetail>(
        future: _future,
        builder: (context, snapshot) {
          if (snapshot.connectionState == ConnectionState.waiting) {
            return const Center(child: CircularProgressIndicator());
          }
          if (snapshot.hasError) {
            return Center(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Text('Could not load this proposal: ${snapshot.error}'),
              ),
            );
          }
          final detail = snapshot.data!;
          return ListView(
            padding: const EdgeInsets.all(16),
            children: [
              _ProposalHeader(proposal: detail.proposal),
              const SizedBox(height: 12),
              _Section(
                title: 'Why this action',
                child: Text(detail.proposal.description),
              ),
              const SizedBox(height: 12),
              _Section(
                title: 'Decision',
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    _Line('Status', detail.proposal.status),
                    _Line('Decided by', detail.proposal.decidedBy ?? '-'),
                    _Line(
                      'Decided at',
                      detail.proposal.decidedAt == null
                          ? '-'
                          : formatTimestamp(detail.proposal.decidedAt!),
                    ),
                    _Line('Note', detail.proposal.note ?? '-'),
                  ],
                ),
              ),
              const SizedBox(height: 12),
              _Section(
                title: 'Audit trail (${detail.audit.length})',
                child: Column(
                  children: [
                    for (final entry in detail.audit) _AuditTile(entry: entry),
                  ],
                ),
              ),
            ],
          );
        },
      ),
    );
  }
}

class _ProposalHeader extends StatelessWidget {
  const _ProposalHeader({required this.proposal});

  final ProposedAction proposal;

  @override
  Widget build(BuildContext context) {
    final color = severityColor(proposal.riskLevel);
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
                    proposal.riskLevel.toUpperCase(),
                    style: TextStyle(
                      color: color,
                      fontWeight: FontWeight.w700,
                      fontSize: 11,
                    ),
                  ),
                ),
                const Spacer(),
                Text(
                  proposal.status.toUpperCase(),
                  style: Theme.of(context).textTheme.labelMedium,
                ),
              ],
            ),
            const SizedBox(height: 10),
            Text(proposal.title, style: Theme.of(context).textTheme.titleLarge),
            const SizedBox(height: 4),
            Text(
              proposal.target,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
            ),
            const SizedBox(height: 8),
            Text(
              'Proposal #${proposal.id} - anomaly #${proposal.anomalyId} - '
              'created ${formatTimestamp(proposal.createdAt)}',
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

class _Line extends StatelessWidget {
  const _Line(this.label, this.value);

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 110,
            child: Text(
              label,
              style: Theme.of(context)
                  .textTheme
                  .bodySmall
                  ?.copyWith(fontWeight: FontWeight.w600),
            ),
          ),
          Expanded(child: Text(value)),
        ],
      ),
    );
  }
}

/// One audit row, shown as a small timeline entry.
class _AuditTile extends StatelessWidget {
  const _AuditTile({required this.entry});

  final ProposalAuditEntry entry;

  @override
  Widget build(BuildContext context) {
    final from = entry.fromStatus ?? 'new';
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 5),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Icon(Icons.history, size: 18),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  '$from -> ${entry.toStatus}',
                  style: const TextStyle(fontWeight: FontWeight.w600, fontSize: 13),
                ),
                Text(
                  '${entry.actor} - ${formatTimestamp(entry.createdAt)}',
                  style: Theme.of(context).textTheme.labelSmall,
                ),
                if (entry.note != null && entry.note!.isNotEmpty)
                  Text(
                    entry.note!,
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
