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
  late Future<ProposalDetail> _proposalFuture;
  late Future<ProposalExecutionState> _executionFuture;
  late Future<List<AvailableConnector>> _connectorsFuture;
  int? _selectedConnectorId;
  bool _running = false;

  @override
  void initState() {
    super.initState();
    _proposalFuture = widget.api.fetchProposal(widget.proposalId);
    _executionFuture = widget.api.fetchProposalExecution(widget.proposalId);
    _connectorsFuture = widget.api.fetchAvailableConnectors();
  }

  void _reload() {
    setState(() {
      _proposalFuture = widget.api.fetchProposal(widget.proposalId);
      _executionFuture = widget.api.fetchProposalExecution(widget.proposalId);
      _connectorsFuture = widget.api.fetchAvailableConnectors();
    });
  }

  Future<void> _run(ProposalDetail detail) async {
    setState(() => _running = true);
    try {
      final execution = await widget.api.executeProposal(
        widget.proposalId,
        connectorId: _selectedConnectorId,
      );
      if (!mounted) return;
      _reload();
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            execution.success
                ? '${execution.dryRun ? "Dry run" : (execution.connectorType == null ? "Simulated run" : "Real run")} done: ${execution.message}'
                : 'Execution failed: ${execution.message}',
          ),
        ),
      );
    } catch (error) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Could not execute: $error')),
      );
    } finally {
      if (mounted) setState(() => _running = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Proposal and audit trail')),
      body: FutureBuilder<ProposalDetail>(
        future: _proposalFuture,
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
              _ExecutionSection(
                api: widget.api,
                proposal: detail.proposal,
                executionFuture: _executionFuture,
                connectorsFuture: _connectorsFuture,
                selectedConnectorId: _selectedConnectorId,
                running: _running,
                onSelectConnector: (id) => setState(() => _selectedConnectorId = id),
                onRun: () => _run(detail),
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

class _ExecutionSection extends StatelessWidget {
  const _ExecutionSection({
    required this.api,
    required this.proposal,
    required this.executionFuture,
    required this.connectorsFuture,
    required this.selectedConnectorId,
    required this.running,
    required this.onSelectConnector,
    required this.onRun,
  });

  final ApiClient api;
  final ProposedAction proposal;
  final Future<ProposalExecutionState> executionFuture;
  final Future<List<AvailableConnector>> connectorsFuture;
  final int? selectedConnectorId;
  final bool running;
  final ValueChanged<int?> onSelectConnector;
  final VoidCallback onRun;

  @override
  Widget build(BuildContext context) {
    return _Section(
      title: 'Execution',
      child: FutureBuilder<ProposalExecutionState>(
        future: executionFuture,
        builder: (context, snapshot) {
          if (snapshot.connectionState == ConnectionState.waiting) {
            return const Center(child: CircularProgressIndicator());
          }
          final state = snapshot.data;
          final executed = state?.executed ?? false;
          final execution = state?.execution;
          return Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (executed && execution != null) ...[
                _Line('Status', execution.status),
                _Line(
                  'Mode',
                  execution.dryRun
                      ? 'Dry run'
                      : (execution.connectorType == null
                          ? 'Simulated run'
                          : 'Real run'),
                ),
                _Line('Connector', execution.connectorName ?? 'Simulated executor'),
                _Line('Executed by', execution.executedBy),
                _Line('Message', execution.message),
                if (execution.error != null && execution.error!.isNotEmpty)
                  _Line('Error', execution.error!),
              ] else ...[
                Text(
                  proposal.isApproved
                      ? 'Approved. Choose a connector (or leave empty for the '
                          'simulated executor) and run the action.'
                      : 'Approve the proposal before you can run it.',
                ),
                const SizedBox(height: 8),
                if (proposal.isApproved) ...[
                  FutureBuilder<List<AvailableConnector>>(
                    future: connectorsFuture,
                    builder: (context, csnapshot) {
                      final connectors =
                          csnapshot.data ?? const <AvailableConnector>[];
                      if (connectors.isEmpty) {
                        return const Text(
                          'No enabled connectors. The simulated executor will run.',
                          style: TextStyle(fontSize: 12),
                        );
                      }
                      return DropdownButtonFormField<int?>(
                        value: selectedConnectorId,
                        decoration: const InputDecoration(
                          labelText: 'Connector (optional)',
                          border: OutlineInputBorder(),
                        ),
                        items: [
                          const DropdownMenuItem<int?>(
                            value: null,
                            child: Text('Simulated executor'),
                          ),
                          for (final c in connectors)
                            DropdownMenuItem<int?>(
                              value: c.id,
                              child: Text('${c.name} (${c.type})'),
                            ),
                        ],
                        onChanged: onSelectConnector,
                      );
                    },
                  ),
                  const SizedBox(height: 8),
                  if (running)
                    const LinearProgressIndicator()
                  else
                    FilledButton.icon(
                      onPressed: onRun,
                      icon: const Icon(Icons.play_arrow, size: 18),
                      label: const Text('Run action'),
                    ),
                ],
              ],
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
