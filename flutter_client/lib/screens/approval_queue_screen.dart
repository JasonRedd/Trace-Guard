/// Approval queue: pending containment actions with approve and reject.
///
/// The queue shows what the engine proposed. Nothing is executed here. A
/// decision only records the analyst's choice and appends an audit row.
library;

import 'package:flutter/material.dart';

import '../api_client.dart';
import '../models.dart';
import '../ui.dart';
import 'proposal_detail_screen.dart';

class ApprovalQueueScreen extends StatefulWidget {
  const ApprovalQueueScreen({super.key, required this.api});

  final ApiClient api;

  @override
  State<ApprovalQueueScreen> createState() => _ApprovalQueueScreenState();
}

class _ApprovalQueueScreenState extends State<ApprovalQueueScreen> {
  late Future<List<ProposedAction>> _future;
  int? _busyId;

  @override
  void initState() {
    super.initState();
    _future = widget.api.fetchProposals();
  }

  void _reload() {
    setState(() {
      _future = widget.api.fetchProposals();
    });
  }

  Future<void> _approve(ProposedAction proposal) async {
    setState(() => _busyId = proposal.id);
    try {
      await widget.api.approveProposal(proposal.id);
      if (!mounted) return;
      _showMessage('Approved: ${proposal.title} ${proposal.target}');
      _reload();
    } catch (error) {
      if (!mounted) return;
      _showMessage('Could not approve: $error');
    } finally {
      if (mounted) setState(() => _busyId = null);
    }
  }

  Future<void> _reject(ProposedAction proposal) async {
    final note = await showDialog<String>(
      context: context,
      builder: (context) => const _RejectDialog(),
    );
    if (note == null || !mounted) return;

    setState(() => _busyId = proposal.id);
    try {
      await widget.api.rejectProposal(proposal.id, note: note);
      if (!mounted) return;
      _showMessage('Rejected: ${proposal.title} ${proposal.target}');
      _reload();
    } catch (error) {
      if (!mounted) return;
      _showMessage('Could not reject: $error');
    } finally {
      if (mounted) setState(() => _busyId = null);
    }
  }

  void _showMessage(String message) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(message)),
    );
  }

  void _openDetail(ProposedAction proposal) {
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => ProposalDetailScreen(
          api: widget.api,
          proposalId: proposal.id,
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Approval queue'),
        actions: [
          IconButton(
            tooltip: 'Refresh',
            onPressed: _reload,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: FutureBuilder<List<ProposedAction>>(
        future: _future,
        builder: (context, snapshot) {
          if (snapshot.connectionState == ConnectionState.waiting) {
            return const Center(child: CircularProgressIndicator());
          }
          if (snapshot.hasError) {
            return _QueueError(message: '${snapshot.error}', onRetry: _reload);
          }
          final proposals = snapshot.data ?? const <ProposedAction>[];
          if (proposals.isEmpty) {
            return const Center(
              child: Padding(
                padding: EdgeInsets.all(24),
                child: Text('No pending proposals. The queue is clear.'),
              ),
            );
          }
          return RefreshIndicator(
            onRefresh: () async {
              final future = widget.api.fetchProposals();
              setState(() => _future = future);
              await future;
            },
            child: ListView.separated(
              padding: const EdgeInsets.all(12),
              itemCount: proposals.length,
              separatorBuilder: (_, __) => const SizedBox(height: 8),
              itemBuilder: (context, index) {
                final proposal = proposals[index];
                return _ProposalCard(
                  proposal: proposal,
                  busy: _busyId == proposal.id,
                  onTap: () => _openDetail(proposal),
                  onApprove: () => _approve(proposal),
                  onReject: () => _reject(proposal),
                );
              },
            ),
          );
        },
      ),
    );
  }
}

class _ProposalCard extends StatelessWidget {
  const _ProposalCard({
    required this.proposal,
    required this.busy,
    required this.onTap,
    required this.onApprove,
    required this.onReject,
  });

  final ProposedAction proposal;
  final bool busy;
  final VoidCallback onTap;
  final VoidCallback onApprove;
  final VoidCallback onReject;

  @override
  Widget build(BuildContext context) {
    final color = severityColor(proposal.riskLevel);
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
                      proposal.riskLevel.toUpperCase(),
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
                      proposal.title,
                      style: Theme.of(context).textTheme.titleSmall,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                  Text(
                    '#${proposal.id}',
                    style: Theme.of(context).textTheme.labelSmall,
                  ),
                ],
              ),
              const SizedBox(height: 8),
              Text(
                proposal.target,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
              ),
              const SizedBox(height: 6),
              Text(
                proposal.description,
                style: Theme.of(context).textTheme.bodySmall,
              ),
              const SizedBox(height: 4),
              Text(
                'Anomaly #${proposal.anomalyId} - ${formatTimestamp(proposal.createdAt)}',
                style: Theme.of(context).textTheme.labelSmall,
              ),
              const SizedBox(height: 10),
              if (busy)
                const Padding(
                  padding: EdgeInsets.symmetric(vertical: 6),
                  child: LinearProgressIndicator(),
                )
              else
                Row(
                  children: [
                    FilledButton.icon(
                      onPressed: onApprove,
                      icon: const Icon(Icons.check, size: 18),
                      label: const Text('Approve'),
                    ),
                    const SizedBox(width: 8),
                    OutlinedButton.icon(
                      onPressed: onReject,
                      icon: const Icon(Icons.close, size: 18),
                      label: const Text('Reject'),
                    ),
                  ],
                ),
            ],
          ),
        ),
      ),
    );
  }
}

class _RejectDialog extends StatefulWidget {
  const _RejectDialog();

  @override
  State<_RejectDialog> createState() => _RejectDialogState();
}

class _RejectDialogState extends State<_RejectDialog> {
  final _controller = TextEditingController();
  String? _error;

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _submit() {
    final note = _controller.text.trim();
    if (note.isEmpty) {
      setState(() => _error = 'A note is required to reject a proposal.');
      return;
    }
    Navigator.of(context).pop(note);
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Reject proposal'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const Text('Say why this action is not needed.'),
          const SizedBox(height: 12),
          TextField(
            controller: _controller,
            autofocus: true,
            maxLines: 3,
            decoration: InputDecoration(
              labelText: 'Analyst note',
              errorText: _error,
              border: const OutlineInputBorder(),
            ),
            onChanged: (_) {
              if (_error != null) setState(() => _error = null);
            },
          ),
        ],
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(onPressed: _submit, child: const Text('Reject')),
      ],
    );
  }
}

class _QueueError extends StatelessWidget {
  const _QueueError({required this.message, required this.onRetry});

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
            const Text('Cannot load the approval queue.'),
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
