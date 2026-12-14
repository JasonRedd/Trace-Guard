/// Approval queue: proposed containment actions and their execution state.
///
/// The queue shows what the engine proposed. Approving records the decision
/// and adds an audit row; it never runs the action. An approved proposal gets
/// a Run action button, and the card then shows the stored result (dry run,
/// done or failed) with its message. The executor is simulated.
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
  String _filter = 'pending';

  @override
  void initState() {
    super.initState();
    _future = widget.api.fetchProposals(status: _filter);
  }

  void _reload() {
    setState(() {
      _future = widget.api.fetchProposals(status: _filter);
    });
  }

  void _setFilter(String filter) {
    if (_filter == filter) return;
    setState(() {
      _filter = filter;
      _future = widget.api.fetchProposals(status: filter);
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

  Future<void> _execute(ProposedAction proposal) async {
    setState(() => _busyId = proposal.id);
    try {
      final execution = await widget.api.executeProposal(proposal.id);
      if (!mounted) return;
      // Show the card after it runs, so the result stays visible.
      setState(() {
        _filter = 'all';
        _future = widget.api.fetchProposals(status: 'all');
      });
      _showMessage(
        execution.success
            ? '${execution.dryRun ? "Dry run" : "Simulated run"} done: '
                '${execution.message}'
            : 'Execution failed: ${execution.message}',
      );
    } catch (error) {
      if (!mounted) return;
      _showMessage('Could not execute: $error');
      _reload();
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
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 8, 12, 0),
            child: Row(
              children: [
                _FilterChip(
                  label: 'Pending',
                  selected: _filter == 'pending',
                  onTap: () => _setFilter('pending'),
                ),
                const SizedBox(width: 8),
                _FilterChip(
                  label: 'Approved',
                  selected: _filter == 'approved',
                  onTap: () => _setFilter('approved'),
                ),
                const SizedBox(width: 8),
                _FilterChip(
                  label: 'All',
                  selected: _filter == 'all',
                  onTap: () => _setFilter('all'),
                ),
              ],
            ),
          ),
          Expanded(child: _buildList()),
        ],
      ),
    );
  }

  Widget _buildList() {
    return FutureBuilder<List<ProposedAction>>(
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
          return Center(
            child: Padding(
              padding: const EdgeInsets.all(24),
              child: Text(
                _filter == 'pending'
                    ? 'No pending proposals. The queue is clear.'
                    : 'No proposals in this view.',
              ),
            ),
          );
        }
        return RefreshIndicator(
          onRefresh: () async {
            final future = widget.api.fetchProposals(status: _filter);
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
                onExecute: () => _execute(proposal),
              );
            },
          ),
        );
      },
    );
  }
}

class _FilterChip extends StatelessWidget {
  const _FilterChip({
    required this.label,
    required this.selected,
    required this.onTap,
  });

  final String label;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return ChoiceChip(
      label: Text(label),
      selected: selected,
      onSelected: (_) => onTap(),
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
    required this.onExecute,
  });

  final ProposedAction proposal;
  final bool busy;
  final VoidCallback onTap;
  final VoidCallback onApprove;
  final VoidCallback onReject;
  final VoidCallback onExecute;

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
              const SizedBox(height: 8),
              _StatusRow(proposal: proposal),
              const SizedBox(height: 10),
              if (busy)
                const Padding(
                  padding: EdgeInsets.symmetric(vertical: 6),
                  child: LinearProgressIndicator(),
                )
              else
                _actions(),
            ],
          ),
        ),
      ),
    );
  }

  Widget _actions() {
    if (proposal.isApproved) {
      return Row(
        children: [
          FilledButton.icon(
            onPressed: onExecute,
            icon: const Icon(Icons.play_arrow, size: 18),
            label: const Text('Run action'),
          ),
          const SizedBox(width: 8),
          const Expanded(
            child: Text(
              'Simulated. Nothing real is changed.',
              style: TextStyle(fontSize: 11),
            ),
          ),
        ],
      );
    }
    if (proposal.status == 'pending') {
      return Row(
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
      );
    }
    return const SizedBox.shrink();
  }
}

/// Decision state plus the execution state and its message.
class _StatusRow extends StatelessWidget {
  const _StatusRow({required this.proposal});

  final ProposedAction proposal;

  @override
  Widget build(BuildContext context) {
    final state = proposal.executionStatus;
    final IconData icon;
    final Color color;
    if (state == 'failed') {
      icon = Icons.error_outline;
      color = const Color(0xFFB3261E);
    } else if (state == 'succeeded') {
      icon = Icons.verified_outlined;
      color = const Color(0xFF2E7D32);
    } else if (state == 'running') {
      icon = Icons.hourglass_top;
      color = const Color(0xFFB26B00);
    } else {
      icon = Icons.pending_outlined;
      color = const Color(0xFF5F6368);
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Text(
              'Decision: ${proposal.status}',
              style: Theme.of(context).textTheme.labelSmall,
            ),
            const SizedBox(width: 12),
            Icon(icon, size: 15, color: color),
            const SizedBox(width: 4),
            Text(
              'Execution: ${proposal.executionLabel}',
              style: TextStyle(fontSize: 12, color: color, fontWeight: FontWeight.w600),
            ),
          ],
        ),
        if (proposal.executionMessage != null &&
            proposal.executionMessage!.isNotEmpty)
          Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Text(
              proposal.executionMessage!,
              style: Theme.of(context).textTheme.bodySmall,
            ),
          ),
      ],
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
