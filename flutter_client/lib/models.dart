/// Data models that mirror the TRACEGUARD API responses.
library;

/// One scored anomaly from `GET /api/anomalies`.
class Anomaly {
  const Anomaly({
    required this.id,
    required this.entityType,
    required this.entityKey,
    required this.anomalyType,
    required this.severity,
    required this.score,
    required this.reason,
    required this.detectedAt,
    required this.status,
  });

  final int id;
  final String entityType;
  final String entityKey;
  final String anomalyType;
  final String severity;
  final double score;
  final String reason;
  final DateTime detectedAt;
  final String status;

  factory Anomaly.fromJson(Map<String, dynamic> json) {
    return Anomaly(
      id: json['id'] as int,
      entityType: (json['entity_type'] ?? '') as String,
      entityKey: (json['entity_key'] ?? '') as String,
      anomalyType: (json['anomaly_type'] ?? '') as String,
      severity: (json['severity'] ?? 'low') as String,
      score: (json['score'] as num?)?.toDouble() ?? 0,
      reason: (json['reason'] ?? '') as String,
      detectedAt:
          DateTime.tryParse((json['detected_at'] ?? '') as String)?.toLocal() ??
              DateTime.now(),
      status: (json['status'] ?? 'open') as String,
    );
  }

  /// Human-readable label for the anomaly type.
  String get title => switch (anomalyType) {
        'off_hours_login' => 'Off-hours login',
        'unusual_process_execution' => 'Unusual process execution',
        'abnormal_data_transfer' => 'Abnormal data transfer',
        'unusual_activity_volume' => 'Unusual activity volume',
        _ => anomalyType.replaceAll('_', ' '),
      };
}

/// One containment action from `GET /api/proposals`.
class ProposedAction {
  const ProposedAction({
    required this.id,
    required this.anomalyId,
    required this.actionType,
    required this.target,
    required this.description,
    required this.riskLevel,
    required this.status,
    required this.decidedBy,
    required this.decidedAt,
    required this.note,
    required this.createdAt,
  });

  final int id;
  final int anomalyId;
  final String actionType;
  final String target;
  final String description;
  final String riskLevel;
  final String status;
  final String? decidedBy;
  final DateTime? decidedAt;
  final String? note;
  final DateTime createdAt;

  factory ProposedAction.fromJson(Map<String, dynamic> json) {
    return ProposedAction(
      id: json['id'] as int,
      anomalyId: (json['anomaly_id'] as num?)?.toInt() ?? 0,
      actionType: (json['action_type'] ?? '') as String,
      target: (json['target'] ?? '') as String,
      description: (json['description'] ?? '') as String,
      riskLevel: (json['risk_level'] ?? 'low') as String,
      status: (json['status'] ?? 'pending') as String,
      decidedBy: json['decided_by'] as String?,
      decidedAt: DateTime.tryParse((json['decided_at'] ?? '') as String)?.toLocal(),
      note: json['note'] as String?,
      createdAt:
          DateTime.tryParse((json['created_at'] ?? '') as String)?.toLocal() ??
              DateTime.now(),
    );
  }

  /// Human-readable label for the action type.
  String get title => switch (actionType) {
        'disable_user' => 'Disable user',
        'force_password_reset' => 'Force password reset',
        'kill_process' => 'Kill process',
        'isolate_host' => 'Isolate host',
        'block_destination' => 'Block destination',
        'investigate_entity' => 'Investigate entity',
        _ => actionType.replaceAll('_', ' '),
      };
}

/// One immutable row from a proposal audit trail.
class ProposalAuditEntry {
  const ProposalAuditEntry({
    required this.id,
    required this.proposalId,
    required this.fromStatus,
    required this.toStatus,
    required this.actor,
    required this.note,
    required this.createdAt,
  });

  final int id;
  final int proposalId;
  final String? fromStatus;
  final String toStatus;
  final String actor;
  final String? note;
  final DateTime createdAt;

  factory ProposalAuditEntry.fromJson(Map<String, dynamic> json) {
    return ProposalAuditEntry(
      id: json['id'] as int,
      proposalId: (json['proposal_id'] as num?)?.toInt() ?? 0,
      fromStatus: json['from_status'] as String?,
      toStatus: (json['to_status'] ?? '') as String,
      actor: (json['actor'] ?? 'analyst') as String,
      note: json['note'] as String?,
      createdAt:
          DateTime.tryParse((json['created_at'] ?? '') as String)?.toLocal() ??
              DateTime.now(),
    );
  }
}

/// A proposal plus its audit trail.
class ProposalDetail {
  const ProposalDetail({required this.proposal, required this.audit});

  final ProposedAction proposal;
  final List<ProposalAuditEntry> audit;

  factory ProposalDetail.fromJson(Map<String, dynamic> json) {
    final audit = json['audit'];
    return ProposalDetail(
      proposal: ProposedAction.fromJson(json['proposal'] as Map<String, dynamic>),
      audit: audit is List
          ? audit
              .whereType<Map<String, dynamic>>()
              .map(ProposalAuditEntry.fromJson)
              .toList()
          : const [],
    );
  }
}

/// One anomaly plus its evidence and source event.
class AnomalyDetail {
  const AnomalyDetail({
    required this.anomaly,
    required this.evidence,
    required this.event,
    required this.relatedEvents,
  });

  final Anomaly anomaly;
  final Map<String, dynamic> evidence;
  final Map<String, dynamic>? event;
  final List<Map<String, dynamic>> relatedEvents;

  factory AnomalyDetail.fromJson(Map<String, dynamic> json) {
    final rawEvidence = json['evidence'];
    final related = json['related_events'];
    return AnomalyDetail(
      anomaly: Anomaly.fromJson(json['anomaly'] as Map<String, dynamic>),
      evidence: rawEvidence is Map<String, dynamic> ? rawEvidence : {},
      event: json['event'] is Map<String, dynamic>
          ? json['event'] as Map<String, dynamic>
          : null,
      relatedEvents: related is List
          ? related.whereType<Map<String, dynamic>>().toList()
          : const [],
    );
  }
}
