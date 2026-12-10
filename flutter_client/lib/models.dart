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

/// One learned relationship edge from `GET /api/footprints/{entity}`.
class FootprintEdge {
  const FootprintEdge({
    required this.entityType,
    required this.entityKey,
    required this.edgeKind,
    required this.target,
    required this.dstPort,
    required this.status,
    required this.count,
    required this.learnedCount,
    required this.detectionCount,
    required this.totalBytes,
    required this.firstSeen,
    required this.lastSeen,
  });

  final String entityType;
  final String entityKey;
  final String edgeKind;
  final String target;
  final int? dstPort;
  final String status;
  final int count;
  final int learnedCount;
  final int detectionCount;
  final int totalBytes;
  final DateTime firstSeen;
  final DateTime lastSeen;

  bool get isNew => status == 'new';

  factory FootprintEdge.fromJson(Map<String, dynamic> json) {
    return FootprintEdge(
      entityType: (json['entity_type'] ?? '') as String,
      entityKey: (json['entity_key'] ?? '') as String,
      edgeKind: (json['edge_kind'] ?? '') as String,
      target: (json['target'] ?? '') as String,
      dstPort: (json['dst_port'] as num?)?.toInt(),
      status: (json['status'] ?? 'known') as String,
      count: (json['count'] as num?)?.toInt() ?? 0,
      learnedCount: (json['learned_count'] as num?)?.toInt() ?? 0,
      detectionCount: (json['detection_count'] as num?)?.toInt() ?? 0,
      totalBytes: (json['total_bytes'] as num?)?.toInt() ?? 0,
      firstSeen:
          DateTime.tryParse((json['first_seen'] ?? '') as String)?.toLocal() ??
              DateTime.now(),
      lastSeen:
          DateTime.tryParse((json['last_seen'] ?? '') as String)?.toLocal() ??
              DateTime.now(),
    );
  }

  /// Human-readable label for the edge kind.
  String get kindLabel => switch (edgeKind) {
        'login_to_host' => 'Login pair',
        'host_to_destination' => 'Destination',
        'host_to_process' => 'Process',
        _ => edgeKind.replaceAll('_', ' '),
      };
}

/// One entity and the size of its footprint.
class FootprintSummary {
  const FootprintSummary({
    required this.entityType,
    required this.entityKey,
    required this.knownEdges,
    required this.newEdges,
    required this.totalEdges,
    required this.lastSeen,
  });

  final String entityType;
  final String entityKey;
  final int knownEdges;
  final int newEdges;
  final int totalEdges;
  final DateTime lastSeen;

  factory FootprintSummary.fromJson(Map<String, dynamic> json) {
    return FootprintSummary(
      entityType: (json['entity_type'] ?? '') as String,
      entityKey: (json['entity_key'] ?? '') as String,
      knownEdges: (json['known_edges'] as num?)?.toInt() ?? 0,
      newEdges: (json['new_edges'] as num?)?.toInt() ?? 0,
      totalEdges: (json['total_edges'] as num?)?.toInt() ?? 0,
      lastSeen:
          DateTime.tryParse((json['last_seen'] ?? '') as String)?.toLocal() ??
              DateTime.now(),
    );
  }
}

/// One entity footprint: known edges against new edges.
class FootprintDetail {
  const FootprintDetail({
    required this.entityType,
    required this.entityKey,
    required this.knownCount,
    required this.newCount,
    required this.knownEdges,
    required this.newEdges,
  });

  final String entityType;
  final String entityKey;
  final int knownCount;
  final int newCount;
  final List<FootprintEdge> knownEdges;
  final List<FootprintEdge> newEdges;

  factory FootprintDetail.fromJson(Map<String, dynamic> json) {
    List<FootprintEdge> edges(dynamic value) => value is List
        ? value
            .whereType<Map<String, dynamic>>()
            .map(FootprintEdge.fromJson)
            .toList()
        : <FootprintEdge>[];

    return FootprintDetail(
      entityType: (json['entity_type'] ?? '') as String,
      entityKey: (json['entity_key'] ?? '') as String,
      knownCount: (json['known_count'] as num?)?.toInt() ?? 0,
      newCount: (json['new_count'] as num?)?.toInt() ?? 0,
      knownEdges: edges(json['known_edges']),
      newEdges: edges(json['new_edges']),
    );
  }
}

/// One finding inside an attack path, with its MITRE technique.
class AttackPathStep {
  const AttackPathStep({
    required this.stepOrder,
    required this.anomalyId,
    required this.anomalyType,
    required this.techniqueId,
    required this.techniqueName,
    required this.entityType,
    required this.entityKey,
    required this.occurredAt,
  });

  final int stepOrder;
  final int anomalyId;
  final String anomalyType;
  final String techniqueId;
  final String techniqueName;
  final String entityType;
  final String entityKey;
  final DateTime occurredAt;

  factory AttackPathStep.fromJson(Map<String, dynamic> json) {
    return AttackPathStep(
      stepOrder: (json['step_order'] as num?)?.toInt() ?? 0,
      anomalyId: (json['anomaly_id'] as num?)?.toInt() ?? 0,
      anomalyType: (json['anomaly_type'] ?? '') as String,
      techniqueId: (json['technique_id'] ?? '') as String,
      techniqueName: (json['technique_name'] ?? '') as String,
      entityType: (json['entity_type'] ?? '') as String,
      entityKey: (json['entity_key'] ?? '') as String,
      occurredAt:
          DateTime.tryParse((json['occurred_at'] ?? '') as String)?.toLocal() ??
              DateTime.now(),
    );
  }
}

/// One linked chain of findings from `GET /api/attack-paths`.
class AttackPathSummary {
  const AttackPathSummary({
    required this.id,
    required this.title,
    required this.status,
    required this.severity,
    required this.riskScore,
    required this.hostname,
    required this.startTime,
    required this.endTime,
    required this.stepCount,
    required this.techniques,
    required this.entities,
  });

  final int id;
  final String title;
  final String status;
  final String severity;
  final double riskScore;
  final String? hostname;
  final DateTime startTime;
  final DateTime endTime;
  final int stepCount;
  final List<String> techniques;
  final List<String> entities;

  factory AttackPathSummary.fromJson(Map<String, dynamic> json) {
    List<String> strings(dynamic value) => value is List
        ? value.map((item) => '$item').toList()
        : const <String>[];

    return AttackPathSummary(
      id: (json['id'] as num?)?.toInt() ?? 0,
      title: (json['title'] ?? '') as String,
      status: (json['status'] ?? 'open') as String,
      severity: (json['severity'] ?? 'low') as String,
      riskScore: (json['risk_score'] as num?)?.toDouble() ?? 0,
      hostname: json['hostname'] as String?,
      startTime:
          DateTime.tryParse((json['start_time'] ?? '') as String)?.toLocal() ??
              DateTime.now(),
      endTime:
          DateTime.tryParse((json['end_time'] ?? '') as String)?.toLocal() ??
              DateTime.now(),
      stepCount: (json['step_count'] as num?)?.toInt() ?? 0,
      techniques: strings(json['techniques']),
      entities: strings(json['entities']),
    );
  }
}

/// One attack path with its ordered steps.
class AttackPathDetail {
  const AttackPathDetail({required this.path, required this.steps});

  final AttackPathSummary path;
  final List<AttackPathStep> steps;

  factory AttackPathDetail.fromJson(Map<String, dynamic> json) {
    final steps = json['steps'];
    return AttackPathDetail(
      path: AttackPathSummary.fromJson(json),
      steps: steps is List
          ? steps
              .whereType<Map<String, dynamic>>()
              .map(AttackPathStep.fromJson)
              .toList()
          : const <AttackPathStep>[],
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
