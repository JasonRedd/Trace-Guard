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
    required this.executionStatus,
    required this.executionMessage,
    required this.executionDryRun,
    required this.executionAt,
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

  /// Null until the action has run. Then running, succeeded or failed.
  final String? executionStatus;
  final String? executionMessage;
  final bool? executionDryRun;
  final DateTime? executionAt;

  bool get isApproved => status == 'approved';
  bool get hasRun => executionStatus != null;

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
      executionStatus: json['execution_status'] as String?,
      executionMessage: json['execution_message'] as String?,
      executionDryRun: json['execution_dry_run'] as bool?,
      executionAt: DateTime.tryParse((json['execution_at'] ?? '') as String)?.toLocal(),
    );
  }

  /// Short execution label for the queue: not run, dry run, done, failed.
  String get executionLabel {
    final state = executionStatus;
    if (state == null) return 'Not run';
    if (state == 'failed') return 'Failed';
    if (state == 'running') return 'Running';
    if (executionDryRun == true) return 'Dry run done';
    return 'Done';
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

/// One run of one approved action, from the execution endpoints.
class ActionExecution {
  const ActionExecution({
    required this.id,
    required this.proposalId,
    required this.actionType,
    required this.target,
    required this.approvedBy,
    required this.executedBy,
    required this.dryRun,
    required this.status,
    required this.success,
    required this.message,
    required this.error,
    required this.startedAt,
    required this.finishedAt,
    this.connectorId,
    this.connectorName,
    this.connectorType,
  });

  final int id;
  final int proposalId;
  final String actionType;
  final String target;
  final String? approvedBy;
  final String executedBy;
  final bool dryRun;
  final String status;
  final bool success;
  final String message;
  final String? error;
  final DateTime? startedAt;
  final DateTime? finishedAt;
  final int? connectorId;
  final String? connectorName;
  final String? connectorType;

  factory ActionExecution.fromJson(Map<String, dynamic> json) {
    return ActionExecution(
      id: (json['id'] as num?)?.toInt() ?? 0,
      proposalId: (json['proposal_id'] as num?)?.toInt() ?? 0,
      actionType: (json['action_type'] ?? '') as String,
      target: (json['target'] ?? '') as String,
      approvedBy: json['approved_by'] as String?,
      executedBy: (json['executed_by'] ?? 'analyst') as String,
      dryRun: (json['dry_run'] as bool?) ?? true,
      status: (json['status'] ?? 'running') as String,
      success: (json['success'] as bool?) ?? false,
      message: (json['message'] ?? '') as String,
      error: json['error'] as String?,
      startedAt: DateTime.tryParse((json['started_at'] ?? '') as String)?.toLocal(),
      finishedAt: DateTime.tryParse((json['finished_at'] ?? '') as String)?.toLocal(),
      connectorId: (json['connector_id'] as num?)?.toInt(),
      connectorName: json['connector_name'] as String?,
      connectorType: json['connector_type'] as String?,
    );
  }
}

/// One immutable row from the execution audit trail.
class ExecutionAuditEntry {
  const ExecutionAuditEntry({
    required this.id,
    required this.event,
    required this.actor,
    required this.dryRun,
    required this.success,
    required this.message,
    required this.createdAt,
  });

  final int id;
  final String event;
  final String actor;
  final bool dryRun;
  final bool? success;
  final String? message;
  final DateTime createdAt;

  factory ExecutionAuditEntry.fromJson(Map<String, dynamic> json) {
    return ExecutionAuditEntry(
      id: (json['id'] as num?)?.toInt() ?? 0,
      event: (json['event'] ?? '') as String,
      actor: (json['actor'] ?? 'analyst') as String,
      dryRun: (json['dry_run'] as bool?) ?? true,
      success: json['success'] as bool?,
      message: json['message'] as String?,
      createdAt:
          DateTime.tryParse((json['created_at'] ?? '') as String)?.toLocal() ??
              DateTime.now(),
    );
  }
}

/// The execution state of one proposal and its audit rows.
class ProposalExecutionState {
  const ProposalExecutionState({
    required this.proposalId,
    required this.proposalStatus,
    required this.executed,
    required this.dryRunDefault,
    required this.execution,
    required this.audit,
  });

  final int proposalId;
  final String proposalStatus;
  final bool executed;
  final bool dryRunDefault;
  final ActionExecution? execution;
  final List<ExecutionAuditEntry> audit;

  factory ProposalExecutionState.fromJson(Map<String, dynamic> json) {
    final audit = json['audit'];
    return ProposalExecutionState(
      proposalId: (json['proposal_id'] as num?)?.toInt() ?? 0,
      proposalStatus: (json['proposal_status'] ?? '') as String,
      executed: (json['executed'] as bool?) ?? false,
      dryRunDefault: (json['dry_run_default'] as bool?) ?? true,
      execution: json['execution'] is Map<String, dynamic>
          ? ActionExecution.fromJson(json['execution'] as Map<String, dynamic>)
          : null,
      audit: audit is List
          ? audit
              .whereType<Map<String, dynamic>>()
              .map(ExecutionAuditEntry.fromJson)
              .toList()
          : const [],
    );
  }
}

/// One attack path inside the incident report, with its steps.
class ReportPath {
  const ReportPath({
    required this.title,
    required this.severity,
    required this.riskScore,
    required this.hostname,
    required this.stepCount,
    required this.startTime,
    required this.endTime,
    required this.steps,
  });

  final String title;
  final String severity;
  final double riskScore;
  final String? hostname;
  final int stepCount;
  final DateTime startTime;
  final DateTime endTime;
  final List<AttackPathStep> steps;

  factory ReportPath.fromJson(Map<String, dynamic> json) {
    final steps = json['steps'];
    return ReportPath(
      title: (json['title'] ?? '') as String,
      severity: (json['severity'] ?? 'low') as String,
      riskScore: (json['risk_score'] as num?)?.toDouble() ?? 0,
      hostname: json['hostname'] as String?,
      stepCount: (json['step_count'] as num?)?.toInt() ?? 0,
      startTime:
          DateTime.tryParse((json['start_time'] ?? '') as String)?.toLocal() ??
              DateTime.now(),
      endTime:
          DateTime.tryParse((json['end_time'] ?? '') as String)?.toLocal() ??
              DateTime.now(),
      steps: steps is List
          ? steps
              .whereType<Map<String, dynamic>>()
              .map(AttackPathStep.fromJson)
              .toList()
          : const <AttackPathStep>[],
    );
  }
}

/// One row of the audit trail in the incident report.
class ReportAuditEntry {
  const ReportAuditEntry({
    required this.time,
    required this.kind,
    required this.proposalId,
    required this.actor,
    required this.action,
    required this.detail,
  });

  final DateTime time;
  final String kind;
  final int proposalId;
  final String actor;
  final String action;
  final String? detail;

  factory ReportAuditEntry.fromJson(Map<String, dynamic> json) {
    return ReportAuditEntry(
      time: DateTime.tryParse((json['time'] ?? '') as String)?.toLocal() ??
          DateTime.now(),
      kind: (json['kind'] ?? '') as String,
      proposalId: (json['proposal_id'] as num?)?.toInt() ?? 0,
      actor: (json['actor'] ?? '') as String,
      action: (json['action'] ?? '') as String,
      detail: json['detail'] as String?,
    );
  }
}

/// The incident report from `GET /api/reports/incident`.
class IncidentReport {
  const IncidentReport({
    required this.title,
    required this.generatedAt,
    required this.summary,
    required this.startTime,
    required this.endTime,
    required this.counts,
    required this.decisionCounts,
    required this.executionCounts,
    required this.bySeverity,
    required this.byType,
    required this.paths,
    required this.auditTrail,
    required this.executions,
  });

  final String title;
  final DateTime generatedAt;
  final String summary;
  final DateTime? startTime;
  final DateTime? endTime;
  final Map<String, int> counts;
  final Map<String, int> decisionCounts;
  final Map<String, int> executionCounts;
  final Map<String, int> bySeverity;
  final Map<String, int> byType;
  final List<ReportPath> paths;
  final List<ReportAuditEntry> auditTrail;
  final List<ActionExecution> executions;

  factory IncidentReport.fromJson(Map<String, dynamic> json) {
    Map<String, int> ints(dynamic value) {
      if (value is! Map) return const {};
      return value.map(
        (key, item) => MapEntry('$key', (item as num?)?.toInt() ?? 0),
      );
    }

    final range = json['time_range'];
    final anomalies = json['anomalies'];
    final paths = json['attack_paths'];
    final trail = json['audit_trail'];
    final executions = json['executions'];

    return IncidentReport(
      title: (json['title'] ?? 'Incident report') as String,
      generatedAt:
          DateTime.tryParse((json['generated_at'] ?? '') as String)?.toLocal() ??
              DateTime.now(),
      summary: (json['summary'] ?? '') as String,
      startTime: range is Map<String, dynamic>
          ? DateTime.tryParse((range['start'] ?? '') as String)?.toLocal()
          : null,
      endTime: range is Map<String, dynamic>
          ? DateTime.tryParse((range['end'] ?? '') as String)?.toLocal()
          : null,
      counts: ints(json['counts']),
      decisionCounts: ints(json['decision_counts']),
      executionCounts: ints(json['execution_counts']),
      bySeverity: anomalies is Map<String, dynamic>
          ? ints(anomalies['by_severity'])
          : const {},
      byType: anomalies is Map<String, dynamic>
          ? ints(anomalies['by_type'])
          : const {},
      paths: paths is List
          ? paths
              .whereType<Map<String, dynamic>>()
              .map(ReportPath.fromJson)
              .toList()
          : const <ReportPath>[],
      auditTrail: trail is List
          ? trail
              .whereType<Map<String, dynamic>>()
              .map(ReportAuditEntry.fromJson)
              .toList()
          : const <ReportAuditEntry>[],
      executions: executions is List
          ? executions
              .whereType<Map<String, dynamic>>()
              .map(ActionExecution.fromJson)
              .toList()
          : const <ActionExecution>[],
    );
  }
}

// ---------------------------------------------------------------------------
// Accounts, sessions and team (Milestone 6)
// ---------------------------------------------------------------------------
class AuthUser {
  const AuthUser({
    required this.id,
    required this.email,
    required this.fullName,
    required this.role,
    required this.isActive,
    this.lastLoginAt,
  });

  final int id;
  final String email;
  final String fullName;
  final String role;
  final bool isActive;
  final DateTime? lastLoginAt;

  factory AuthUser.fromJson(Map<String, dynamic> json) => AuthUser(
        id: (json['id'] as num).toInt(),
        email: json['email'] as String? ?? '',
        fullName: json['full_name'] as String? ?? '',
        role: json['role'] as String? ?? 'viewer',
        isActive: json['is_active'] as bool? ?? false,
        lastLoginAt: json['last_login_at'] == null
            ? null
            : DateTime.parse(json['last_login_at'] as String),
      );
}

class Organisation {
  const Organisation({
    required this.id,
    required this.name,
    required this.slug,
    required this.plan,
    required this.isActive,
  });

  final int id;
  final String name;
  final String slug;
  final String plan;
  final bool isActive;

  factory Organisation.fromJson(Map<String, dynamic> json) => Organisation(
        id: (json['id'] as num).toInt(),
        name: json['name'] as String? ?? '',
        slug: json['slug'] as String? ?? '',
        plan: json['plan'] as String? ?? 'free',
        isActive: json['is_active'] as bool? ?? true,
      );
}

/// One new session: the token is shown once and kept in secure storage.
class AuthSession {
  const AuthSession({
    required this.token,
    required this.user,
    required this.organisation,
  });

  final String token;
  final AuthUser user;
  final Organisation organisation;

  factory AuthSession.fromJson(Map<String, dynamic> json) => AuthSession(
        token: json['token'] as String,
        user: AuthUser.fromJson(json['user'] as Map<String, dynamic>),
        organisation:
            Organisation.fromJson(json['organisation'] as Map<String, dynamic>),
      );
}

/// The signed-in user, their organisation and what their role allows.
class MeInfo {
  const MeInfo({
    required this.user,
    required this.organisation,
    required this.permissions,
  });

  final AuthUser user;
  final Organisation organisation;
  final List<String> permissions;

  bool can(String permission) => permissions.contains(permission);

  factory MeInfo.fromJson(Map<String, dynamic> json) => MeInfo(
        user: AuthUser.fromJson(json['user'] as Map<String, dynamic>),
        organisation:
            Organisation.fromJson(json['organisation'] as Map<String, dynamic>),
        permissions: (json['permissions'] as List<dynamic>? ?? [])
            .whereType<String>()
            .toList(),
      );
}

/// One ingest API key from `GET /api/ingest-keys`. The secret is never sent.
class IngestKey {
  const IngestKey({
    required this.id,
    required this.name,
    required this.prefix,
    required this.createdAt,
    required this.lastUsedAt,
    required this.lastSeenAt,
    required this.agentHostname,
    required this.agentVersion,
    required this.eventsReceived,
    required this.revokedAt,
  });

  final int id;
  final String name;
  final String prefix;
  final DateTime createdAt;
  final DateTime? lastUsedAt;
  final DateTime? lastSeenAt;
  final String? agentHostname;
  final String? agentVersion;
  final int eventsReceived;
  final DateTime? revokedAt;

  bool get isRevoked => revokedAt != null;

  factory IngestKey.fromJson(Map<String, dynamic> json) => IngestKey(
        id: (json['id'] as num).toInt(),
        name: json['name'] as String? ?? '',
        prefix: json['prefix'] as String? ?? '',
        createdAt:
            DateTime.tryParse((json['created_at'] ?? '') as String)?.toLocal() ??
                DateTime.now(),
        lastUsedAt:
            DateTime.tryParse((json['last_used_at'] ?? '') as String)?.toLocal(),
        lastSeenAt:
            DateTime.tryParse((json['last_seen_at'] ?? '') as String)?.toLocal(),
        agentHostname: json['agent_hostname'] as String?,
        agentVersion: json['agent_version'] as String?,
        eventsReceived: (json['events_received'] as num?)?.toInt() ?? 0,
        revokedAt:
            DateTime.tryParse((json['revoked_at'] ?? '') as String)?.toLocal(),
      );
}

/// A new ingest key. `apiKey` is shown only in this response.
class CreatedIngestKey {
  const CreatedIngestKey({required this.key, required this.apiKey});

  final IngestKey key;
  final String apiKey;

  factory CreatedIngestKey.fromJson(Map<String, dynamic> json) =>
      CreatedIngestKey(
        key: IngestKey.fromJson(json),
        apiKey: json['api_key'] as String? ?? '',
      );
}

/// A newly invited user plus the one-time set-password code to share.
class CreatedUserInvite {
  const CreatedUserInvite({
    required this.user,
    required this.inviteToken,
    required this.invitePath,
    required this.inviteExpiresAt,
  });

  final AuthUser user;
  final String inviteToken;
  final String invitePath;
  final DateTime inviteExpiresAt;

  factory CreatedUserInvite.fromJson(Map<String, dynamic> json) =>
      CreatedUserInvite(
        user: AuthUser.fromJson(json['user'] as Map<String, dynamic>),
        inviteToken: json['invite_token'] as String,
        invitePath: json['invite_path'] as String? ?? '',
        inviteExpiresAt: DateTime.parse(json['invite_expires_at'] as String),
      );
}


/// One per-organisation real-action connector from `GET /api/connectors`.
class Connector {
  const Connector({
    required this.id,
    required this.name,
    required this.type,
    required this.config,
    required this.enabled,
    required this.dryRun,
    required this.allowAnalysts,
    required this.createdBy,
    required this.createdAt,
    required this.updatedAt,
    this.lastTestedAt,
    this.lastTestSuccess,
    this.lastTestMessage,
  });

  final int id;
  final String name;
  final String type;
  final Map<String, dynamic> config;
  final bool enabled;
  final bool dryRun;
  final bool allowAnalysts;
  final String createdBy;
  final DateTime createdAt;
  final DateTime updatedAt;
  final DateTime? lastTestedAt;
  final bool? lastTestSuccess;
  final String? lastTestMessage;

  bool get isWebhook => type == 'webhook';
  bool get isCommand => type == 'command';

  factory Connector.fromJson(Map<String, dynamic> json) => Connector(
        id: (json['id'] as num?)?.toInt() ?? 0,
        name: (json['name'] ?? '') as String,
        type: (json['type'] ?? '') as String,
        config: json['config'] is Map<String, dynamic>
            ? json['config'] as Map<String, dynamic>
            : <String, dynamic>{},
        enabled: (json['enabled'] as bool?) ?? false,
        dryRun: (json['dry_run'] as bool?) ?? true,
        allowAnalysts: (json['allow_analysts'] as bool?) ?? false,
        createdBy: (json['created_by'] ?? '') as String,
        createdAt: DateTime.tryParse((json['created_at'] ?? '') as String)?.toLocal() ??
            DateTime.now(),
        updatedAt: DateTime.tryParse((json['updated_at'] ?? '') as String)?.toLocal() ??
            DateTime.now(),
        lastTestedAt:
            DateTime.tryParse((json['last_tested_at'] ?? '') as String)?.toLocal(),
        lastTestSuccess: json['last_test_success'] as bool?,
        lastTestMessage: json['last_test_message'] as String?,
      );
}

/// A connector an analyst may pick for a proposal. No config, no secret.
class AvailableConnector {
  const AvailableConnector({
    required this.id,
    required this.name,
    required this.type,
    required this.dryRun,
    required this.allowAnalysts,
  });

  final int id;
  final String name;
  final String type;
  final bool dryRun;
  final bool allowAnalysts;

  factory AvailableConnector.fromJson(Map<String, dynamic> json) =>
      AvailableConnector(
        id: (json['id'] as num?)?.toInt() ?? 0,
        name: (json['name'] ?? '') as String,
        type: (json['type'] ?? '') as String,
        dryRun: (json['dry_run'] as bool?) ?? true,
        allowAnalysts: (json['allow_analysts'] as bool?) ?? false,
      );
}

/// The result of one connector test.
class ConnectorTestResult {
  const ConnectorTestResult({
    required this.connectorId,
    required this.name,
    required this.type,
    required this.dryRun,
    required this.status,
    required this.success,
    required this.message,
    required this.testedAt,
    this.done = const [],
    this.request,
    this.response,
    this.error,
    this.durationMs = 0,
  });

  final int connectorId;
  final String name;
  final String type;
  final bool dryRun;
  final String status;
  final bool success;
  final String message;
  final DateTime testedAt;
  final List<String> done;
  final Map<String, dynamic>? request;
  final Map<String, dynamic>? response;
  final String? error;
  final int durationMs;

  factory ConnectorTestResult.fromJson(Map<String, dynamic> json) {
    Map<String, dynamic>? map(dynamic value) =>
        value is Map<String, dynamic> ? value : null;
    return ConnectorTestResult(
      connectorId: (json['connector_id'] as num?)?.toInt() ?? 0,
      name: (json['name'] ?? '') as String,
      type: (json['type'] ?? '') as String,
      dryRun: (json['dry_run'] as bool?) ?? true,
      status: (json['status'] ?? '') as String,
      success: (json['success'] as bool?) ?? false,
      message: (json['message'] ?? '') as String,
      testedAt: DateTime.tryParse((json['tested_at'] ?? '') as String)?.toLocal() ??
          DateTime.now(),
      done: (json['done'] is List)
          ? (json['done'] as List).map((e) => '$e').toList()
          : const [],
      request: map(json['request']),
      response: map(json['response']),
      error: json['error'] as String?,
      durationMs: (json['duration_ms'] as num?)?.toInt() ?? 0,
    );
  }
}
