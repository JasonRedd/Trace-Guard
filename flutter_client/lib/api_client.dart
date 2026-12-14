/// Thin HTTP client for the TRACEGUARD API.
///
/// Base URL defaults to http://localhost:8000. Override it at build time:
///   flutter run -d chrome --dart-define=API_BASE_URL=http://127.0.0.1:8000
library;

import 'dart:convert';

import 'package:http/http.dart' as http;

import 'models.dart';

class ApiException implements Exception {
  ApiException(this.message);
  final String message;

  @override
  String toString() => message;
}

class ApiClient {
  ApiClient({String? baseUrl}) : baseUrl = baseUrl ?? _defaultBaseUrl();

  /// Use the build-time override, then the page origin when the client is
  /// served from a host (for example a preview), else the local API.
  static String _defaultBaseUrl() {
    const fromEnv = String.fromEnvironment('API_BASE_URL');
    if (fromEnv.isNotEmpty) return fromEnv;
    final host = Uri.base.host;
    if (host.isEmpty || host == 'localhost' || host == '127.0.0.1') {
      return 'http://localhost:8000';
    }
    return '${Uri.base.scheme}://${Uri.base.authority}';
  }

  final String baseUrl;

  /// Load anomalies, highest score first.
  Future<List<Anomaly>> fetchAnomalies({String? severity}) async {
    final uri = Uri.parse('$baseUrl/api/anomalies').replace(
      queryParameters: severity == null ? null : {'severity': severity},
    );
    final response = await _get(uri);
    if (response is! List) {
      throw ApiException('Unexpected response from the anomaly list.');
    }
    return response
        .whereType<Map<String, dynamic>>()
        .map(Anomaly.fromJson)
        .toList();
  }

  /// Load one anomaly with its evidence and event.
  Future<AnomalyDetail> fetchAnomaly(int id) async {
    final response = await _get(Uri.parse('$baseUrl/api/anomalies/$id'));
    if (response is! Map<String, dynamic>) {
      throw ApiException('Unexpected response from the anomaly detail.');
    }
    return AnomalyDetail.fromJson(response);
  }

  /// Load every entity that has a footprint, new edges first.
  Future<List<FootprintSummary>> fetchFootprints() async {
    final response = await _get(Uri.parse('$baseUrl/api/footprints'));
    if (response is! List) {
      throw ApiException('Unexpected response from the footprint list.');
    }
    return response
        .whereType<Map<String, dynamic>>()
        .map(FootprintSummary.fromJson)
        .toList();
  }

  /// Load one entity footprint: its known edges and its new edges.
  Future<FootprintDetail> fetchFootprint(String entityKey) async {
    final response = await _get(
      Uri.parse('$baseUrl/api/footprints/${Uri.encodeComponent(entityKey)}'),
    );
    if (response is! Map<String, dynamic>) {
      throw ApiException('Unexpected response from the footprint detail.');
    }
    return FootprintDetail.fromJson(response);
  }

  /// Load every attack path, highest risk first.
  Future<List<AttackPathSummary>> fetchAttackPaths() async {
    final response = await _get(Uri.parse('$baseUrl/api/attack-paths'));
    if (response is! List) {
      throw ApiException('Unexpected response from the attack path list.');
    }
    return response
        .whereType<Map<String, dynamic>>()
        .map(AttackPathSummary.fromJson)
        .toList();
  }

  /// Load one attack path with its ordered steps.
  Future<AttackPathDetail> fetchAttackPath(int id) async {
    final response = await _get(Uri.parse('$baseUrl/api/attack-paths/$id'));
    if (response is! Map<String, dynamic>) {
      throw ApiException('Unexpected response from the attack path detail.');
    }
    return AttackPathDetail.fromJson(response);
  }

  /// Load proposals. The approval queue asks for pending ones.
  Future<List<ProposedAction>> fetchProposals({
    String? status = 'pending',
    int? anomalyId,
  }) async {
    final params = <String, String>{};
    if (status != null) params['status'] = status;
    if (anomalyId != null) params['anomaly_id'] = '$anomalyId';
    final uri = Uri.parse('$baseUrl/api/proposals')
        .replace(queryParameters: params.isEmpty ? null : params);
    final response = await _get(uri);
    if (response is! List) {
      throw ApiException('Unexpected response from the proposal list.');
    }
    return response
        .whereType<Map<String, dynamic>>()
        .map(ProposedAction.fromJson)
        .toList();
  }

  /// Load one proposal with its audit trail.
  Future<ProposalDetail> fetchProposal(int id) async {
    final response = await _get(Uri.parse('$baseUrl/api/proposals/$id'));
    if (response is! Map<String, dynamic>) {
      throw ApiException('Unexpected response from the proposal detail.');
    }
    return ProposalDetail.fromJson(response);
  }

  /// Approve one pending proposal. A 409 means it was already decided.
  Future<ProposedAction> approveProposal(int id, {String? note}) async {
    final body = await _post(
      Uri.parse('$baseUrl/api/proposals/$id/approve'),
      {'note': note},
    );
    return ProposedAction.fromJson(body as Map<String, dynamic>);
  }

  /// Reject one pending proposal. The backend requires a note.
  Future<ProposedAction> rejectProposal(int id, {required String note}) async {
    final body = await _post(
      Uri.parse('$baseUrl/api/proposals/$id/reject'),
      {'note': note},
    );
    return ProposedAction.fromJson(body as Map<String, dynamic>);
  }

  /// Run one approved proposal. A 409 means it is not approved yet.
  Future<ActionExecution> executeProposal(int id) async {
    final body = await _post(
      Uri.parse('$baseUrl/api/proposals/$id/execute'),
      const {},
    );
    return ActionExecution.fromJson(body as Map<String, dynamic>);
  }

  /// Load the execution state and the audit rows of one proposal.
  Future<ProposalExecutionState> fetchProposalExecution(int id) async {
    final response = await _get(Uri.parse('$baseUrl/api/proposals/$id/execution'));
    if (response is! Map<String, dynamic>) {
      throw ApiException('Unexpected response from the execution state.');
    }
    return ProposalExecutionState.fromJson(response);
  }

  /// Load the incident report from the current data.
  Future<IncidentReport> fetchIncidentReport() async {
    final response = await _get(Uri.parse('$baseUrl/api/reports/incident'));
    if (response is! Map<String, dynamic>) {
      throw ApiException('Unexpected response from the incident report.');
    }
    return IncidentReport.fromJson(response);
  }

  /// The analyst label sent with every decision request.
  static const String analyst = 'analyst';

  /// Ask the backend to rescan all stored events.
  Future<int> runEngine() async {
    final response = await http
        .post(Uri.parse('$baseUrl/api/engine/run'))
        .timeout(const Duration(seconds: 30));
    final body = _decode(response);
    if (response.statusCode != 200 || body is! Map<String, dynamic>) {
      throw ApiException('Engine run failed (HTTP ${response.statusCode}).');
    }
    return (body['anomalies_found'] as num?)?.toInt() ?? 0;
  }

  Future<dynamic> _post(Uri uri, Map<String, dynamic> body) async {
    final response = await http
        .post(
          uri,
          headers: const {
            'Content-Type': 'application/json',
            'X-Analyst': analyst,
          },
          body: jsonEncode(body),
        )
        .timeout(const Duration(seconds: 30));
    final decoded = _decode(response);
    if (response.statusCode != 200) {
      final detail = decoded is Map<String, dynamic> ? decoded['detail'] : null;
      throw ApiException(
        detail is String
            ? detail
            : 'Request failed (HTTP ${response.statusCode}).',
      );
    }
    return decoded;
  }

  Future<dynamic> _get(Uri uri) async {
    final response = await http.get(uri).timeout(const Duration(seconds: 30));
    final body = _decode(response);
    if (response.statusCode != 200) {
      throw ApiException('Request failed (HTTP ${response.statusCode}).');
    }
    return body;
  }

  dynamic _decode(http.Response response) {
    try {
      return jsonDecode(response.body);
    } on FormatException {
      throw ApiException('The API did not return JSON.');
    }
  }
}
