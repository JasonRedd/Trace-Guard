/// Thin HTTP client for the TRACEGUARD API.
///
/// Base URL defaults to http://localhost:8000. Override it at build time:
///   flutter run -d chrome --dart-define=API_BASE_URL=http://127.0.0.1:8000
///
/// Every data request sends the session token as `Authorization: Bearer`.
/// A 401 means the session ended: `onUnauthorized` is called so the app can
/// return to the welcome screen.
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
  ApiClient({String? baseUrl, this.token, this.onUnauthorized})
      : baseUrl = baseUrl ?? _defaultBaseUrl();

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

  /// The current session token, or null before sign-in.
  String? token;

  /// Called when the API answers 401 (session expired or revoked).
  void Function()? onUnauthorized;

  Map<String, String> _headers({bool authenticated = true, bool json = true}) {
    final headers = <String, String>{};
    if (json) headers['Content-Type'] = 'application/json';
    if (authenticated && token != null && token!.isNotEmpty) {
      headers['Authorization'] = 'Bearer $token';
    }
    return headers;
  }

  // -------------------------------------------------------------------------
  // Accounts
  // -------------------------------------------------------------------------

  /// Create a new organisation and its owner, then sign in.
  Future<AuthSession> register({
    required String orgName,
    required String fullName,
    required String email,
    required String password,
  }) async {
    final body = await _send(
      'POST',
      Uri.parse('$baseUrl/api/auth/register'),
      authenticated: false,
      body: {
        'org_name': orgName,
        'full_name': fullName,
        'email': email,
        'password': password,
      },
      expected: 201,
    );
    return AuthSession.fromJson(body as Map<String, dynamic>);
  }

  /// Sign in with email and password.
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    final body = await _send(
      'POST',
      Uri.parse('$baseUrl/api/auth/login'),
      authenticated: false,
      body: {'email': email, 'password': password},
    );
    return AuthSession.fromJson(body as Map<String, dynamic>);
  }

  /// Set a password from a one-time invite code, then sign in.
  Future<AuthSession> acceptInvite({
    required String inviteToken,
    required String password,
  }) async {
    final body = await _send(
      'POST',
      Uri.parse('$baseUrl/api/auth/accept-invite'),
      authenticated: false,
      body: {'token': inviteToken, 'password': password},
    );
    return AuthSession.fromJson(body as Map<String, dynamic>);
  }

  /// Revoke the current session on the server.
  Future<void> logout() async {
    await _send('POST', Uri.parse('$baseUrl/api/auth/logout'), body: const {});
  }

  /// The signed-in user, organisation and permissions.
  Future<MeInfo> me() async {
    final response = await _get(Uri.parse('$baseUrl/api/auth/me'));
    if (response is! Map<String, dynamic>) {
      throw ApiException('Unexpected response from the account.');
    }
    return MeInfo.fromJson(response);
  }

  // -------------------------------------------------------------------------
  // Team (admin and owner)
  // -------------------------------------------------------------------------

  /// List the users of the organisation.
  Future<List<AuthUser>> fetchUsers() async {
    final response = await _get(Uri.parse('$baseUrl/api/users'));
    if (response is! List) {
      throw ApiException('Unexpected response from the team list.');
    }
    return response
        .whereType<Map<String, dynamic>>()
        .map(AuthUser.fromJson)
        .toList();
  }

  /// Create a user and get a one-time set-password code to share.
  Future<CreatedUserInvite> createUser({
    required String email,
    required String fullName,
    required String role,
  }) async {
    final body = await _send(
      'POST',
      Uri.parse('$baseUrl/api/users'),
      body: {'email': email, 'full_name': fullName, 'role': role},
      expected: 201,
    );
    return CreatedUserInvite.fromJson(body as Map<String, dynamic>);
  }

  /// Issue a new one-time set-password code for a pending (inactive) user.
  Future<CreatedUserInvite> resendInvite(int userId) async {
    final body = await _send(
      'POST',
      Uri.parse('$baseUrl/api/users/$userId/resend-invite'),
      body: {},
    );
    return CreatedUserInvite.fromJson(body as Map<String, dynamic>);
  }

  /// Change a user's role, name or active flag.
  Future<AuthUser> updateUser(
    int userId, {
    String? role,
    bool? isActive,
    String? fullName,
  }) async {
    final payload = <String, dynamic>{};
    if (role != null) payload['role'] = role;
    if (isActive != null) payload['is_active'] = isActive;
    if (fullName != null) payload['full_name'] = fullName;
    final body = await _send(
      'PATCH',
      Uri.parse('$baseUrl/api/users/$userId'),
      body: payload,
    );
    return AuthUser.fromJson(body as Map<String, dynamic>);
  }

  // -------------------------------------------------------------------------
  // Ingest keys (data sources; admin and owner)
  // -------------------------------------------------------------------------

  /// List the ingest keys of the organisation. The secret is never returned.
  Future<List<IngestKey>> fetchIngestKeys() async {
    final response = await _get(Uri.parse('$baseUrl/api/ingest-keys'));
    if (response is! List) {
      throw ApiException('Unexpected response from the ingest key list.');
    }
    return response
        .whereType<Map<String, dynamic>>()
        .map(IngestKey.fromJson)
        .toList();
  }

  /// Create an ingest key. The plain key is in the answer and shown once.
  Future<CreatedIngestKey> createIngestKey(String name) async {
    final body = await _send(
      'POST',
      Uri.parse('$baseUrl/api/ingest-keys'),
      body: {'name': name},
      expected: 201,
    );
    return CreatedIngestKey.fromJson(body as Map<String, dynamic>);
  }

  /// True when the organisation already has events or findings.
  ///
  /// Onboarding checks this so a user with existing data never sees the
  /// first-run flow.
  Future<bool> organisationHasData() async {
    try {
      final anomalies = await fetchAnomalies();
      if (anomalies.isNotEmpty) return true;
    } catch (_) {
      // Fall through and check the ingest keys.
    }
    try {
      final keys = await fetchIngestKeys();
      return keys.any((key) => key.eventsReceived > 0);
    } catch (_) {
      return false;
    }
  }

  /// Revoke an ingest key. It stops working at once.
  Future<IngestKey> revokeIngestKey(int keyId) async {
    final body =
        await _send('DELETE', Uri.parse('$baseUrl/api/ingest-keys/$keyId'));
    return IngestKey.fromJson(body as Map<String, dynamic>);
  }

  // -------------------------------------------------------------------------
  // Connectors (admin and owner)
  // -------------------------------------------------------------------------

  Future<List<Connector>> fetchConnectors() async {
    final response = await _get(Uri.parse('$baseUrl/api/connectors'));
    if (response is! List) {
      throw ApiException('Unexpected response from the connector list.');
    }
    return response
        .whereType<Map<String, dynamic>>()
        .map(Connector.fromJson)
        .toList();
  }

  Future<Connector> createConnector({
    required String type,
    required String name,
    Map<String, dynamic>? config,
    bool enabled = false,
    bool dryRun = true,
    bool allowAnalysts = false,
  }) async {
    final body = await _send(
      'POST',
      Uri.parse('$baseUrl/api/connectors'),
      body: {
        'type': type,
        'name': name,
        'config': config ?? <String, dynamic>{},
        'enabled': enabled,
        'dry_run': dryRun,
        'allow_analysts': allowAnalysts,
      },
      expected: 201,
    );
    return Connector.fromJson(body as Map<String, dynamic>);
  }

  Future<Connector> updateConnector(
    int id, {
    String? name,
    Map<String, dynamic>? config,
    bool? enabled,
    bool? dryRun,
    bool? allowAnalysts,
  }) async {
    final payload = <String, dynamic>{};
    if (name != null) payload['name'] = name;
    if (config != null) payload['config'] = config;
    if (enabled != null) payload['enabled'] = enabled;
    if (dryRun != null) payload['dry_run'] = dryRun;
    if (allowAnalysts != null) payload['allow_analysts'] = allowAnalysts;
    final body = await _send(
      'PATCH',
      Uri.parse('$baseUrl/api/connectors/$id'),
      body: payload,
    );
    return Connector.fromJson(body as Map<String, dynamic>);
  }

  Future<Connector> deleteConnector(int id) async {
    final body = await _send(
      'DELETE',
      Uri.parse('$baseUrl/api/connectors/$id'),
    );
    return Connector.fromJson(body as Map<String, dynamic>);
  }

  Future<ConnectorTestResult> testConnector(int id, {bool? dryRun}) async {
    final payload = <String, dynamic>{};
    if (dryRun != null) payload['dry_run'] = dryRun;
    final body = await _send(
      'POST',
      Uri.parse('$baseUrl/api/connectors/$id/test'),
      body: payload.isEmpty ? const {} : payload,
    );
    return ConnectorTestResult.fromJson(body as Map<String, dynamic>);
  }

  Future<List<AvailableConnector>> fetchAvailableConnectors() async {
    final response = await _get(Uri.parse('$baseUrl/api/connectors/available'));
    if (response is! List) {
      throw ApiException('Unexpected response from the available connectors.');
    }
    return response
        .whereType<Map<String, dynamic>>()
        .map(AvailableConnector.fromJson)
        .toList();
  }

  // -------------------------------------------------------------------------
  // Security data
  // -------------------------------------------------------------------------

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
    final body = await _send(
      'POST',
      Uri.parse('$baseUrl/api/proposals/$id/approve'),
      body: {'note': note},
    );
    return ProposedAction.fromJson(body as Map<String, dynamic>);
  }

  /// Reject one pending proposal. The backend requires a note.
  Future<ProposedAction> rejectProposal(int id, {required String note}) async {
    final body = await _send(
      'POST',
      Uri.parse('$baseUrl/api/proposals/$id/reject'),
      body: {'note': note},
    );
    return ProposedAction.fromJson(body as Map<String, dynamic>);
  }

  /// Run one approved proposal. A 409 means it is not approved yet.
  Future<ActionExecution> executeProposal(
    int id, {
    bool? dryRun,
    int? connectorId,
  }) async {
    final body = <String, dynamic>{};
    if (dryRun != null) body['dry_run'] = dryRun;
    if (connectorId != null) body['connector_id'] = connectorId;
    final response = await _send(
      'POST',
      Uri.parse('$baseUrl/api/proposals/$id/execute'),
      body: body,
    );
    return ActionExecution.fromJson(response as Map<String, dynamic>);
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

  /// Ask the backend to rescan all stored events of this organisation.
  Future<int> runEngine() async {
    final body = await _send(
      'POST',
      Uri.parse('$baseUrl/api/engine/run'),
      body: const {},
    );
    if (body is! Map<String, dynamic>) {
      throw ApiException('Engine run failed.');
    }
    return (body['anomalies_found'] as num?)?.toInt() ?? 0;
  }

  // -------------------------------------------------------------------------
  // Transport
  // -------------------------------------------------------------------------

  Future<dynamic> _get(Uri uri) async {
    final response =
        await http.get(uri, headers: _headers()).timeout(const Duration(seconds: 30));
    return _handle(response);
  }

  Future<dynamic> _send(
    String method,
    Uri uri, {
    Map<String, dynamic>? body,
    bool authenticated = true,
    int expected = 200,
  }) async {
    final request = http.Request(method, uri)
      ..headers.addAll(_headers(authenticated: authenticated));
    if (body != null) request.body = jsonEncode(body);
    final streamed =
        await request.send().timeout(const Duration(seconds: 30));
    final response = await http.Response.fromStream(streamed);
    final decoded = _handle(response, expected: expected);
    return decoded;
  }

  dynamic _handle(http.Response response, {int expected = 200}) {
    final decoded = _decode(response);
    if (response.statusCode == expected) return decoded;
    if (response.statusCode == 401 && token != null && token!.isNotEmpty) {
      onUnauthorized?.call();
    }
    throw ApiException(_detailMessage(decoded, response.statusCode));
  }

  String _detailMessage(dynamic decoded, int status) {
    if (decoded is Map<String, dynamic>) {
      final detail = decoded['detail'];
      if (detail is String && detail.isNotEmpty) return detail;
      if (detail is List) {
        final parts = detail.map((item) {
          if (item is Map && item['msg'] != null) {
            return item['msg'].toString();
          }
          return item.toString();
        }).toList();
        if (parts.isNotEmpty) return parts.join(' ');
      }
    }
    return 'Request failed (HTTP $status).';
  }

  dynamic _decode(http.Response response) {
    if (response.body.isEmpty) return null;
    try {
      return jsonDecode(response.body);
    } on FormatException {
      return null;
    }
  }
}
