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
  ApiClient({String? baseUrl})
      : baseUrl = baseUrl ??
            const String.fromEnvironment(
              'API_BASE_URL',
              defaultValue: 'http://localhost:8000',
            );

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
