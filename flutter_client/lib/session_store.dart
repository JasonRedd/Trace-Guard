/// Keeps the session token in secure storage.
///
/// `flutter_secure_storage` uses the platform keystore on Android/iOS and an
/// encrypted value in localStorage on the web. The token never goes into
/// shared preferences or a URL.
library;

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

class SessionStore {
  SessionStore([FlutterSecureStorage? storage])
      : _storage = storage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(encryptedSharedPreferences: true),
            );

  static const _tokenKey = 'traceguard_session_token';
  static const _onboardingKey = 'traceguard_onboarding_done';
  final FlutterSecureStorage _storage;

  Future<String?> readToken() async {
    try {
      return await _storage.read(key: _tokenKey);
    } catch (_) {
      // Storage may be unavailable (for example a locked browser profile).
      return null;
    }
  }

  Future<void> writeToken(String token) async {
    await _storage.write(key: _tokenKey, value: token);
  }

  Future<void> clear() async {
    try {
      await _storage.delete(key: _tokenKey);
    } catch (_) {
      // Nothing to clear when storage is unavailable.
    }
  }

  Future<bool> onboardingDone() async {
    try {
      return await _storage.read(key: _onboardingKey) == '1';
    } catch (_) {
      return false;
    }
  }

  Future<void> setOnboardingDone() async {
    try {
      await _storage.write(key: _onboardingKey, value: '1');
    } catch (_) {
      // Ignore storage failures.
    }
  }
}
