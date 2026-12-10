/// Small shared UI helpers.
library;

import 'package:flutter/material.dart';

/// Colour used for each severity label.
Color severityColor(String severity) {
  return switch (severity) {
    'critical' => const Color(0xFFB3261E),
    'high' => const Color(0xFFD9480F),
    'medium' => const Color(0xFFB26B00),
    _ => const Color(0xFF2E7D32),
  };
}

/// Format a byte count for an edge (for example "623.0 MB").
String formatBytes(int bytes) {
  var size = bytes.toDouble();
  for (final unit in const ['B', 'KB', 'MB', 'GB', 'TB']) {
    if (size < 1024 || unit == 'TB') {
      return unit == 'B'
          ? '${size.toStringAsFixed(0)} $unit'
          : '${size.toStringAsFixed(1)} $unit';
    }
    size /= 1024;
  }
  return '$bytes B';
}

/// Format a timestamp without extra packages.
String formatTimestamp(DateTime value) {
  final local = value.toLocal();
  String two(int n) => n.toString().padLeft(2, '0');
  return '${local.year}-${two(local.month)}-${two(local.day)} '
      '${two(local.hour)}:${two(local.minute)}';
}
