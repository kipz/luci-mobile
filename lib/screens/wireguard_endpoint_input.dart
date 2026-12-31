import 'package:flutter/foundation.dart';

import 'package:luci_mobile/services/wireguard_validators.dart';

/// Parses an endpoint field: `host:port`, `[IPv6]:port`, a bare IPv6 literal
/// (with the fallback port) or `host:port` with a forced port. Validation
/// rejects malformed forms instead of silently truncating.
@immutable
class WireGuardEndpointInput {
  const WireGuardEndpointInput._({required this.isValid, this.host, this.port});

  factory WireGuardEndpointInput.parse(String raw, {int? fallbackPort}) {
    final text = raw.trim();
    if (text.isEmpty) return const WireGuardEndpointInput._(isValid: false);
    if (text.startsWith('[')) {
      final close = text.indexOf(']');
      if (close <= 1) {
        return const WireGuardEndpointInput._(isValid: false);
      }
      final host = text.substring(1, close);
      if (!isIpv6(host)) {
        return const WireGuardEndpointInput._(isValid: false);
      }
      final rest = text.substring(close + 1);
      if (rest.isEmpty) {
        if (fallbackPort == null || !isValidPort('$fallbackPort')) {
          return const WireGuardEndpointInput._(isValid: false);
        }
        return WireGuardEndpointInput._(
          isValid: true,
          host: host,
          port: fallbackPort,
        );
      }
      if (!rest.startsWith(':')) {
        return const WireGuardEndpointInput._(isValid: false);
      }
      final portText = rest.substring(1);
      if (!isValidPort(portText)) {
        return const WireGuardEndpointInput._(isValid: false);
      }
      return WireGuardEndpointInput._(
        isValid: true,
        host: host,
        port: int.parse(portText),
      );
    }
    final colons = ':'.allMatches(text).length;
    if (colons == 0) {
      if (!isValidEndpointHost(text)) {
        return const WireGuardEndpointInput._(isValid: false);
      }
      if (fallbackPort != null) {
        if (!isValidPort('$fallbackPort')) {
          return const WireGuardEndpointInput._(isValid: false);
        }
        return WireGuardEndpointInput._(
          isValid: true,
          host: text,
          port: fallbackPort,
        );
      }
      return const WireGuardEndpointInput._(isValid: false);
    }
    if (colons == 1) {
      final idx = text.indexOf(':');
      final host = text.substring(0, idx);
      final port = text.substring(idx + 1);
      if (!isValidEndpointHost(host) || !isValidPort(port)) {
        return const WireGuardEndpointInput._(isValid: false);
      }
      return WireGuardEndpointInput._(
        isValid: true,
        host: host,
        port: int.parse(port),
      );
    }
    // Multiple colons: only a bare IPv6 literal is acceptable (fallback
    // port), anything else (e.g. a bad host:port or unbracketed IPv6:port)
    // is rejected.
    if (isIpv6(text)) {
      if (fallbackPort != null) {
        if (!isValidPort('$fallbackPort')) {
          return const WireGuardEndpointInput._(isValid: false);
        }
        return WireGuardEndpointInput._(
          isValid: true,
          host: text,
          port: fallbackPort,
        );
      }
      return const WireGuardEndpointInput._(isValid: false);
    }
    return const WireGuardEndpointInput._(isValid: false);
  }

  final bool isValid;
  final String? host;
  final int? port;
}
