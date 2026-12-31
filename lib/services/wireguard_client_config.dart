/// Pure builder for WireGuard client configs (wg-quick format) and endpoint
/// hints.
///
/// The builder never touches the server private key: it takes the server's
/// *public* key, the endpoint host and the interface listen port. Client
/// addresses are derived from the host entries of the peer's `allowed_ips`
/// (`/32` IPv4, `/128` IPv6) and stay editable; client `AllowedIPs` defaults
/// to a full tunnel with a split-tunnel preset.
library;

import 'dart:convert' as convert;

import 'package:flutter/foundation.dart';

import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/services/wireguard_keys.dart' as keys;
import 'package:luci_mobile/utils/uci_values.dart';

/// Default client keepalive (seconds), independent of the router-side peer
/// keepalive.
const int defaultWireGuardClientKeepalive = 25;

/// Default full-tunnel client `AllowedIPs`.
const List<String> defaultWireGuardClientAllowedIps = ['0.0.0.0/0', '::/0'];

/// Default client `DNS` when the LAN IPv4 cannot be inferred: empty, so the
/// `DNS` line is omitted and the client uses the tunnel/system resolver
/// instead of a hardcoded third-party resolver.
const List<String> defaultWireGuardClientDns = [];

/// Editable options for generating a client config. Not written back to UCI.
@immutable
class WireGuardClientConfigOptions {
  const WireGuardClientConfigOptions({
    required this.serverPublicKey,
    required this.endpointHost,
    this.endpointPort = wireGuardDefaultListenPort,
    this.clientPrivateKey,
    this.clientPublicKey,
    this.clientAddresses = const [],
    this.clientAllowedIps = defaultWireGuardClientAllowedIps,
    this.dns = defaultWireGuardClientDns,
    this.clientKeepalive = defaultWireGuardClientKeepalive,
    this.presharedKey,
    this.listenPort,
  });

  /// Server public key (Base64 44 chars).
  final String serverPublicKey;

  /// Endpoint host without brackets (hostname, IPv4 or IPv6). IPv6 is
  /// bracketed in the rendered config.
  final String endpointHost;

  /// The server interface's listen port.
  final int endpointPort;

  /// Client private key. Never logged or printed.
  final String? clientPrivateKey;

  /// Optional client public key for pair validation (must match the private
  /// key when both are supplied).
  final String? clientPublicKey;

  /// Client `Address` entries (e.g. `10.10.0.2/32`).
  final List<String> clientAddresses;

  /// Client `AllowedIPs`. Defaults to full tunnel (`0.0.0.0/0, ::/0`).
  final List<String> clientAllowedIps;

  /// Client `DNS` servers.
  final List<String> dns;

  /// Client `PersistentKeepalive` (seconds); null/0 omits the line.
  final int? clientKeepalive;

  /// Optional preshared key.
  final String? presharedKey;

  /// Client `ListenPort` — the router-side peer's `endpoint_port`, not the
  /// server's listen port.
  final int? listenPort;

  WireGuardClientConfigOptions copyWith({
    String? serverPublicKey,
    String? endpointHost,
    int? endpointPort,
    String? clientPrivateKey,
    String? clientPublicKey,
    List<String>? clientAddresses,
    List<String>? clientAllowedIps,
    List<String>? dns,
    int? clientKeepalive,
    bool clearClientKeepalive = false,
    String? presharedKey,
    int? listenPort,
    bool clearListenPort = false,
  }) => WireGuardClientConfigOptions(
    serverPublicKey: serverPublicKey ?? this.serverPublicKey,
    endpointHost: endpointHost ?? this.endpointHost,
    endpointPort: endpointPort ?? this.endpointPort,
    clientPrivateKey: clientPrivateKey ?? this.clientPrivateKey,
    clientPublicKey: clientPublicKey ?? this.clientPublicKey,
    clientAddresses: clientAddresses ?? this.clientAddresses,
    clientAllowedIps: clientAllowedIps ?? this.clientAllowedIps,
    dns: dns ?? this.dns,
    clientKeepalive: clearClientKeepalive
        ? null
        : (clientKeepalive ?? this.clientKeepalive),
    presharedKey: presharedKey ?? this.presharedKey,
    listenPort: clearListenPort ? null : (listenPort ?? this.listenPort),
  );

  @override
  String toString() =>
      'WireGuardClientConfigOptions(endpoint: $endpointHost:$endpointPort, '
      'serverPublicKey: ${_redact(serverPublicKey)}, '
      'clientPublicKey: ${_redact(clientPublicKey)}, '
      'clientPrivateKey: ${_redact(clientPrivateKey)}, '
      'presharedKey: ${_redact(presharedKey)}, '
      'addresses: $clientAddresses, allowedIps: $clientAllowedIps, '
      'dns: $dns, keepalive: $clientKeepalive, listenPort: $listenPort)';
}

/// How the client routes traffic.
enum WireGuardTunnelMode {
  /// All traffic through the tunnel: `AllowedIPs = 0.0.0.0/0, ::/0`.
  full,

  /// Only the tunnel's own subnets (or the supplied custom list).
  split,
}

/// Formats a host and port for an endpoint: IPv6 gets brackets, IPv4 and
/// hostnames do not.
String formatWireGuardEndpoint(String host, int port) {
  final trimmed = host.trim();
  final bracketed = trimmed.startsWith('[') && trimmed.endsWith(']')
      ? trimmed
      : trimmed.contains(':')
      ? '[$trimmed]'
      : trimmed;
  return '$bracketed:$port';
}

/// Whether [key] is a canonical Base64 44-char WireGuard key (the strict
/// decoder used by wg-quick/WireGuard rejects non-zero padding bits).
bool _isCanonicalKey(String key) {
  if (!keys.isValidWireGuardKey(key)) return false;
  try {
    final decoded = convert.base64Decode(key);
    return decoded.length == 32 && convert.base64Encode(decoded) == key;
  } on FormatException {
    return false;
  }
}

/// Parses a comma/whitespace-separated DNS field into trimmed entries.
/// Entries are NOT silently rewritten: `host:port` is kept as written and
/// validated (via [isValidWireGuardDnsEntry]) before staging/building, so a
/// malformed `host:port` is reported instead of being truncated. Duplicates
/// are dropped, order is preserved.
List<String> parseWireGuardDnsList(String raw) {
  final out = <String>[];
  for (final part in raw.split(RegExp(r'[,\s]+'))) {
    final entry = part.trim();
    if (entry.isNotEmpty && !out.contains(entry)) out.add(entry);
  }
  return out;
}

/// Validates one DNS entry. Accepts an IPv4/IPv6 address, a hostname, or
/// `IPv4:port` / `hostname:port` / `[IPv6]:port` with a numeric port in
/// 1..65535. A bare `host:port` that is not a valid IPv6 literal is rejected
/// (not silently split) unless it carries a valid port.
bool isValidWireGuardDnsEntry(String raw) {
  final entry = raw.trim();
  if (entry.isEmpty) return false;
  var host = entry;
  int? port;
  if (entry.startsWith('[')) {
    final end = entry.indexOf(']');
    if (end <= 1) return false;
    host = entry.substring(1, end);
    final rest = entry.substring(end + 1);
    if (rest.isNotEmpty) {
      if (!rest.startsWith(':')) return false;
      port = int.tryParse(rest.substring(1));
      if (port == null || port < 1 || port > 65535) return false;
    }
  } else if (entry.contains(':') && !expressionIsPureIpv6(entry)) {
    final lastColon = entry.lastIndexOf(':');
    final before = entry.substring(0, lastColon);
    final after = entry.substring(lastColon + 1);
    // A single colon means host:port; multiple colons that are not a valid
    // IPv6 literal are malformed.
    if (before.contains(':')) return false;
    final parsed = int.tryParse(after);
    if (parsed == null || parsed < 1 || parsed > 65535) return false;
    host = before;
    port = parsed;
  }
  if (host.contains(':')) return expressionIsPureIpv6(host);
  if (host.isEmpty) return false;
  return isValidEndpointHintHost(host);
}

bool expressionIsPureIpv6(String raw) {
  final text = raw.trim();
  if (!text.contains(':')) return false;
  final doubleColon = text.indexOf('::');
  if (doubleColon != text.lastIndexOf('::')) return false;
  final parts = text.split(':');
  var nonEmpty = 0;
  for (final p in parts) {
    if (p.isEmpty) continue;
    if (p.length > 4 || !RegExp(r'^[0-9A-Fa-f]{1,4}$').hasMatch(p)) {
      return false;
    }
    nonEmpty++;
  }
  return doubleColon >= 0 ? nonEmpty < 8 : nonEmpty == 8;
}

/// Endpoint hints extracted from router configs, in priority order:
/// 1. enabled `ddns` service `lookup_host`
/// 2. FQDN system hostname (contains a dot)
/// 3. WAN IPv4
/// 4. WAN6 IPv6 addresses
/// 5. LAN IPv4 (address or DNS default)
@immutable
class WireGuardEndpointHints {
  const WireGuardEndpointHints({
    this.ddnsHostnames = const [],
    this.systemHostname,
    this.wanIpv4,
    this.wanIpv6 = const [],
    this.lanIpv4,
  });

  final List<String> ddnsHostnames;
  final String? systemHostname;
  final String? wanIpv4;
  final List<String> wanIpv6;
  final String? lanIpv4;

  /// All hints in priority order, de-duplicated.
  List<String> get all {
    final out = <String>[];
    void add(String? value) {
      final v = value?.trim();
      if (v == null || v.isEmpty) return;
      if (!out.contains(v)) out.add(v);
    }

    for (final h in ddnsHostnames) {
      add(h);
    }
    add(systemHostname);
    add(wanIpv4);
    for (final v in wanIpv6) {
      add(v);
    }
    add(lanIpv4);
    return List.unmodifiable(out);
  }

  /// The most likely public endpoint: the first hint, else null.
  String? get primary => all.isEmpty ? null : all.first;

  /// Default DNS servers for the client: the LAN IPv4 address, else
  /// [defaultWireGuardClientDns].
  List<String> get defaultDns => lanIpv4 != null && lanIpv4!.trim().isNotEmpty
      ? [lanIpv4!.trim()]
      : defaultWireGuardClientDns;

  bool get isEmpty => all.isEmpty;

  /// Extracts hints from already-fetched config values:
  /// - [ddnsValues]: `uci.get ddns` values map
  /// - [systemValues]: `uci.get system` values map
  /// - [networkValues]: `uci.get network` values map
  /// - [interfaceDump]: `network.interface dump` rows (optional), used for
  ///   live WAN/WAN6 addresses when config has none
  static WireGuardEndpointHints fromConfigs({
    Map<String, dynamic>? ddnsValues,
    Map<String, dynamic>? systemValues,
    Map<String, dynamic>? networkValues,
    Object? interfaceDump,
  }) {
    final ddns = <String>[];
    if (ddnsValues != null) {
      for (final entry in uciSections(ddnsValues, 'service')) {
        final section = entry.value;
        if (!uciBool(section['enabled'], orElse: true)) continue;
        final host = uciText(section['lookup_host']);
        if (host != null && isValidEndpointHintHost(host)) ddns.add(host);
      }
    }

    String? systemHostname;
    if (systemValues != null) {
      // `hostname` may live in a `config system` section (`.type == 'system'`)
      // or in the unnamed default section keyed `system` without a type.
      for (final entry in systemValues.entries) {
        final raw = entry.value;
        if (raw is! Map) continue;
        final type = raw['.type'];
        if (type != null && type != 'system') continue;
        final host = uciText(raw['hostname']);
        if (host != null &&
            host.contains('.') &&
            isValidEndpointHintHost(host)) {
          systemHostname = host;
          break;
        }
      }
    }

    String? wanIpv4;
    final wanIpv6 = <String>[];
    String? lanIpv4;
    if (networkValues != null) {
      for (final entry in uciSections(networkValues, 'interface')) {
        final name = (uciText(entry.value['.name']) ?? entry.key).toLowerCase();
        final ipaddr = uciText(entry.value['ipaddr']);
        if (name == 'lan') {
          if (ipaddr != null && _looksLikeIpv4(ipaddr)) lanIpv4 ??= ipaddr;
        } else if (name == 'wan' || name == 'wan6') {
          if (ipaddr != null && _looksLikeIpv4(ipaddr)) {
            if (name == 'wan') wanIpv4 ??= ipaddr;
          }
          // `wan6` (and occasionally `wan`) can carry IPv6 via `ipaddr` as a
          // list or a `/prefix` string; collect the bare host address.
          final hosts = <String>[
            ?ipaddr,
            ...uciList(entry.value['ipaddr']),
            ...uciList(entry.value['addresses']),
          ];
          for (final hostEntry in hosts) {
            final host = hostEntry.split('/').first.trim();
            if (host.contains(':') && _looksLikeIpv6(host)) {
              if (!wanIpv6.contains(host)) wanIpv6.add(host);
            }
          }
        }
      }
      // `proto=static` addresses list may carry the LAN IPv4 too.
      if (lanIpv4 == null) {
        for (final entry in uciSections(networkValues, 'interface')) {
          final name = (uciText(entry.value['.name']) ?? entry.key)
              .toLowerCase();
          if (name != 'lan') continue;
          for (final addr in uciList(entry.value['addresses'])) {
            final host = addr.split('/').first;
            if (_looksLikeIpv4(host)) {
              lanIpv4 = host;
              break;
            }
          }
          if (lanIpv4 != null) break;
        }
      }
      // WAN/WAN6 static `addresses` (proto=static) carry their host address
      // there too.
      for (final entry in uciSections(networkValues, 'interface')) {
        final name = (uciText(entry.value['.name']) ?? entry.key).toLowerCase();
        if (name != 'wan' && name != 'wan6') continue;
        for (final addr in uciList(entry.value['addresses'])) {
          final host = addr.split('/').first.trim();
          if (_looksLikeIpv4(host)) {
            if (name == 'wan') wanIpv4 ??= host;
          } else if (host.contains(':') && _looksLikeIpv6(host)) {
            if (!wanIpv6.contains(host)) wanIpv6.add(host);
          }
        }
      }
    }

    // Live addresses from `network.interface dump` supplement config when
    // config had none.
    if (interfaceDump != null) {
      // `network.interface dump` is `{"interface": [{interface, up,
      // ipv4-address: [{address, mask}], ipv6-address: [...]}]}`; accept a
      // flat list of rows or a map of rows keyed by name as well.
      Iterable<Map<String, dynamic>> dumpRows(Object? source) sync* {
        if (source is List) {
          for (final row in source) {
            if (row is Map) yield Map<String, dynamic>.from(row);
          }
        } else if (source is Map) {
          // ubus `network.interface dump` returns `{"interface": [rows...]}`.
          final nested = source['interface'];
          if (nested is List) {
            for (final row in nested) {
              if (row is Map) yield Map<String, dynamic>.from(row);
            }
            return;
          }
          // Also accept a map keyed by interface name.
          for (final entry in source.entries) {
            if (entry.value is! Map) continue;
            final row = Map<String, dynamic>.from(entry.value as Map);
            row['interface'] ??= entry.key;
            yield row;
          }
        }
      }

      for (final row in dumpRows(interfaceDump)) {
        final name = (row['interface']?.toString() ?? '').toLowerCase();
        if (name != 'wan' && name != 'wan6' && name != 'lan') continue;
        if (row['up'] == false || row['up'] == 0) continue;
        final v4Rows = row['ipv4-address'];
        final v6Rows = row['ipv6-address'];
        if (v4Rows is List) {
          for (final item in v4Rows) {
            if (item is! Map) continue;
            final addr = (item['address'] ?? item['addr'])?.toString().trim();
            if (addr == null || addr.isEmpty) continue;
            if (name == 'wan') wanIpv4 ??= addr;
            if (name == 'lan') lanIpv4 ??= addr;
          }
        }
        if (v6Rows is List) {
          for (final item in v6Rows) {
            if (item is! Map) continue;
            final addr = (item['address'] ?? item['addr'])?.toString().trim();
            if (addr == null || addr.isEmpty) continue;
            if (name == 'wan' || name == 'wan6') {
              if (!wanIpv6.contains(addr)) wanIpv6.add(addr);
            }
          }
        }
      }
    }

    return WireGuardEndpointHints(
      ddnsHostnames: List.unmodifiable(ddns),
      systemHostname: systemHostname,
      wanIpv4: wanIpv4,
      wanIpv6: List.unmodifiable(wanIpv6),
      lanIpv4: lanIpv4,
    );
  }
}

/// Builds wg-quick client configs.
class WireGuardClientConfig {
  const WireGuardClientConfig._();

  /// Derives the client's `Address` entries from a peer's `allowed_ips` host
  /// entries: `/32` IPv4 and `/128` IPv6 only. Subnet entries (e.g.
  /// `10.10.0.0/24`, `::/0`) and bare hosts are AllowedIPs, not the device's
  /// address.
  static List<String> clientAddressesFromAllowedIps(
    Iterable<String> allowedIps,
  ) {
    final out = <String>[];
    for (final raw in allowedIps) {
      final text = raw.trim();
      if (text.isEmpty) continue;
      final slash = text.indexOf('/');
      if (slash <= 0) continue;
      final host = text.substring(0, slash).trim();
      final prefix = text.substring(slash + 1).trim();
      if ((prefix == '32' && _looksLikeIpv4(host)) ||
          (prefix == '128' && _looksLikeIpv6(host))) {
        if (!out.contains(text)) out.add(text);
      }
    }
    return out;
  }

  /// Builds the default options for an existing peer on [tunnel], using
  /// [hints] for the endpoint and DNS defaults.
  static WireGuardClientConfigOptions optionsForPeer({
    required WireGuardTunnel tunnel,
    required WireGuardPeerStatus peer,
    String? serverPublicKey,
    WireGuardEndpointHints hints = const WireGuardEndpointHints(),
    String? endpointHost,
    int? endpointPort,
    String? clientPrivateKey,
    WireGuardTunnelMode mode = WireGuardTunnelMode.full,
    List<String>? splitAllowedIps,
  }) {
    final host = endpointHost ?? hints.primary ?? '';
    final addresses = clientAddressesFromAllowedIps(peer.allowedIps);
    final allowed = mode == WireGuardTunnelMode.full
        ? defaultWireGuardClientAllowedIps
        : splitAllowedIps ??
              [
                for (final a in tunnel.addresses)
                  if (_networkCidr(a) != null) _networkCidr(a)!,
                for (final a in peer.allowedIps)
                  if (!addresses.contains(a.trim())) a.trim(),
              ];
    return WireGuardClientConfigOptions(
      serverPublicKey:
          serverPublicKey ??
          tunnel.publicKey ??
          tunnel.effectivePublicKey ??
          '',
      endpointHost: host,
      endpointPort:
          endpointPort ?? tunnel.listenPort ?? wireGuardDefaultListenPort,
      clientPrivateKey: clientPrivateKey ?? peer.privateKey,
      clientPublicKey: peer.publicKey,
      clientAddresses: addresses,
      clientAllowedIps: allowed.isEmpty
          ? defaultWireGuardClientAllowedIps
          : allowed,
      dns: hints.defaultDns,
      clientKeepalive: defaultWireGuardClientKeepalive,
      presharedKey: peer.presharedKey,
      listenPort: peer.endpointPort,
    );
  }

  /// Renders [options] as a wg-quick config. Throws [ArgumentError] when a
  /// required field (server public key, endpoint host, client private key)
  /// is missing or malformed. Undefined optional fields are omitted; no
  /// comment placeholders are emitted.
  static String build(WireGuardClientConfigOptions options) {
    final errors = validate(options);
    if (errors.isNotEmpty) throw ArgumentError(errors.join(' '));
    final lines = <String>[
      '[Interface]',
      'PrivateKey = ${options.clientPrivateKey!.trim()}',
      if (_cleanList(options.clientAddresses).isNotEmpty)
        'Address = ${_cleanList(options.clientAddresses).join(', ')}',
      if (_cleanList(options.dns).isNotEmpty)
        'DNS = ${_cleanList(options.dns).join(', ')}',
      if (options.listenPort != null && options.listenPort! > 0)
        'ListenPort = ${options.listenPort}',
      '[Peer]',
      'PublicKey = ${options.serverPublicKey.trim()}',
      if (_nonEmpty(options.presharedKey) != null)
        'PresharedKey = ${options.presharedKey!.trim()}',
      if (_cleanList(options.clientAllowedIps).isNotEmpty)
        'AllowedIPs = ${_cleanList(options.clientAllowedIps).join(', ')}',
      'Endpoint = ${formatWireGuardEndpoint(options.endpointHost, options.endpointPort)}',
      if (options.clientKeepalive != null && options.clientKeepalive! > 0)
        'PersistentKeepalive = ${options.clientKeepalive}',
    ];
    return '${lines.join('\n')}\n';
  }

  /// Validates [options] before rendering.
  static List<String> validate(WireGuardClientConfigOptions options) {
    final errors = <String>[];
    if (!_isCanonicalKey(options.serverPublicKey.trim())) {
      errors.add('Server public key must be a 44-character Base64 key.');
    }
    final host = options.endpointHost.trim();
    if (host.isEmpty) {
      errors.add('Endpoint host is required.');
    } else if (!isValidEndpointHintHost(host)) {
      errors.add('Endpoint host must be a hostname, IPv4 or IPv6 address.');
    }
    if (options.endpointPort < 1 || options.endpointPort > 65535) {
      errors.add('Endpoint port must be between 1 and 65535.');
    }
    final priv = _nonEmpty(options.clientPrivateKey);
    if (priv == null) {
      errors.add('A client private key is required.');
    } else if (!_isCanonicalKey(priv)) {
      errors.add('Client private key must be a 44-character Base64 key.');
    }
    final pub = _nonEmpty(options.clientPublicKey);
    if (pub != null && !_isCanonicalKey(pub)) {
      errors.add('Client public key must be a 44-character Base64 key.');
    }
    if (priv != null && pub != null && priv == pub) {
      errors.add('Client public key must not equal the private key.');
    }
    final psk = _nonEmpty(options.presharedKey);
    if (psk != null && !_isCanonicalKey(psk)) {
      errors.add('Preshared key must be a 44-character Base64 key.');
    }
    for (final addr in _cleanList(options.clientAddresses)) {
      if (!_isValidCidr(addr)) errors.add('Invalid Address entry: $addr');
    }
    for (final allowed in _cleanList(options.clientAllowedIps)) {
      if (!_isValidCidr(allowed)) {
        errors.add('Invalid AllowedIPs entry: $allowed');
      }
    }
    for (final dns in _cleanList(options.dns)) {
      if (!isValidWireGuardDnsEntry(dns)) {
        errors.add('Invalid DNS entry: $dns');
      }
    }
    final keepalive = options.clientKeepalive;
    if (keepalive != null && (keepalive < 0 || keepalive > 65535)) {
      errors.add('Keepalive must be between 0 and 65535 seconds.');
    }
    final listenPort = options.listenPort;
    if (listenPort != null && (listenPort < 1 || listenPort > 65535)) {
      errors.add('ListenPort must be between 1 and 65535.');
    }
    return errors;
  }
}

/// Whether [raw] looks like a hostname, IPv4 or unbracketed IPv6 suitable as
/// an endpoint or DNS hint. Brackets are rejected (endpoint host is stored
/// unbracketed; formatting adds them).
bool isValidEndpointHintHost(String raw) {
  final text = raw.trim();
  if (text.isEmpty || text.length > 253) return false;
  if (text.startsWith('[') || text.endsWith(']')) return false;
  if (text.contains(RegExp(r'[\s/@#]'))) return false;
  if (_looksLikeIpv4(text)) return true;
  if (_looksLikeIpv6(text)) return true;
  final name = text.endsWith('.') ? text.substring(0, text.length - 1) : text;
  if (name.isEmpty || name.length > 253) return false;
  return name
      .split('.')
      .every(
        (l) =>
            l.isNotEmpty &&
            l.length <= 63 &&
            RegExp(r'^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$').hasMatch(l),
      );
}

bool _looksLikeIpv4(String raw) {
  final parts = raw.split('.');
  if (parts.length != 4) return false;
  for (final p in parts) {
    if (!RegExp(r'^(0|[1-9][0-9]{0,2})$').hasMatch(p)) return false;
    if (int.parse(p) > 255) return false;
  }
  return true;
}

bool _looksLikeIpv6(String raw) {
  if (!raw.contains(':')) return false;
  if (raw.contains('%') || raw.contains('[') || raw.contains(']')) {
    return false;
  }
  if (raw.contains('.')) {
    return true; // embedded IPv4 form: left to host validation
  }
  final doubleColon = raw.indexOf('::');
  if (doubleColon != raw.lastIndexOf('::')) return false;
  final parts = raw.split(':');
  var nonEmpty = 0;
  for (final p in parts) {
    if (p.isEmpty) continue;
    if (p.length > 4) return false;
    if (!RegExp(r'^[0-9A-Fa-f]{1,4}$').hasMatch(p)) return false;
    nonEmpty++;
  }
  if (doubleColon >= 0) return nonEmpty < 8;
  return nonEmpty == 8;
}

bool _isValidCidr(String raw) {
  final text = raw.trim();
  final slash = text.indexOf('/');
  if (slash <= 0 || slash != text.lastIndexOf('/')) return false;
  final host = text.substring(0, slash);
  final prefixText = text.substring(slash + 1);
  if (!RegExp(r'^(0|[1-9][0-9]{0,2})$').hasMatch(prefixText)) return false;
  final prefix = int.parse(prefixText);
  if (_looksLikeIpv4(host)) return prefix <= 32;
  if (_looksLikeIpv6(host)) return prefix <= 128;
  return false;
}

String? _networkCidr(String raw) {
  final text = raw.trim();
  final slash = text.indexOf('/');
  if (slash <= 0) return null;
  final host = text.substring(0, slash);
  final prefix = text.substring(slash + 1);
  if (!_looksLikeIpv4(host) || !RegExp(r'^[0-9]+$').hasMatch(prefix)) {
    return text; // IPv6 or other CIDR: keep as given
  }
  final p = int.parse(prefix);
  if (p < 0 || p > 32) return text;
  final octets = host.split('.').map(int.parse).toList();
  var value =
      (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
  final mask = p == 0 ? 0 : (0xffffffff << (32 - p)) & 0xffffffff;
  value &= mask;
  return '${(value >> 24) & 0xff}.${(value >> 16) & 0xff}.'
      '${(value >> 8) & 0xff}.${value & 0xff}/$p';
}

String? _nonEmpty(String? value) {
  final trimmed = value?.trim();
  return trimmed == null || trimmed.isEmpty ? null : trimmed;
}

List<String> _cleanList(Iterable<String> values) => [
  for (final value in values)
    if (value.trim().isNotEmpty) value.trim(),
];

String _redact(String? value) {
  if (value == null || value.isEmpty) return 'null';
  return '<redacted ${value.length} chars>';
}
