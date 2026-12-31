/// Pure validation and allocation helpers for the WireGuard UI forms.
///
/// Kept free of Flutter so widget tests and the sheets validate identically.
/// The backend planner re-validates before emitting operations; these exist so
/// a form can show an error and disable its confirm action before anything is
/// sent to the router.
library;

import 'dart:math' as math;

/// A 44-character Base64 WireGuard key (`wg genkey`/`wg pubkey` shape).
final RegExp wireGuardKeyPattern = RegExp(r'^[A-Za-z0-9+/]{43}=$');

/// A DNS label or hostname with at least one dot (an FQDN).
final RegExp _fqdnPattern = RegExp(
  r'^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$',
);

/// A single hostname label, e.g. `edge` or `edge.lan`.
final RegExp _hostnamePattern = RegExp(
  r'^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$',
);

final RegExp _ipv4Pattern = RegExp(
  r'^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}'
  r'(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$',
);

final RegExp _cidrV4Pattern = RegExp(
  r'^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}'
  r'(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])/(3[0-2]|[12]?[0-9])$',
);

final RegExp _cidrV6Pattern = RegExp(
  r'^[0-9A-Fa-f:]+:[0-9A-Fa-f:.]*/(12[0-8]|1[01][0-9]|[1-9]?[0-9])$',
);

/// Whether [value] is a syntactically valid 44-character key.
bool isValidWireGuardKey(String? value) {
  final key = value?.trim();
  return key != null && wireGuardKeyPattern.hasMatch(key);
}

/// Whether [value] is a valid host for an endpoint: an IPv4 literal, an IPv6
/// literal (without brackets), or a DNS name with at least one dot.
///
/// `endpoint_host` in UCI stores IPv6 without brackets; a bracketed literal
/// typed by the user is accepted and normalized by callers.
bool isValidEndpointHost(String? value) {
  var host = value?.trim() ?? '';
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.substring(1, host.length - 1);
  }
  if (host.isEmpty) return false;
  if (_ipv4Pattern.hasMatch(host)) return true;
  if (host.contains(':')) return isIpv6(host);
  return _fqdnPattern.hasMatch(host);
}

/// Whether [value] contains a colon and only hex digits/colons/dots and at
/// least two colons: a pragmatic IPv6 syntax check (the internet address
/// parser is not available without `dart:io`, and forms run in tests too).
bool isIpv6(String value) {
  final host = value.trim();
  if (!host.contains(':') || !RegExp(r'^[0-9A-Fa-f:.]+$').hasMatch(host)) {
    return false;
  }
  if (RegExp(r'::.*::').hasMatch(host)) {
    final zones = '::'.allMatches(host).length;
    if (zones > 1) return false;
  }
  final parts = host.split(':');
  // An embedded IPv4 tail is allowed in the last part.
  final last = parts.removeLast();
  if (last.contains('.')) {
    if (!_ipv4Pattern.hasMatch(last)) return false;
    parts.add('0');
  }
  if (parts.any((p) => p.length > 4)) return false;
  final doubleColon = host.contains('::');
  final count = parts.where((p) => p.isNotEmpty).length;
  if (doubleColon) return count < 8;
  return count == 8;
}

/// Whether [value] is a valid TCP/UDP port (`1..65535`).
bool isValidPort(String? value) {
  final port = int.tryParse(value?.trim() ?? '');
  return port != null && port >= 1 && port <= 65535;
}

/// Whether [value] is a valid CIDR: IPv4 `a.b.c.d/n` or IPv6 `addr/n`.
bool isValidCidr(String? value) {
  final text = value?.trim() ?? '';
  if (_cidrV4Pattern.hasMatch(text)) return true;
  if (_cidrV6Pattern.hasMatch(text)) {
    final slash = text.indexOf('/');
    return isIpv6(text.substring(0, slash));
  }
  return false;
}

/// Splits a comma/newline separated list of CIDRs, trimming and dropping
/// blanks.
List<String> parseCidrList(String raw) => [
  for (final part in raw.split(RegExp(r'[,\n]')))
    if (part.trim().isNotEmpty) part.trim(),
];

/// First [raw] entry that is not a valid CIDR, or null when all are valid.
String? invalidCidrIn(String raw) {
  for (final entry in parseCidrList(raw)) {
    if (!isValidCidr(entry)) return entry;
  }
  return null;
}

/// Whether [value] is a valid keepalive: 0..65535 or `off`/empty.
bool isValidKeepalive(String? value) {
  final text = value?.trim().toLowerCase() ?? '';
  if (text.isEmpty || text == 'off') return true;
  final seconds = int.tryParse(text);
  return seconds != null && seconds >= 0 && seconds <= 65535;
}

/// Whether [value] is a valid MTU, or empty (unset).
bool isValidMtu(String? value) {
  final text = value?.trim() ?? '';
  if (text.isEmpty) return true;
  final mtu = int.tryParse(text);
  return mtu != null && mtu >= 576 && mtu <= 9000;
}

/// Whether [value] is a valid fwmark, or empty (unset). Accepts `off`, a
/// decimal, or a `0x`-prefixed hex value up to 32 bits.
bool isValidFwmark(String? value) {
  final text = value?.trim().toLowerCase() ?? '';
  if (text.isEmpty || text == 'off') return true;
  if (text.startsWith('0x')) {
    return RegExp(r'^0x[0-9a-f]{1,8}$').hasMatch(text);
  }
  final n = int.tryParse(text);
  return n != null && n >= 0 && n <= 0xFFFFFFFF;
}

/// A parsed IPv4 address plus prefix length, for subnet guessing.
({int address, int prefix})? _parseCidrV4(String cidr) {
  final parts = cidr.trim().split('/');
  if (parts.length != 2) return null;
  if (!_ipv4Pattern.hasMatch(parts[0])) return null;
  final prefix = int.tryParse(parts[1]);
  if (prefix == null || prefix < 0 || prefix > 32) return null;
  final octets = parts[0].split('.').map(int.parse).toList();
  final address =
      (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
  return (address: address, prefix: prefix);
}

int _maskOf(int prefix) =>
    prefix == 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF;

String _v4(int address) =>
    '${(address >> 24) & 0xFF}.${(address >> 16) & 0xFF}.'
    '${(address >> 8) & 0xFF}.${address & 0xFF}';

/// Suggests the next free `/32` address for a new peer, given the tunnel's
/// configured [tunnelAddresses] (e.g. `10.10.0.1/24`) and the existing peer
/// `allowed_ips` lists.
///
/// Picks the first subnet whose prefix is `/29` or shorter, prefers the IPv4
/// subnet advertised by [tunnelAddresses] with a `/24` or similar LAN prefix,
/// and returns the lowest host address (skipping network, broadcast and the
/// router's own addresses) not used by any existing peer. Returns null when
/// no IPv4 subnet is available.
String? suggestNextClientAddress({
  required List<String> tunnelAddresses,
  required Iterable<List<String>> existingPeerAllowedIps,
}) {
  final used = <int>{};
  for (final list in existingPeerAllowedIps) {
    for (final entry in list) {
      final cidr = _parseCidrV4(entry);
      if (cidr == null) continue;
      if (cidr.prefix == 32) {
        used.add(cidr.address);
      } else {
        // A whole used subnet: mark it all.
        final mask = _maskOf(cidr.prefix);
        final network = cidr.address & mask;
        final size = cidr.prefix == 0 ? (1 << 32) : (1 << (32 - cidr.prefix));
        if (size <= 65536) {
          for (var i = 0; i < size; i++) {
            used.add(network + i);
          }
        }
      }
    }
  }

  // Prefer a subnet from the tunnel's IPv4 addresses; the primary `/24`-ish
  // one first. Fall back to the first short-prefix IPv4 subnet among peer
  // allowed IPs.
  ({int network, int prefix})? subnet;
  final candidates = <({int network, int prefix})>[];
  for (final cidr in tunnelAddresses) {
    final parsed = _parseCidrV4(cidr);
    if (parsed == null) continue;
    final mask = _maskOf(parsed.prefix);
    candidates.add((network: parsed.address & mask, prefix: parsed.prefix));
  }
  for (final list in existingPeerAllowedIps) {
    for (final entry in list) {
      final parsed = _parseCidrV4(entry);
      if (parsed == null || parsed.prefix == 32) continue;
      final mask = _maskOf(parsed.prefix);
      candidates.add((network: parsed.address & mask, prefix: parsed.prefix));
    }
  }
  // Sort: /24.. shorter prefixes first (more room), then by network order.
  candidates.sort((a, b) {
    final byPrefix = a.prefix.compareTo(b.prefix);
    if (byPrefix != 0) return byPrefix;
    return a.network.compareTo(b.network);
  });
  for (final c in candidates) {
    if (c.prefix <= 30) {
      subnet = c;
      break;
    }
  }
  if (subnet == null) return null;

  final hostBits = 32 - subnet.prefix;
  final size = hostBits >= 32 ? 0x100000000 : math.min(1 << hostBits, 65536);
  // Skip network and broadcast for prefixes shorter than /31.
  final first = subnet.prefix <= 30 ? 1 : 0;
  final last = subnet.prefix <= 30 ? size - 2 : size - 1;
  // Also skip the router's own addresses in this subnet.
  final routerAddresses = <int>{};
  for (final cidr in tunnelAddresses) {
    final parsed = _parseCidrV4(cidr);
    if (parsed != null &&
        (parsed.address & _maskOf(subnet.prefix)) == subnet.network) {
      routerAddresses.add(parsed.address);
    }
  }
  for (var i = first; i <= last; i++) {
    final candidate = subnet.network + i;
    if (used.contains(candidate) || routerAddresses.contains(candidate)) {
      continue;
    }
    return '${_v4(candidate)}/32';
  }
  return null;
}

/// Whether [value] looks like a hostname (for the FQDN endpoint hint check).
bool isFqdnHost(String value) => _fqdnPattern.hasMatch(value.trim());

/// Whether [value] is a hostname (with or without dots), for `system` config
/// hostname hints. Rejects the default `OpenWrt`.
bool isRouterHostname(String value) {
  final host = value.trim();
  if (host.isEmpty || host.toLowerCase() == 'openwrt') return false;
  return _hostnamePattern.hasMatch(host);
}

/// Best-effort default DNS for a client config: the router's LAN IPv4
/// address from `network.lan`, else the tunnel's own IPv4 server address,
/// else empty.
String suggestClientDns({
  required Map<String, dynamic> networkConfig,
  required List<String> tunnelAddresses,
}) {
  final lan = networkConfig['lan'];
  if (lan is Map) {
    final raw = lan['ipaddr'];
    final text = raw is List && raw.isNotEmpty
        ? raw.first.toString()
        : raw?.toString();
    if (text != null && _ipv4Pattern.hasMatch(text.trim())) return text.trim();
  }
  for (final cidr in tunnelAddresses) {
    final parsed = _parseCidrV4(cidr);
    if (parsed != null) return _v4(parsed.address);
  }
  return '';
}

/// Collects best-effort endpoint hints in the order the plan specifies:
/// enabled `ddns` services' `lookup_host`, then an FQDN `system` hostname,
/// then WAN IPv4, then WAN6 addresses. Each hint carries its label key
/// material (`ddns`, `hostname`, `wan`, `wan6`).
List<({String source, String host})> collectEndpointHints({
  Map<String, dynamic>? ddnsConfig,
  Map<String, dynamic>? systemConfig,
  Map<String, dynamic>? networkConfig,
}) {
  final hints = <({String source, String host})>[];
  final seen = <String>{};
  void add(String source, String? host) {
    final value = host?.trim();
    if (value == null || value.isEmpty) return;
    if (!isValidEndpointHost(value) || value.contains('/')) return;
    if (seen.add(value)) hints.add((source: source, host: value));
  }

  // 1. Enabled ddns services' lookup_host.
  if (ddnsConfig != null) {
    for (final entry in ddnsConfig.entries) {
      final section = entry.value;
      if (section is! Map) continue;
      final enabledRaw = section['enabled'];
      final enabled =
          enabledRaw == null ||
          enabledRaw == true ||
          enabledRaw == 1 ||
          enabledRaw.toString().toLowerCase() == '1' ||
          enabledRaw.toString().toLowerCase() == 'true' ||
          enabledRaw.toString().toLowerCase() == 'yes';
      if (!enabled) continue;
      final lookup = section['lookup_host'];
      final host = lookup is List && lookup.isNotEmpty
          ? lookup.first.toString()
          : lookup?.toString();
      add('ddns', host);
    }
  }

  // 2. FQDN system hostname.
  if (systemConfig != null) {
    // UCI sections from `uci.get system` are keyed by section name with the
    // hostname inside (`system.hostname`); some fixtures/key-value configs
    // put the option at the top level.
    final candidates = <dynamic>[];
    for (final entry in systemConfig.entries) {
      final section = entry.value;
      if (section is Map) {
        if (section['.type'] == 'system' || section['.type'] == null) {
          candidates.add(section['hostname']);
        }
      }
    }
    if (candidates.every((c) => c == null)) {
      candidates.add(systemConfig['hostname']);
    }
    for (final hostname in candidates) {
      final text = hostname is List && hostname.isNotEmpty
          ? hostname.first.toString()
          : hostname?.toString();
      if (text != null && isFqdnHost(text) && isRouterHostname(text)) {
        add('hostname', text);
        break;
      }
    }
  }

  // 3. WAN IPv4, then 4. WAN6 addresses, from the network config.
  if (networkConfig != null) {
    final wan = networkConfig['wan'];
    if (wan is Map) {
      final ip = wan['ipaddr'];
      final text = ip is List && ip.isNotEmpty
          ? ip.first.toString()
          : ip?.toString();
      if (text != null && _ipv4Pattern.hasMatch(text.trim())) {
        add('wan', text.trim());
      }
    }
    final wan6 = networkConfig['wan6'];
    if (wan6 is Map) {
      final ipaddrs = wan6['ipaddr'];
      final entries = <String>[
        if (ipaddrs is List)
          for (final e in ipaddrs) e.toString()
        else if (ipaddrs != null)
          ipaddrs.toString(),
      ];
      for (final entry in entries) {
        final ip = entry.split('/').first.trim();
        if (isIpv6(ip)) add('wan6', ip);
      }
    }
  }
  return hints;
}

/// Extracts the client's own host addresses from a peer's `allowed_ips`:
/// `/32` IPv4 or `/128` IPv6 entries, which is what the peer's Address line
/// should carry. Whole-subnet allocations are AllowedIPs, not the device's
/// address.
List<String> clientAddressesFromAllowedIps(List<String> allowedIps) {
  final out = <String>[];
  for (final entry in allowedIps) {
    final text = entry.trim();
    if (text.endsWith('/32') || text.endsWith('/128')) {
      out.add(text);
    }
  }
  return out;
}

/// The default client AllowedIPs for a full tunnel.
const List<String> wireGuardFullTunnelAllowedIps = ['0.0.0.0/0', '::/0'];

/// Formats an endpoint for display/wg-quick: brackets around IPv6 hosts.
String formatEndpoint(String host, int port) {
  final trimmed = host.trim();
  final bare = trimmed.startsWith('[') && trimmed.endsWith(']')
      ? trimmed.substring(1, trimmed.length - 1)
      : trimmed;
  return bare.contains(':') ? '[$bare]:$port' : '$bare:$port';
}

/// Strips a port from an endpoint hint or returns the host unchanged.
String bareHostOfEndpointHint(String hint) {
  final text = hint.trim();
  if (text.startsWith('[')) {
    final end = text.indexOf(']');
    if (end > 1) return text.substring(1, end);
  }
  final colons = ':'.allMatches(text).length;
  if (colons == 1) return text.substring(0, text.indexOf(':'));
  return text;
}
