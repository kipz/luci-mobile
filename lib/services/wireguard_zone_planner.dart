import 'package:luci_mobile/models/firewall_config.dart';
import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/services/firewall_planner.dart';
import 'package:luci_mobile/utils/uci_values.dart';

/// Firewall zone operations for WireGuard tunnels: naming an app-owned zone,
/// adding/removing a tunnel's network from an existing zone, and deleting an
/// app-owned zone safely.
///
/// Pure functions of an already-fetched firewall config, kept apart from the
/// generic [FirewallPlanner] reading and port-forward/rule/route planning.
class WireGuardZonePlanner {
  const WireGuardZonePlanner._();

  /// The name of the zone this app creates for a WireGuard tunnel, given the
  /// tunnel's interface name, before collision handling (`luci_wg_<name>`,
  /// but every owned zone section starts with [FirewallPlanner.ownedPrefix]).
  static String wireGuardZoneBaseName(String tunnelName) =>
      '${FirewallPlanner.ownedPrefix}wg_${_slug(tunnelName)}';

  /// A unique zone section name and display name for an app-owned WireGuard
  /// zone. [taken] must contain every existing firewall section name (and
  /// every existing zone `name`, since fw4 treats zone names as identifiers).
  /// The returned tuple is `(section, zoneName)`; both are kept in sync so
  /// the section stays within UCI's section-name rules.
  static (String section, String zoneName) uniqueWireGuardZoneName(
    String tunnelName,
    Set<String> taken,
  ) {
    final base = wireGuardZoneBaseName(tunnelName);
    if (!taken.contains(base)) return (base, base);
    for (var i = 2; ; i++) {
      final candidate = '${base}_$i';
      if (!taken.contains(candidate)) return (candidate, candidate);
    }
  }

  /// True when [section] has the owned-zone shape (prefix). Kept for
  /// naming; ownership for deletion requires [isAppOwnedZone].
  static bool isOwnedZoneSection(String section) =>
      section.startsWith(FirewallPlanner.ownedPrefix);

  /// True only when [zone] carries the explicit ownership marker *and* has
  /// the app-generated name prefix. Neither alone is sufficient: a
  /// pre-existing user zone named `luci_mobile_*` without the marker is not
  /// ours and must never be deleted.
  static bool isAppOwnedZone(FirewallZone zone) =>
      zone.ownedByApp &&
      zone.section.startsWith(FirewallPlanner.ownedPrefix) &&
      zone.name.startsWith(FirewallPlanner.ownedPrefix);

  /// Whether an existing firewall rule already allows UDP traffic to
  /// [port] from the WAN/unspecified source, so a new WireGuard tunnel in
  /// an existing zone may be reachable without adding a rule. This is only a
  /// heuristic for the plan warning; the app never edits user rules.
  static bool hasUdpAllowRuleForPort(
    Map<String, dynamic> values,
    int port, {
    String? destZone,
  }) {
    final wanted = port.toString();
    for (final e in uciSections(values, 'rule')) {
      final rule = e.value;
      if (!uciBool(rule['enabled'], orElse: true)) continue;
      final target = (uciText(rule['target']) ?? '').toUpperCase();
      if (target != 'ACCEPT') continue;
      final proto = (uciText(rule['proto']) ?? 'tcp udp').toLowerCase();
      final protos = proto.split(RegExp(r'\s+')).toSet();
      if (!protos.contains('udp') &&
          !protos.contains('all') &&
          protos.isNotEmpty) {
        continue;
      }
      final dport = uciText(rule['dest_port'] ?? rule['dport']);
      if (dport == null) continue;
      if (dport.trim() == wanted) {
        if (destZone == null) return true;
        final dest = uciText(rule['dest']);
        if (dest == null || dest == destZone) return true;
      }
    }
    return false;
  }

  /// Plans adding [network] to an existing zone's `network` list, preserving
  /// every existing member. Returns [] when [network] is already a member and
  /// throws [ArgumentError] when the zone is unknown or the result would be
  /// empty (an empty UCI list cannot be assigned; use `UciRemove`).
  static List<UciOperation> planAddZoneNetwork({
    required FirewallZone zone,
    required String network,
  }) {
    final cleaned = network.trim();
    if (cleaned.isEmpty) {
      throw ArgumentError.value(network, 'network', 'must not be empty');
    }
    final existing = uciList(zone.networks);
    if (existing.contains(cleaned)) return const [];
    return [
      UciSetList(
        FirewallPlanner.firewallConfig,
        section: zone.section,
        option: 'network',
        values: [...existing, cleaned],
      ),
    ];
  }

  /// Plans removing one or more interface names from a zone's `network` list
  /// while preserving all other members. When the list becomes empty the
  /// option is removed instead of set to an empty list. Returns [] when
  /// nothing changes.
  static List<UciOperation> planRemoveZoneNetworks({
    required FirewallZone zone,
    required Iterable<String> networks,
  }) {
    final remove = {
      for (final n in networks)
        if (n.trim().isNotEmpty) n.trim(),
    };
    if (remove.isEmpty) return const [];
    final existing = uciList(zone.networks);
    final remaining = [
      for (final n in existing)
        if (!remove.contains(n)) n,
    ];
    if (remaining.length == existing.length) return const [];
    if (remaining.isEmpty) {
      return [
        UciRemove(
          FirewallPlanner.firewallConfig,
          section: zone.section,
          option: 'network',
        ),
      ];
    }
    return [
      UciSetList(
        FirewallPlanner.firewallConfig,
        section: zone.section,
        option: 'network',
        values: remaining,
      ),
    ];
  }

  /// Plans an app-owned zone for a WireGuard tunnel with OpenWrt VPN
  /// defaults matching a stock LuCI `wg` zone: input ACCEPT, output ACCEPT,
  /// forward ACCEPT, masq 1, mtu_fix 1, and the tunnel interface in
  /// `network`.
  ///
  /// Ownership is recorded in a separate
  /// [FirewallPlanner.ownedMarkerSectionType] sidecar section
  /// (`config luci_mobile_owned 'zone'` with `option section` naming the
  /// zone section) instead of an inline zone option: fw4 parses every zone
  /// option and warns about unknown ones (`specifies unknown option
  /// 'luci_mobile_owned'`), while it ignores section types it does not
  /// read. Only zones marked this way (or by the legacy inline option) are
  /// ever deleted.
  ///
  /// The ownership sidecar is added right after the zone add, and its
  /// section name is derived from the zone section with
  /// [uniqueSidecarSectionName] to avoid collisions.
  ///
  /// The zone is named with [uniqueWireGuardZoneName] so a second tunnel (or
  /// an existing user section) cannot be overwritten by a named `uci.add`.
  /// No forwarding rules between this zone and other zones are created; the
  /// user adds those in the Firewall screen (the UI warns about it). The
  /// planner exposes whether a UDP allow rule is needed.
  static List<UciOperation> planCreateWireGuardZone({
    required String tunnelName,
    required String network,
    Set<String> takenSections = const {},
  }) {
    final cleanedNetwork = network.trim();
    if (cleanedNetwork.isEmpty) {
      throw ArgumentError.value(network, 'network', 'must not be empty');
    }
    final (section, zoneName) = uniqueWireGuardZoneName(
      tunnelName,
      takenSections,
    );
    final markerSection = uniqueSidecarSectionName(
      'zone',
      section,
      takenSections,
    );
    return [
      UciAdd(
        FirewallPlanner.firewallConfig,
        type: 'zone',
        name: section,
        values: {
          'name': zoneName,
          'input': 'ACCEPT',
          'output': 'ACCEPT',
          'forward': 'ACCEPT',
          'masq': '1',
          'mtu_fix': '1',
          'network': [cleanedNetwork],
        },
      ),
      UciAdd(
        FirewallPlanner.firewallConfig,
        type: FirewallPlanner.ownedMarkerSectionType,
        name: markerSection,
        identity: const [FirewallPlanner.ownedMarkerSectionOption],
        values: {FirewallPlanner.ownedMarkerSectionOption: section},
      ),
    ];
  }

  /// A unique section name for an ownership sidecar of [zoneSection] that
  /// does not collide with [taken] (existing firewall sections plus pending
  /// adds).
  static String uniqueSidecarSectionName(
    String zoneKind,
    String zoneSection,
    Set<String> taken,
  ) {
    final base =
        '${FirewallPlanner.ownedPrefix}owned_${_slug(zoneKind)}_${_slug(zoneSection)}';
    if (!taken.contains(base)) return base;
    for (var i = 2; ; i++) {
      final candidate = '${base}_$i';
      if (!taken.contains(candidate)) return candidate;
    }
  }

  /// Plans deleting a firewall zone section, refusing to touch user-owned
  /// zones even if called with one. Requires the explicit ownership marker
  /// ([FirewallZone.ownedByApp]) in addition to the generated prefix.
  ///
  /// Also removes the ownership sidecar section(s) that marked [zone], if
  /// the firewall values are supplied (or removes the legacy inline marker
  /// option if the zone was created by an earlier build). When
  /// [markerSections] is omitted the sidecar sections are not removed here;
  /// callers that hold the firewall config should pass [markerSections] (see
  /// [FirewallPlanner.sidecarsFor]).
  static List<UciOperation> planDeleteOwnedZone(
    FirewallZone zone, {
    Iterable<String> markerSections = const [],
    bool legacyInlineMarker = false,
  }) {
    if (!isAppOwnedZone(zone)) {
      throw ArgumentError.value(
        zone.section,
        'zone',
        'Refusing to delete a zone the app does not own',
      );
    }
    final ops = <UciOperation>[
      if (legacyInlineMarker)
        UciRemove(
          FirewallPlanner.firewallConfig,
          section: zone.section,
          option: FirewallPlanner.legacyOwnedMarkerOption,
        ),
      for (final marker in markerSections)
        UciRemove(FirewallPlanner.firewallConfig, section: marker),
      UciRemove(FirewallPlanner.firewallConfig, section: zone.section),
    ];
    return ops;
  }

  /// A UCI-safe section suffix derived from a user-supplied name.
  static String _slug(String name) {
    final cleaned = name
        .toLowerCase()
        .replaceAll(RegExp(r'[^a-z0-9]+'), '_')
        .replaceAll(RegExp(r'^_+|_+$'), '');
    final base = cleaned.isEmpty ? 'fwd' : cleaned;
    return base.length <= 24 ? base : base.substring(0, 24);
  }
}
