import 'package:luci_mobile/utils/ipv4.dart';
import 'package:luci_mobile/utils/uci_values.dart';
import 'package:luci_mobile/models/firewall_config.dart';
import 'package:luci_mobile/models/uci_change.dart';

/// Reads and edits `/etc/config/firewall` and the routes in
/// `/etc/config/network`.
///
/// Pure functions of an already-fetched config, so the rules — what a valid
/// port is, which rules this app may delete, how a forward is shaped — are
/// testable without a router.
class FirewallPlanner {
  const FirewallPlanner._();

  /// Sections this app creates and therefore owns.
  static const String ownedPrefix = 'luci_mobile_';

  /// The UCI config name firewall sections live in.
  static const String firewallConfig = 'firewall';

  /// Explicit ownership marker section written beside zones/rules this app
  /// creates.
  ///
  /// Earlier builds wrote an inline `option luci_mobile_owned '1'` on the
  /// zone. OpenWrt's fw4 warning is noisy: `fw4.uc` prints `specifies unknown
  /// option 'luci_mobile_owned'` for every unknown option on a section it
  /// parses, so the marker is now a separate UCI section of a type fw4
  /// never reads:
  ///
  /// ```text
  /// config luci_mobile_owned 'zone'
  ///     option section 'luci_mobile_wg_wg0'
  /// ```
  ///
  /// `fw4.load()` iterates only `defaults`, `zone`, `rule`, `forwarding`,
  /// `redirect`, `nat`, `ipset` and `include`, so this sidecar produces no
  /// fw4 warnings and has no firewall semantics. It still lets deletion
  /// prove ownership instead of trusting the `luci_mobile_` name prefix
  /// alone (a user-created zone that happens to start with that prefix must
  /// never be deleted).
  static const String ownedMarkerSectionType = 'luci_mobile_owned';

  /// Legacy inline marker option read for configs created before the
  /// sidecar scheme. New writes never emit it (it triggers an fw4 warning);
  /// reading it keeps pre-existing app-owned zones deletable and the
  /// migration below removes it.
  static const String legacyOwnedMarkerOption = 'luci_mobile_owned';

  /// Legacy inline marker value.
  static const String ownedMarkerValue = '1';

  /// The UCI option in an [ownedMarkerSectionType] sidecar naming the zone
  /// section it marks as app-owned.
  static const String ownedMarkerSectionOption = 'section';

  // --------------------------------------------------------------- reading

  static List<FirewallZone> zones(Map<String, dynamic> values) {
    final sidecarOwned = ownedZoneSections(values);
    return [
      for (final e in uciSections(values, 'zone'))
        FirewallZone(
          section: e.key,
          name: uciText(e.value['name']) ?? e.key,
          input: uciText(e.value['input']) ?? 'REJECT',
          output: uciText(e.value['output']) ?? 'ACCEPT',
          forward: uciText(e.value['forward']) ?? 'REJECT',
          masq: uciBool(e.value['masq'], orElse: false),
          networks: uciList(e.value['network']),
          ownedByApp:
              sidecarOwned.contains(e.key) ||
              uciBool(e.value[legacyOwnedMarkerOption], orElse: false),
        ),
    ];
  }

  /// Zone section names marked as app-owned by an
  /// [ownedMarkerSectionType] sidecar section (or, for configs written
  /// before the sidecar scheme, by the legacy inline marker option).
  static Set<String> ownedZoneSections(Map<String, dynamic> values) {
    final out = <String>{};
    for (final e in uciSections(values, ownedMarkerSectionType)) {
      final marked = uciText(e.value[ownedMarkerSectionOption]);
      if (marked != null && marked.isNotEmpty) out.add(marked);
    }
    return out;
  }

  /// Ownership sidecar sections present in [values], keyed by the zone
  /// section they mark: `zoneSection -> set of sidecar section names`.
  /// Used to remove the sidecar when the owned zone itself is deleted.
  static Map<String, Set<String>> ownedMarkerSections(
    Map<String, dynamic> values,
  ) {
    final out = <String, Set<String>>{};
    for (final e in uciSections(values, ownedMarkerSectionType)) {
      final marked = uciText(e.value[ownedMarkerSectionOption]);
      if (marked == null || marked.isEmpty) continue;
      out.putIfAbsent(marked, () => <String>{}).add(e.key);
    }
    return out;
  }

  /// Sidecar section names preceding [zoneSection] in config order, used
  /// as deterministic anonymous/named sidecar ids. Anonymous sidecars use
  /// `identity: ['section']`; this is only for callers that want a stable
  /// name.
  static List<String> sidecarsFor(
    Map<String, dynamic> values,
    String zoneSection,
  ) {
    final out = <String>[];
    for (final e in uciSections(values, ownedMarkerSectionType)) {
      if (uciText(e.value[ownedMarkerSectionOption]) == zoneSection) {
        out.add(e.key);
      }
    }
    return out;
  }

  static List<PortForward> portForwards(Map<String, dynamic> values) => [
    for (final e in uciSections(values, 'redirect'))
      // `dnat` is the default target for a redirect; only DNAT entries are
      // port forwards. SNAT redirects are a different feature.
      if ((uciText(e.value['target']) ?? 'dnat').toLowerCase() == 'dnat')
        PortForward(
          section: e.key,
          name: uciText(e.value['name']),
          enabled: uciBool(e.value['enabled'], orElse: true),
          protocol: uciText(e.value['proto']) ?? 'tcp udp',
          sourceZone: uciText(e.value['src']) ?? 'wan',
          sourceIp: uciText(e.value['src_ip']),
          sourcePort: uciText(e.value['src_dport']),
          destZone: uciText(e.value['dest']) ?? 'lan',
          destIp: uciText(e.value['dest_ip']),
          destPort: uciText(e.value['dest_port']),
        ),
  ];

  static List<TrafficRule> trafficRules(Map<String, dynamic> values) => [
    for (final e in uciSections(values, 'rule'))
      TrafficRule(
        section: e.key,
        name: uciText(e.value['name']),
        enabled: uciBool(e.value['enabled'], orElse: true),
        source: uciText(e.value['src']),
        dest: uciText(e.value['dest']),
        sourceMac: uciText(e.value['src_mac']),
        target: uciText(e.value['target']) ?? 'REJECT',
        protocol: uciText(e.value['proto']),
        destPort: uciText(e.value['dest_port']),
      ),
  ];

  static List<StaticRoute> routes(Map<String, dynamic> networkValues) => [
    for (final e in uciSections(networkValues, 'route'))
      StaticRoute(
        section: e.key,
        interface: uciText(e.value['interface']) ?? 'lan',
        target: uciText(e.value['target']) ?? '',
        netmask: uciText(e.value['netmask']),
        gateway: uciText(e.value['gateway']),
        metric: uciText(e.value['metric']),
        disabled: uciBool(e.value['disabled'], orElse: false),
      ),
  ];

  // ------------------------------------------------------------ validation

  /// A single port, or an inclusive `from-to` range, within 1-65535.
  static bool isValidPort(String raw) {
    final text = raw.trim();
    if (text.isEmpty) return false;
    final parts = text.split('-');
    if (parts.length > 2) return false;
    int? previous;
    for (final part in parts) {
      final value = int.tryParse(part.trim());
      if (value == null || value < 1 || value > 65535) return false;
      if (previous != null && value <= previous) return false;
      previous = value;
    }
    return true;
  }

  /// True when [port] on [protocol] is already forwarded by another rule.
  ///
  /// Two forwards claiming the same external port is a configuration the user
  /// almost never means, and fw4 silently applies only one of them. Unless
  /// they take it from different senders: one port forwarded to two hosts
  /// depending on [sourceIp] is what restricting the source is for.
  static bool portAlreadyForwarded(
    List<PortForward> existing,
    String port,
    String protocol, {
    String? exceptSection,
    String? sourceIp,
  }) {
    final wanted = uciList(protocol).toSet();
    final range = _portRange(port);
    if (range == null) return false;
    return existing.any((f) {
      if (f.section == exceptSection) return false;
      final theirs = _portRange(f.sourcePort ?? '');
      if (theirs == null) return false;
      // Ranges, not strings: `8000-8100` already claims `8080`, and fw4
      // silently applies only one of two forwards that overlap.
      if (range.$2 < theirs.$1 || theirs.$2 < range.$1) return false;
      if (!_sourcesOverlap(sourceIp, f.sourceIp)) return false;
      return uciList(f.protocol).toSet().intersection(wanted).isNotEmpty;
    });
  }

  /// An IPv4 address or CIDR subnet a forward may be restricted to,
  /// optionally negated with a leading `!` as LuCI writes it.
  ///
  /// IPv4 only, like the internal address: a forward cannot mix address
  /// families.
  static bool isValidSourceAddress(String raw) {
    final text = raw.trim();
    return _subnet(text.startsWith('!') ? text.substring(1) : text) != null;
  }

  /// Whether traffic from [a] could also come from [b]. Null is any address,
  /// and a source that is not a plain subnet - negated, a list, a netmask
  /// written in LuCI - is assumed to overlap.
  static bool _sourcesOverlap(String? a, String? b) {
    if (a == null || b == null) return true;
    final x = _subnet(a);
    final y = _subnet(b);
    if (x == null || y == null) return true;
    final prefix = x.$2 < y.$2 ? x.$2 : y.$2;
    if (prefix == 0) return true;
    final shift = 32 - prefix;
    return x.$1 >> shift == y.$1 >> shift;
  }

  /// The address and prefix length of an IPv4 address or CIDR subnet, or
  /// null when [raw] is neither.
  static (int, int)? _subnet(String raw) {
    // parseIpv4 trims, and an address with a space in it is not one fw4
    // reads the same way.
    if (raw.contains(RegExp(r'\s'))) return null;
    final parts = raw.split('/');
    if (parts.length > 2) return null;
    final octets = parseIpv4(parts.first);
    if (octets == null) return null;
    var prefix = 32;
    if (parts.length == 2) {
      if (!RegExp(r'^(0|[1-9][0-9]?)$').hasMatch(parts.last)) return null;
      prefix = int.parse(parts.last);
      if (prefix > 32) return null;
    }
    return (octets.fold(0, (sum, octet) => sum << 8 | octet), prefix);
  }

  /// The inclusive port range [raw] covers, or null when it is not one.
  static (int, int)? _portRange(String raw) {
    if (!isValidPort(raw)) return null;
    final parts = raw.trim().split('-');
    final from = int.parse(parts.first.trim());
    final to = int.parse(parts.last.trim());
    return (from, to);
  }

  // -------------------------------------------------------------- planning

  /// [takenSections] are the section names already in the firewall config.
  /// The new section is derived from [name], but rpcd's `uci.add` with an
  /// existing name silently re-sets that section instead of creating one, so
  /// a second "Plex" forward would have overwritten the first.
  static List<UciOperation> planCreatePortForward({
    required String name,
    required String sourceZone,
    required String sourcePort,
    required String destIp,
    required String destPort,
    required String protocol,
    String destZone = 'lan',
    String? sourceIp,
    Set<String> takenSections = const {},
  }) => [
    UciAdd(
      'firewall',
      type: 'redirect',
      name: uniqueSectionName(name, takenSections),
      values: {
        'name': name,
        'target': 'DNAT',
        'src': sourceZone,
        'src_ip': ?sourceIp,
        'src_dport': sourcePort,
        'dest': destZone,
        'dest_ip': destIp,
        'dest_port': destPort,
        'proto': protocol,
        'enabled': '1',
      },
    ),
  ];

  /// [sourceIp] is left alone when null or unchanged, and removed when
  /// empty. An unchanged one is not rewritten: LuCI may have stored it as a
  /// list, which writing it back would flatten.
  static List<UciOperation> planUpdatePortForward({
    required PortForward existing,
    required String name,
    required String sourceZone,
    required String sourcePort,
    required String destIp,
    required String destPort,
    required String protocol,
    String? destZone,
    String? sourceIp,
  }) {
    final newSourceIp = sourceIp == (existing.sourceIp ?? '') ? null : sourceIp;
    return [
      UciSet(
        'firewall',
        section: existing.section,
        values: {
          'name': name,
          // The edit sheet offers zone dropdowns; leaving these out meant
          // changing one reported success and did nothing.
          'src': sourceZone,
          'dest': ?destZone,
          if (newSourceIp != null && newSourceIp.isNotEmpty)
            'src_ip': newSourceIp,
          'src_dport': sourcePort,
          'dest_ip': destIp,
          'dest_port': destPort,
          'proto': protocol,
        },
      ),
      if (newSourceIp == '')
        UciRemove('firewall', section: existing.section, option: 'src_ip'),
    ];
  }

  static List<UciOperation> planSetForwardEnabled({
    required PortForward forward,
    required bool enabled,
  }) => [
    UciSet(
      'firewall',
      section: forward.section,
      values: {'enabled': enabled ? '1' : '0'},
    ),
  ];

  static List<UciOperation> planDeletePortForward(PortForward forward) => [
    UciRemove('firewall', section: forward.section),
  ];

  static List<UciOperation> planSetRuleEnabled({
    required TrafficRule rule,
    required bool enabled,
  }) => [
    UciSet(
      'firewall',
      section: rule.section,
      values: {'enabled': enabled ? '1' : '0'},
    ),
  ];

  /// Removes a traffic rule.
  ///
  /// Only rules this app created are deleted; anything the user wrote is
  /// disabled instead, because destroying hand-written configuration is not
  /// ours to do.
  static List<UciOperation> planRemoveRule(TrafficRule rule) => rule.ownedByApp
      ? [UciRemove('firewall', section: rule.section)]
      : [
          UciSet('firewall', section: rule.section, values: {'enabled': '0'}),
        ];

  static List<UciOperation> planCreateRoute({
    required String interface,
    required String target,
    String? netmask,
    String? gateway,
    String? metric,
  }) => [
    UciAdd(
      'network',
      type: 'route',
      // The same target via another interface or gateway is another route.
      identity: const ['target', 'interface', 'gateway'],
      values: {
        'interface': interface,
        'target': target,
        'netmask': ?netmask,
        'gateway': ?gateway,
        'metric': ?metric,
      },
    ),
  ];

  static List<UciOperation> planDeleteRoute(StaticRoute route) => [
    UciRemove('network', section: route.section),
  ];

  /// The section names a new section must avoid: everything in the config
  /// except this session's own uncommitted adds. `uci.get` shows those
  /// too, and a forward whose apply failed and could not be reverted must
  /// be re-added under its own name - which re-sets it - not as `_2` with
  /// the leftover left in the way of every apply that follows.
  static Set<String> takenSectionNames(
    Set<String> sectionNames,
    UciChangeSet? pending,
  ) => sectionNames.difference(
    pending?.liveAdds('firewall').keys.toSet() ?? const {},
  );

  /// An owned section name derived from [name] that is not in [taken].
  static String uniqueSectionName(String name, Set<String> taken) {
    final base = '$ownedPrefix${_slug(name)}';
    if (!taken.contains(base)) return base;
    for (var i = 2; ; i++) {
      final candidate = '${base}_$i';
      if (!taken.contains(candidate)) return candidate;
    }
  }

  // ---------------------------------------------------- WireGuard zones

  /// The name of the zone this app creates for a WireGuard tunnel, given the
  /// tunnel's interface name, before collision handling (`luci_wg_<name>`,
  /// but every owned zone section starts with [ownedPrefix]).
  static String wireGuardZoneBaseName(String tunnelName) =>
      '${ownedPrefix}wg_${_slug(tunnelName)}';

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
      section.startsWith(ownedPrefix);

  /// True only when [zone] carries the explicit ownership marker *and* has
  /// the app-generated name prefix. Neither alone is sufficient: a
  /// pre-existing user zone named `luci_mobile_*` without the marker is not
  /// ours and must never be deleted.
  static bool isAppOwnedZone(FirewallZone zone) =>
      zone.ownedByApp &&
      zone.section.startsWith(ownedPrefix) &&
      zone.name.startsWith(ownedPrefix);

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
        'firewall',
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
      return [UciRemove('firewall', section: zone.section, option: 'network')];
    }
    return [
      UciSetList(
        'firewall',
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
  /// Ownership is recorded in a separate [ownedMarkerSectionType] sidecar
  /// section (`config luci_mobile_owned 'zone'` with `option section`
  /// naming the zone section) instead of an inline zone option: fw4 parses every zone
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
        'firewall',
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
        'firewall',
        type: ownedMarkerSectionType,
        name: markerSection,
        identity: const [ownedMarkerSectionOption],
        values: {ownedMarkerSectionOption: section},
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
    final base = '${ownedPrefix}owned_${_slug(zoneKind)}_${_slug(zoneSection)}';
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
  /// option if the zone was created by an earlier build). When [markerSections]
  /// is omitted the sidecar sections are not removed here; callers that
  /// hold the firewall config should pass [markerSections] (see
  /// [sidecarsFor]).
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
          'firewall',
          section: zone.section,
          option: legacyOwnedMarkerOption,
        ),
      for (final marker in markerSections)
        UciRemove('firewall', section: marker),
      UciRemove('firewall', section: zone.section),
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
