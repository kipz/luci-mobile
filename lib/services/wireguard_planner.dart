/// Pure planning and validation for WireGuard edits.
///
/// Everything here is a function of values already read from `uci.get
/// network` or entered in a form, producing [UciOperation]s for the existing
/// `applyUciOperations` commit path. No router I/O happens in this file.
///
/// Schema notes (see the WireGuard implementation plan §2.2):
/// - Peer sections have the literal type `wireguard_<ifaceSection>`.
/// - Lists are replaced wholesale with [UciSetList]; emptying a list is
///   [UciRemove] of the option (a UCI list cannot be emptied by assignment).
/// - Anonymous peer adds use `identity: ['public_key']` so a retry adopts or
///   sweeps a leftover uncommitted add instead of duplicating the peer.
/// - `public_key` is not a server UCI option (derived from `private_key`);
///   regenerating a server keypair writes only `private_key`.
library;

import 'package:flutter/foundation.dart';

import 'package:luci_mobile/models/firewall_config.dart';
import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/services/firewall_planner.dart';
import 'package:luci_mobile/services/wireguard_keys.dart' as keys;
import 'package:luci_mobile/services/wireguard_zone_planner.dart';
import 'package:luci_mobile/utils/uci_values.dart';

export 'package:luci_mobile/services/wireguard_keys.dart'
    show
        isValidWireGuardKey,
        isValidOptionalWireGuardKey,
        normalizeWireGuardPrivateKey;

/// Whether [key] is a 44-character Base64 WireGuard key.
bool isValidWireGuardKeyString(String key) => keys.isValidWireGuardKey(key);

/// Result of validating a form. Empty [errors] means valid.
@immutable
class WireGuardValidationResult {
  WireGuardValidationResult(List<String> errors)
    : errors = List.unmodifiable(errors);

  final List<String> errors;

  bool get isValid => errors.isEmpty;

  @override
  String toString() => 'WireGuardValidationResult($errors)';
}

/// The editable fields of a peer, which map directly onto a peer section's
/// options. Secrets are not printed by [toString].
@immutable
class WireGuardPeerForm {
  const WireGuardPeerForm({
    required this.publicKey,
    this.privateKey,
    this.presharedKey,
    this.description,
    this.allowedIps = const [],
    this.routeAllowedIps = false,
    this.endpointHost,
    this.endpointPort,
    this.persistentKeepalive,
    this.disabled = false,
    this.replaceKeys = false,
    this.removeStoredPrivateKey = false,
  });

  final String publicKey;
  final String? privateKey;
  final String? presharedKey;
  final String? description;
  final List<String> allowedIps;
  final bool routeAllowedIps;
  final String? endpointHost;
  final int? endpointPort;

  /// Seconds; null or 0 means `off`.
  final int? persistentKeepalive;
  final bool disabled;

  /// Explicit destructive key replacement: the server peer key pair is
  /// replaced even when [privateKey] is not kept in UCI.
  final bool replaceKeys;

  /// Explicit removal of the stored client private key from UCI (clears
  /// [privateKey] on update). Mutually exclusive with [replaceKeys] and with
  /// a non-empty [privateKey].
  final bool removeStoredPrivateKey;

  /// True when more than one of the mutually exclusive key operations
  /// ([replaceKeys], [removeStoredPrivateKey], explicit non-empty
  /// [privateKey]) are requested.
  bool get hasConflictingKeyOps =>
      [
        replaceKeys,
        removeStoredPrivateKey,
        _nonEmpty(privateKey) != null,
      ].where((e) => e).length >
      1;

  /// Builds a form from an existing configured peer, preserving stored keys.
  factory WireGuardPeerForm.fromPeer(WireGuardPeerStatus peer) =>
      WireGuardPeerForm(
        publicKey: peer.publicKey,
        privateKey: peer.privateKey,
        presharedKey: peer.presharedKey,
        description: peer.description,
        allowedIps: List.unmodifiable(peer.allowedIps),
        routeAllowedIps: peer.routeAllowedIps,
        endpointHost: peer.endpointHost,
        endpointPort: peer.endpointPort,
        persistentKeepalive: peer.persistentKeepalive,
        disabled: peer.disabled,
      );

  WireGuardPeerForm copyWith({
    String? publicKey,
    String? privateKey,
    bool clearPrivateKey = false,
    String? presharedKey,
    bool clearPresharedKey = false,
    String? description,
    bool clearDescription = false,
    List<String>? allowedIps,
    bool? routeAllowedIps,
    String? endpointHost,
    bool clearEndpointHost = false,
    int? endpointPort,
    bool clearEndpointPort = false,
    int? persistentKeepalive,
    bool clearPersistentKeepalive = false,
    bool? disabled,
    bool? replaceKeys,
    bool? removeStoredPrivateKey,
  }) => WireGuardPeerForm(
    publicKey: publicKey ?? this.publicKey,
    privateKey: clearPrivateKey ? null : (privateKey ?? this.privateKey),
    presharedKey: clearPresharedKey
        ? null
        : (presharedKey ?? this.presharedKey),
    description: clearDescription ? null : (description ?? this.description),
    allowedIps: allowedIps ?? this.allowedIps,
    routeAllowedIps: routeAllowedIps ?? this.routeAllowedIps,
    endpointHost: clearEndpointHost
        ? null
        : (endpointHost ?? this.endpointHost),
    endpointPort: clearEndpointPort
        ? null
        : (endpointPort ?? this.endpointPort),
    persistentKeepalive: clearPersistentKeepalive
        ? null
        : (persistentKeepalive ?? this.persistentKeepalive),
    disabled: disabled ?? this.disabled,
    replaceKeys: replaceKeys ?? this.replaceKeys,
    removeStoredPrivateKey:
        removeStoredPrivateKey ?? this.removeStoredPrivateKey,
  );

  @override
  String toString() =>
      'WireGuardPeerForm(publicKey: ${_redact(publicKey)}, '
      'description: $description, allowedIps: $allowedIps, '
      'endpoint: $endpointHost:$endpointPort, keepalive: '
      '$persistentKeepalive, disabled: $disabled, '
      'privateKey: ${_redact(privateKey)}, '
      'presharedKey: ${_redact(presharedKey)}, '
      'replaceKeys: $replaceKeys, removeStored: $removeStoredPrivateKey)';
}

/// The editable fields of a WireGuard tunnel, used for both the editing form
/// and creating a new tunnel. When creating, [privateKey] is the server
/// private key generated by `WireGuardKeyService` (or supplied); `public_key`
/// is never stored in UCI. [privateKey] is never printed by [toString].
@immutable
class WireGuardTunnelForm {
  const WireGuardTunnelForm({
    required this.name,
    this.description,
    this.listenPort,
    this.addresses = const [],
    this.mtu,
    this.fwmark,
    this.disabled = false,
    this.privateKey,
  });

  final String name;
  final String? description;
  final int? listenPort;
  final List<String> addresses;
  final int? mtu;
  final String? fwmark;
  final bool disabled;

  /// Server private key for a tunnel being created. Ignored by tunnel edits
  /// (regenerate uses [WireGuardPlanner.planRegenerateServerKey]).
  final String? privateKey;

  static const WireGuardTunnelForm empty = WireGuardTunnelForm(name: '');

  factory WireGuardTunnelForm.fromTunnel(WireGuardTunnel tunnel) =>
      WireGuardTunnelForm(
        name: tunnel.name,
        description: tunnel.description,
        listenPort: tunnel.listenPort,
        addresses: List.unmodifiable(tunnel.addresses),
        mtu: tunnel.mtu,
        fwmark: tunnel.fwmark,
        disabled: tunnel.disabled,
      );

  WireGuardTunnelForm copyWith({
    String? name,
    String? description,
    bool clearDescription = false,
    int? listenPort,
    List<String>? addresses,
    int? mtu,
    bool clearMtu = false,
    String? fwmark,
    bool clearFwmark = false,
    bool? disabled,
    String? privateKey,
    bool clearPrivateKey = false,
  }) => WireGuardTunnelForm(
    name: name ?? this.name,
    description: clearDescription ? null : (description ?? this.description),
    listenPort: listenPort ?? this.listenPort,
    addresses: addresses ?? this.addresses,
    mtu: clearMtu ? null : (mtu ?? this.mtu),
    fwmark: clearFwmark ? null : (fwmark ?? this.fwmark),
    disabled: disabled ?? this.disabled,
    privateKey: clearPrivateKey ? null : (privateKey ?? this.privateKey),
  );

  @override
  String toString() =>
      'WireGuardTunnelForm(name: $name, listenPort: $listenPort, '
      'addresses: $addresses, mtu: $mtu, fwmark: $fwmark, '
      'disabled: $disabled, '
      'privateKey: ${_redact(privateKey)})';
}

/// Which firewall zone a newly created WireGuard tunnel should join.
///
/// - [WireGuardZoneChoice.none]: make no firewall change. The tunnel will not
///   be reachable through fw4 until a zone is configured manually; the
///   planner reports [WireGuardCreateTunnelPlan.warnings].
/// - [WireGuardZoneChoice.owned]: create a dedicated app-owned zone
///   (`luci_mobile_wg_<name>`, VPN defaults) containing only this tunnel.
/// - [WireGuardZoneChoice.existing]: add the tunnel to the `network` list of
///   the existing zone with section [WireGuardZoneChoice.zoneSection],
///   preserving its other members.
@immutable
class WireGuardZoneChoice {
  const WireGuardZoneChoice.owned()
    : kind = WireGuardZoneKind.owned,
      zoneSection = null,
      existingConfirmed = false;

  /// Joins existing zone [zoneSection]. `existingConfirmed` must be true only
  /// after the user explicitly confirmed the destructive warning that adding
  /// the tunnel to an existing (user-owned) zone can expose/affect that zone.
  const WireGuardZoneChoice.existing(
    String this.zoneSection, {
    this.existingConfirmed = false,
  }) : kind = WireGuardZoneKind.existing;

  /// Joins existing zone [zoneSection] after the UI obtained an explicit
  /// confirmation from the user.
  const WireGuardZoneChoice.existingConfirmed(String this.zoneSection)
    : kind = WireGuardZoneKind.existing,
      existingConfirmed = true;

  const WireGuardZoneChoice.none()
    : kind = WireGuardZoneKind.none,
      zoneSection = null,
      existingConfirmed = false;

  final WireGuardZoneKind kind;
  final String? zoneSection;

  /// Defense in depth: existing-zone membership requires the UI's explicit
  /// confirmation; `planCreateTunnel` refuses an unconfirmed existing choice.
  final bool existingConfirmed;
}

enum WireGuardZoneKind { none, owned, existing }

/// Pure result of planning tunnel creation: the UCI operations (network, and
/// optionally firewall) plus the sections chosen and any warnings the UI
/// should show before applying.
@immutable
class WireGuardCreateTunnelPlan {
  const WireGuardCreateTunnelPlan({
    required this.name,
    required this.section,
    required this.peerSectionType,
    required this.operations,
    required this.zoneKind,
    this.zoneSection,
    this.zoneName,
    this.warnings = const [],
    this.udpAllowRulePresent,
    this.udpAllowRuleNeeded = true,
  });

  /// The tunnel's interface name (also the UCI section name for a new
  /// tunnel).
  final String name;

  /// UCI section name of the new `interface`.
  final String section;

  /// Type of any peer sections that will belong to this interface
  /// (`wireguard_<section>`).
  final String peerSectionType;

  /// Operations for the shared `applyUciOperations` batch. Contains `network`
  /// ops and, when a zone was selected, `firewall` ops. Both configs must be
  /// staged together so foreign-change refusal covers each one.
  final List<UciOperation> operations;

  final WireGuardZoneKind zoneKind;

  /// Section of the firewall zone the tunnel joins or was created as.
  final String? zoneSection;

  /// Display name of the zone (same as [zoneSection] for owned zones).
  final String? zoneName;

  /// Non-fatal notes for the user, e.g. no firewall zone selected.
  final List<String> warnings;

  /// Whether a UDP ACCEPT rule for the listen port was found among existing
  /// firewall rules (null when firewall config was not supplied).
  final bool? udpAllowRulePresent;

  /// True when no existing rule allows UDP traffic to the listen port from
  /// the WAN; clients will not connect until the user adds one. The app
  /// never edits user rules. UI should surface this as a blocking warning.
  final bool udpAllowRuleNeeded;

  /// Operations for the `network` config only.
  List<UciOperation> get networkOperations => [
    for (final op in operations)
      if (op.config == WireGuardPlanner.networkConfig) op,
  ];

  /// Operations for the `firewall` config only.
  List<UciOperation> get firewallOperations => [
    for (final op in operations)
      if (op.config == FirewallPlanner.firewallConfig) op,
  ];

  bool get touchesFirewall => firewallOperations.isNotEmpty;

  @override
  String toString() =>
      'WireGuardCreateTunnelPlan(name: $name, ops: ${operations.length}, '
      'zone: ${zoneKind.name}:$zoneSection, warnings: $warnings, '
      'udpAllowRuleNeeded: $udpAllowRuleNeeded)';
}

/// Pure result of planning tunnel deletion.
@immutable
class WireGuardDeleteTunnelPlan {
  const WireGuardDeleteTunnelPlan({
    required this.section,
    required this.operations,
    required this.removedPeerSections,
    required this.removedOwnedZoneSections,
    required this.updatedZoneSections,
    this.warnings = const [],
  });

  /// UCI section name of the interface being deleted.
  final String section;
  final List<UciOperation> operations;

  /// Peer section names deleted with the interface.
  final List<String> removedPeerSections;

  /// App-owned zone sections deleted (the zone only served this tunnel).
  final List<String> removedOwnedZoneSections;

  /// Existing (possibly user-owned) zones whose `network` list was edited to
  /// drop the tunnel. Their zone/rules are only ever edited by removing this
  /// tunnel from the membership list.
  final List<String> updatedZoneSections;

  final List<String> warnings;

  bool get touchesFirewall =>
      operations.any((op) => op.config == FirewallPlanner.firewallConfig);

  @override
  String toString() =>
      'WireGuardDeleteTunnelPlan(section: $section, ops: ${operations.length}, '
      'peers: $removedPeerSections, ownedZones: $removedOwnedZoneSections, '
      'updatedZones: $updatedZoneSections)';
}

/// Allocations of the next free host addresses inside a tunnel's subnets.
@immutable
class WireGuardNextAddresses {
  const WireGuardNextAddresses({
    this.ipv4,
    this.ipv4TunnelAddress,
    this.ipv6,
    this.ipv6TunnelAddress,
  });

  /// The next free IPv4 host address as a `/32` (e.g. `10.10.0.4/32`), or
  /// null when the tunnel has no IPv4 subnet with a free host.
  final String? ipv4;

  /// The same address with the tunnel's prefix (e.g. `10.10.0.4/24`), or null.
  final String? ipv4TunnelAddress;

  /// The next free IPv6 host address as a `/128`, or null.
  final String? ipv6;

  /// The same address with the tunnel's prefix, or null.
  final String? ipv6TunnelAddress;

  bool get isEmpty => ipv4 == null && ipv6 == null;

  @override
  String toString() => 'WireGuardNextAddresses(ipv4: $ipv4, ipv6: $ipv6)';
}

/// Pure WireGuard validation and UCI operation planning.
class WireGuardPlanner {
  const WireGuardPlanner._();

  static const String networkConfig = 'network';
  static const String wireGuardProto = 'wireguard';

  // ------------------------------------------------------------ validation

  /// Interface / tunnel name: 1..15 chars, alphanumeric first, then `_` or
  /// `-` (netifd IFNAMSIZ limit of 15).
  static final RegExp interfaceNamePattern = RegExp(
    r'^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$',
  );

  /// Human name (description): 1..64 printable characters, not only spaces.
  static final RegExp _descriptionPattern = RegExp(r'^[^\x00-\x1f\x7f]{1,64}$');

  static bool isValidInterfaceName(String name) =>
      interfaceNamePattern.hasMatch(name);

  static bool isValidDescription(String value) {
    final trimmed = value.trim();
    return trimmed.isNotEmpty && _descriptionPattern.hasMatch(trimmed);
  }

  static bool isValidWireGuardKey(String key) => keys.isValidWireGuardKey(key);

  /// Clamps a Base64 private key to its canonical WireGuard form.
  static String normalizeWireGuardPrivateKey(String key) =>
      keys.normalizeWireGuardPrivateKey(key);

  static bool isValidListenPort(int port) => port >= 1 && port <= 65535;

  /// Persistent keepalive: `null`/0 means off; otherwise 1..65535.
  static bool isValidPersistentKeepalive(int? seconds) =>
      seconds == null || (seconds >= 0 && seconds <= 65535);

  static bool isValidMtu(int? mtu) =>
      mtu == null || (mtu >= 68 && mtu <= 65535);

  /// `fwmark` accepts a decimal integer or `0x`-prefixed hex value bounded to
  /// 32 bits; null/empty/`off` means unset.
  static bool isValidFwmark(String? raw) {
    final text = raw?.trim();
    if (text == null || text.isEmpty) return true;
    final lower = text.toLowerCase();
    if (lower == 'off') return true;
    int? value;
    if (lower.startsWith('0x')) {
      final digits = lower.substring(2);
      if (digits.isEmpty || !RegExp(r'^[0-9a-f]+$').hasMatch(digits)) {
        return false;
      }
      value = int.tryParse(digits, radix: 16);
    } else {
      if (!RegExp(r'^[0-9]+$').hasMatch(lower)) return false;
      value = int.tryParse(lower);
    }
    if (value == null) return false;
    return value >= 0 && value <= 0xffffffff;
  }

  /// An address or CIDR allowed-ip entry: IPv4 (`a.b.c.d`, `/0..32`) or IPv6
  /// (`2001:db8::1`, `/0..128`).
  static bool isValidAllowedIp(String raw) {
    final text = raw.trim();
    if (text.isEmpty || text.contains(RegExp(r'\s'))) return false;
    final slash = text.indexOf('/');
    if (slash != text.lastIndexOf('/')) return false;
    final host = slash < 0 ? text : text.substring(0, slash);
    final prefixText = slash < 0 ? null : text.substring(slash + 1);
    if (_parseIpv4(host) != null) {
      return prefixText == null || _parsePrefix(prefixText, 32) != null;
    }
    if (_parseIpv6(host) != null) {
      return prefixText == null || _parsePrefix(prefixText, 128) != null;
    }
    return false;
  }

  /// A WireGuard interface address: required CIDR (`addr/prefix`), IPv4 or
  /// IPv6.
  static bool isValidInterfaceAddress(String raw) {
    final text = raw.trim();
    final slash = text.indexOf('/');
    if (slash <= 0 || slash != text.lastIndexOf('/')) return false;
    return isValidAllowedIp(text);
  }

  /// Endpoint host: IPv4 literal, IPv6 literal (without brackets), or a DNS
  /// name (letters/digits/hyphens, optional trailing dot), max 253 chars.
  static bool isValidEndpointHost(String raw) {
    final text = raw.trim();
    if (text.isEmpty || text.length > 253) return false;
    // Unbracketed host only — brackets belong to wg-quick formatting.
    if (text.startsWith('[') || text.endsWith(']')) return false;
    if (text.contains(RegExp(r'[\s/@#:\[\]]'))) {
      return _parseIpv6(text) != null;
    }
    if (_parseIpv4(text) != null || _parseIpv6(text) != null) return true;
    final name = text.endsWith('.') ? text.substring(0, text.length - 1) : text;
    if (name.isEmpty || name.length > 253) return false;
    final labels = name.split('.');
    return labels.every(
      (l) =>
          l.isNotEmpty &&
          l.length <= 63 &&
          RegExp(r'^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$').hasMatch(l),
    );
  }

  /// Validates creating (when [existing] is null) or updating a peer.
  static WireGuardValidationResult validatePeer(
    WireGuardPeerForm form, {
    WireGuardPeerStatus? existing,
    WireGuardConfig? config,
    String? interfaceSection,
  }) {
    final errors = <String>[];
    if (form.hasConflictingKeyOps) {
      errors.add(
        'Choose only one key operation: replace keys, remove the stored key, '
        'or enter a private key.',
      );
    }
    final publicKey = form.publicKey.trim();
    if (!keys.isValidWireGuardKey(publicKey)) {
      errors.add('Public key must be a 44-character Base64 key.');
    }
    final privateKey = form.privateKey?.trim();
    if (privateKey != null && privateKey.isNotEmpty) {
      if (!keys.isValidWireGuardKey(privateKey)) {
        errors.add('Private key must be a 44-character Base64 key.');
      } else if (keys.isValidWireGuardKey(publicKey) &&
          keys.normalizeWireGuardPrivateKey(privateKey) == publicKey) {
        errors.add('Public key must not equal the private key.');
      } else if (form.replaceKeys && form.privateKey != null) {
        errors.add('Choose only one key operation.');
      }
    }
    final psk = form.presharedKey?.trim();
    if (psk != null && psk.isNotEmpty && !keys.isValidWireGuardKey(psk)) {
      errors.add('Preshared key must be a 44-character Base64 key.');
    }
    final description = form.description?.trim();
    if (description != null &&
        description.isNotEmpty &&
        !isValidDescription(description)) {
      errors.add('Description must be 1-64 printable characters.');
    }
    final allowed = _cleanList(form.allowedIps);
    for (final entry in allowed) {
      if (!isValidAllowedIp(entry)) {
        errors.add('Invalid AllowedIPs entry: $entry');
      }
    }
    final host = form.endpointHost?.trim();
    if (host != null && host.isNotEmpty && !isValidEndpointHost(host)) {
      errors.add('Endpoint host must be a hostname, IPv4 or IPv6 address.');
    }
    final port = form.endpointPort;
    if (port != null && !isValidListenPort(port)) {
      errors.add('Endpoint port must be between 1 and 65535.');
    }
    if (host != null && host.isNotEmpty && (port == null || port <= 0)) {
      errors.add('Endpoint port is required when an endpoint host is set.');
    }
    if (port != null && port > 0 && (host == null || host.isEmpty)) {
      errors.add('Endpoint host is required when an endpoint port is set.');
    }
    // Endpoint host/port clear together: port null with a host set or vice
    // versa is rejected above; both empty clears both (valid).
    if (host == null && port != null) {
      errors.add('Endpoint host is required when an endpoint port is set.');
    }
    if (!isValidPersistentKeepalive(form.persistentKeepalive)) {
      errors.add('Keepalive must be between 0 and 65535 seconds.');
    }

    final section = interfaceSection ?? existing?.interfaceSection;
    if (section != null &&
        keys.isValidWireGuardKey(publicKey) &&
        config != null) {
      final duplicate = _findDuplicatePublicKey(
        config,
        section,
        publicKey,
        exceptSection: existing?.section,
      );
      if (duplicate != null) {
        errors.add('A peer with this public key already exists.');
      }
    }

    if (section != null && config != null && allowed.isNotEmpty) {
      final collision = _findAllowedIpCollision(
        config,
        section,
        allowed,
        exceptSection: existing?.section,
      );
      if (collision != null) {
        errors.add('AllowedIPs already used by another peer: $collision');
      }
    }

    return WireGuardValidationResult(errors);
  }

  /// Validates a tunnel edit form.
  static WireGuardValidationResult validateTunnel(
    WireGuardTunnelForm form, {
    WireGuardConfig? config,
    WireGuardTunnel? existing,
  }) {
    final errors = <String>[];
    if (existing != null && form.name.trim() != existing.name.trim()) {
      errors.add(
        'The interface name cannot be changed by an edit. Rename requires '
        'deleting and recreating the tunnel.',
      );
    }
    if (!isValidInterfaceName(form.name)) {
      errors.add(
        'Interface name must be 1-15 letters, digits, hyphens or underscores, '
        'starting with a letter or digit.',
      );
    }
    final description = form.description?.trim();
    if (description != null &&
        description.isNotEmpty &&
        !isValidDescription(description)) {
      errors.add('Description must be 1-64 printable characters.');
    }
    final port = form.listenPort;
    if (port != null && !isValidListenPort(port)) {
      errors.add('Listen port must be between 1 and 65535.');
    }
    if (port != null && isValidListenPort(port) && config != null) {
      final used = _findListenPortCollision(
        config,
        port,
        exceptSection: existing?.section ?? existing?.name,
      );
      if (used != null) {
        errors.add('Listen port $port is already used by $used.');
      }
    }
    for (final address in _cleanList(form.addresses)) {
      if (!isValidInterfaceAddress(address)) {
        errors.add('Invalid interface address: $address');
      }
    }
    if (!isValidMtu(form.mtu)) {
      errors.add('MTU must be between 68 and 65535.');
    }
    if (!isValidFwmark(form.fwmark)) {
      errors.add('Fwmark must be an integer or 0x-prefixed hexadecimal value.');
    }
    return WireGuardValidationResult(errors);
  }

  /// Validates creating a new WireGuard tunnel.
  ///
  /// Checks the interface name (valid Linux ifname and not colliding with an
  /// existing interface/peer/other section — see [takenSections]), the server
  /// private key, listen port (and collision with existing tunnels), at least
  /// one valid CIDR interface address (duplicates rejected), description,
  /// MTU and fwmark. `public_key` is supplied by the caller from key
  /// derivation and is not an editable form field; it is never stored.
  static WireGuardValidationResult validateCreateTunnel(
    WireGuardTunnelForm form, {
    WireGuardConfig? config,
    Set<String> takenSections = const {},
  }) {
    final errors = <String>[];
    final name = form.name.trim();
    if (!isValidInterfaceName(name)) {
      errors.add(
        'Interface name must be 1-15 letters, digits, hyphens or underscores, '
        'starting with a letter or digit.',
      );
    } else if (takenSections.contains(name)) {
      errors.add('An interface, peer or other section named "$name" exists.');
    }
    if (config != null && isValidInterfaceName(name)) {
      for (final tunnel in config.tunnels) {
        if (tunnel.section == name ||
            (tunnel.device != null && tunnel.device!.trim() == name)) {
          errors.add('A WireGuard tunnel named "$name" already exists.');
          break;
        }
      }
    }
    final privateKey = _nonEmpty(form.privateKey);
    if (privateKey == null) {
      errors.add('A server private key is required.');
    } else if (!keys.isValidWireGuardKey(privateKey)) {
      errors.add('Private key must be a 44-character Base64 key.');
    }
    final description = form.description?.trim();
    if (description != null &&
        description.isNotEmpty &&
        !isValidDescription(description)) {
      errors.add('Description must be 1-64 printable characters.');
    }
    final port = form.listenPort;
    if (port == null) {
      errors.add('Listen port is required.');
    } else if (!isValidListenPort(port)) {
      errors.add('Listen port must be between 1 and 65535.');
    } else if (config != null) {
      final used = _findListenPortCollision(config, port);
      if (used != null) {
        errors.add('Listen port $port is already used by $used.');
      }
    }
    final addresses = _cleanList(form.addresses);
    if (addresses.isEmpty) {
      errors.add('At least one interface address (CIDR) is required.');
    }
    final seen = <String>{};
    for (final address in addresses) {
      if (!isValidInterfaceAddress(address)) {
        errors.add('Invalid interface address: $address');
      } else if (!seen.add(address)) {
        errors.add('Duplicate interface address: $address');
      }
    }
    if (!isValidMtu(form.mtu)) {
      errors.add('MTU must be between 68 and 65535.');
    }
    if (!isValidFwmark(form.fwmark)) {
      errors.add('Fwmark must be an integer or 0x-prefixed hexadecimal value.');
    }
    return WireGuardValidationResult(errors);
  }

  /// Validates a generated/supplied server keypair synchronously: canonical
  /// Base64, private key normalizes to a non-empty clamped key, and
  /// public != private. To actually verify the pair, derive the public key
  /// with [WireGuardKeyService.validateKeyPair] (see also
  /// [validateServerKeyPairDerived]).
  static WireGuardValidationResult validateServerKeyPair({
    required String privateKey,
    String? publicKey,
  }) {
    final errors = <String>[];
    final priv = privateKey.trim();
    if (!keys.isValidWireGuardKey(priv)) {
      errors.add('Private key must be a 44-character Base64 key.');
    }
    final pub = publicKey?.trim();
    if (pub != null && pub.isNotEmpty) {
      if (!keys.isValidWireGuardKey(pub)) {
        errors.add('Public key must be a 44-character Base64 key.');
      } else if (keys.isValidWireGuardKey(priv) &&
          (pub == priv || pub == keys.normalizeWireGuardPrivateKey(priv))) {
        errors.add('Public key must not equal the private key.');
      }
    }
    return WireGuardValidationResult(errors);
  }

  /// Validates a server keypair and verifies [publicKey] is actually derived
  /// from [privateKey] via X25519 ([keyService] defaults to the process-wide
  /// pure-Dart backend). A mismatched public key is rejected.
  static Future<WireGuardValidationResult> validateServerKeyPairDerived({
    required String privateKey,
    String? publicKey,
    keys.WireGuardKeyService? keyService,
  }) async {
    final base = validateServerKeyPair(
      privateKey: privateKey,
      publicKey: publicKey,
    );
    if (!base.isValid) return base;
    final pub = publicKey?.trim();
    if (pub == null || pub.isEmpty) return base;
    final service = keyService ?? keys.WireGuardKeyService.instance;
    try {
      final derived = await service.derivePublicKey(privateKey.trim());
      if (derived != pub) {
        return WireGuardValidationResult([
          'The public key does not match the private key.',
        ]);
      }
    } on keys.WireGuardKeyException catch (e) {
      return WireGuardValidationResult([e.message]);
    }
    return WireGuardValidationResult(const []);
  }

  /// Validates an IPv4/IPv6 CIDR host address for a client's Address field.
  /// Accepts a bare host only when [requireCidr] is false.
  static bool isValidClientAddress(String raw, {bool requireCidr = true}) =>
      requireCidr ? isValidInterfaceAddress(raw) : isValidAllowedIp(raw);

  // -------------------------------------------------------------- planning

  /// The UCI section type of peer sections belonging to [interfaceSection].
  static String peerSectionType(String interfaceSection) =>
      'wireguard_$interfaceSection';

  /// Plans adding a peer to an existing WireGuard interface.
  ///
  /// [interfaceSection] is the UCI section of the interface (`wg0`, or a
  /// custom section name); the new peer's type is
  /// `wireguard_<ifaceSection>`.
  ///
  /// [keepPrivateKey] controls whether the client private key is written to
  /// UCI (default true, matching LuCI, so the client config/QR can be
  /// re-shown). Pass false for "don't keep on router"; a supplied
  /// [WireGuardPeerForm.privateKey] is written only when keeping it.
  /// Empty optional values are omitted.
  static List<UciOperation> planCreatePeer({
    required String interfaceSection,
    required WireGuardPeerForm form,
    bool keepPrivateKey = true,
  }) {
    final type = peerSectionType(interfaceSection);
    final host = _nonEmpty(form.endpointHost);
    final description = _nonEmpty(form.description);
    final keepalive = form.persistentKeepalive;
    final allowed = _cleanList(form.allowedIps);
    // Stored private keys are clamped to their canonical WireGuard form
    // (the public key derives from the clamped scalar, so an unclamped copy
    // would derive a different key).
    final rawPrivate = _nonEmpty(form.privateKey);
    final privateKey = rawPrivate == null
        ? null
        : keys.isValidWireGuardKey(rawPrivate)
        ? keys.normalizeWireGuardPrivateKey(rawPrivate)
        : rawPrivate;
    final psk = _nonEmpty(form.presharedKey);
    final values = <String, dynamic>{
      'public_key': form.publicKey.trim(),
      if (keepPrivateKey) 'private_key': ?privateKey,
      'preshared_key': ?psk,
      if (allowed.isNotEmpty) 'allowed_ips': allowed,
      if (form.routeAllowedIps) 'route_allowed_ips': '1',
      'endpoint_host': ?host,
      if (host != null) 'endpoint_port': ?(form.endpointPort?.toString()),
      'persistent_keepalive': ?(keepalive != null && keepalive > 0
          ? '$keepalive'
          : null),
      'description': ?description,
      if (form.disabled) 'disabled': '1',
    };
    return [
      UciAdd(
        networkConfig,
        type: type,
        values: values,
        identity: const ['public_key'],
      ),
    ];
  }

  /// Plans an update of an existing peer, emitting only changed options.
  /// Returns an empty list when nothing changed.
  static List<UciOperation> planUpdatePeer({
    required WireGuardPeerStatus existing,
    required WireGuardPeerForm form,
  }) {
    final section = existing.section;
    final interfaceSection = existing.interfaceSection;
    if (section == null || interfaceSection == null) {
      throw ArgumentError(
        'Cannot plan an update for a peer without a UCI section',
      );
    }
    final ops = <UciOperation>[];
    final sets = <String, String>{};

    final newPublic = form.publicKey.trim();
    if (newPublic != existing.publicKey) sets['public_key'] = newPublic;

    final oldPrivate = _nonEmpty(existing.privateKey);
    final rawNewPrivate = _nonEmpty(form.privateKey);
    final normalizedNewPrivate = rawNewPrivate == null
        ? null
        : keys.isValidWireGuardKey(rawNewPrivate)
        ? keys.normalizeWireGuardPrivateKey(rawNewPrivate)
        : rawNewPrivate;
    // Mutual exclusion: removeStoredPrivateKey clears, replaceKeys/new key
    // writes, otherwise unchanged.
    final newPrivate = form.removeStoredPrivateKey
        ? null
        : normalizedNewPrivate;
    if (newPrivate != oldPrivate) {
      if (newPrivate == null) {
        ops.add(
          UciRemove(networkConfig, section: section, option: 'private_key'),
        );
      } else {
        sets['private_key'] = newPrivate;
      }
    }

    final oldPsk = _nonEmpty(existing.presharedKey);
    final newPsk = _nonEmpty(form.presharedKey);
    if (newPsk != oldPsk) {
      if (newPsk == null) {
        ops.add(
          UciRemove(networkConfig, section: section, option: 'preshared_key'),
        );
      } else {
        sets['preshared_key'] = newPsk;
      }
    }

    final oldDescription = _nonEmpty(existing.description);
    final newDescription = _nonEmpty(form.description);
    if (newDescription != oldDescription) {
      if (newDescription == null) {
        ops.add(
          UciRemove(networkConfig, section: section, option: 'description'),
        );
      } else {
        sets['description'] = newDescription;
      }
    }

    final oldAllowed = _cleanList(existing.allowedIps);
    final newAllowed = _cleanList(form.allowedIps);
    if (!listEquals(oldAllowed, newAllowed)) {
      if (newAllowed.isEmpty) {
        ops.add(
          UciRemove(networkConfig, section: section, option: 'allowed_ips'),
        );
      } else {
        ops.add(
          UciSetList(
            networkConfig,
            section: section,
            option: 'allowed_ips',
            values: newAllowed,
          ),
        );
      }
    }

    if (form.routeAllowedIps != existing.routeAllowedIps) {
      sets['route_allowed_ips'] = form.routeAllowedIps ? '1' : '0';
    }

    final oldHost = _nonEmpty(existing.endpointHost);
    final newHost = _nonEmpty(form.endpointHost);
    if (newHost != oldHost) {
      if (newHost == null) {
        ops.add(
          UciRemove(networkConfig, section: section, option: 'endpoint_host'),
        );
      } else {
        sets['endpoint_host'] = newHost;
      }
    }

    final oldPort = existing.endpointPort;
    final newPort = form.endpointPort;
    if (newPort != oldPort) {
      if (newPort == null) {
        ops.add(
          UciRemove(networkConfig, section: section, option: 'endpoint_port'),
        );
      } else {
        sets['endpoint_port'] = '$newPort';
      }
    }

    final oldKeepalive = existing.persistentKeepalive;
    final newKeepalive = form.persistentKeepalive;
    final normalizedNewKeepalive = newKeepalive == null || newKeepalive == 0
        ? null
        : newKeepalive;
    final normalizedOldKeepalive = oldKeepalive == null || oldKeepalive == 0
        ? null
        : oldKeepalive;
    if (normalizedNewKeepalive != normalizedOldKeepalive) {
      if (normalizedNewKeepalive == null) {
        ops.add(
          UciRemove(
            networkConfig,
            section: section,
            option: 'persistent_keepalive',
          ),
        );
      } else {
        sets['persistent_keepalive'] = '$normalizedNewKeepalive';
      }
    }

    if (form.disabled != existing.disabled) {
      sets['disabled'] = form.disabled ? '1' : '0';
    }

    if (sets.isNotEmpty) {
      ops.add(UciSet(networkConfig, section: section, values: sets));
    }
    return ops;
  }

  /// Deletes a configured peer section.
  static List<UciOperation> planDeletePeer(WireGuardPeerStatus peer) {
    final section = peer.section;
    if (section == null) {
      throw ArgumentError('Cannot delete a live-only peer without a section');
    }
    return [UciRemove(networkConfig, section: section)];
  }

  /// Enables or disables a configured peer. Returns [] when unchanged.
  static List<UciOperation> planSetPeerEnabled({
    required WireGuardPeerStatus peer,
    required bool enabled,
  }) {
    final section = peer.section;
    if (section == null) {
      throw ArgumentError('Cannot toggle a live-only peer without a section');
    }
    if (peer.disabled == !enabled) return const [];
    return [
      UciSet(
        networkConfig,
        section: section,
        values: {'disabled': enabled ? '0' : '1'},
      ),
    ];
  }

  /// Removes the stored private key from a peer section (the "remove stored
  /// key" action). Returns [] when there is nothing to remove.
  static List<UciOperation> planRemoveStoredPeerKey(WireGuardPeerStatus peer) {
    final section = peer.section;
    if (section == null || _nonEmpty(peer.privateKey) == null) {
      return const [];
    }
    return [UciRemove(networkConfig, section: section, option: 'private_key')];
  }

  /// Plans an edit of an existing tunnel, emitting only changed options.
  /// Returns [] when unchanged.
  ///
  /// Supported fields: listen_port, addresses, mtu, fwmark, description,
  /// disabled. Master-only fields (`nohostroute`, `tunlink`, `ip6prefix`,
  /// `watchdog`, …) are untouched.
  static List<UciOperation> planUpdateTunnel({
    required WireGuardTunnel existing,
    required WireGuardTunnelForm form,
  }) {
    final section = existing.section;
    if (section == null) {
      throw ArgumentError(
        'Cannot plan an update for a tunnel without a UCI section',
      );
    }
    if (form.name.trim() != existing.name.trim()) {
      throw ArgumentError(
        'The interface name cannot be changed by an edit; delete and '
        'recreate the tunnel instead.',
      );
    }
    final ops = <UciOperation>[];
    final sets = <String, String>{};

    // Compare against the configured UCI/listen port (null when absent), not
    // the live kernel default, so an untouched form stays a no-op.
    final newPort = form.listenPort;
    final oldPort = existing.listenPort;
    if (newPort != oldPort) {
      if (newPort == null) {
        ops.add(
          UciRemove(networkConfig, section: section, option: 'listen_port'),
        );
      } else {
        sets['listen_port'] = '$newPort';
      }
    }

    final oldAddresses = _cleanList(existing.addresses);
    final newAddresses = _cleanList(form.addresses);
    if (!listEquals(oldAddresses, newAddresses)) {
      if (newAddresses.isEmpty) {
        ops.add(
          UciRemove(networkConfig, section: section, option: 'addresses'),
        );
      } else {
        ops.add(
          UciSetList(
            networkConfig,
            section: section,
            option: 'addresses',
            values: newAddresses,
          ),
        );
      }
    }

    final oldMtu = existing.mtu;
    final newMtu = form.mtu;
    if (newMtu != oldMtu) {
      if (newMtu == null) {
        ops.add(UciRemove(networkConfig, section: section, option: 'mtu'));
      } else {
        sets['mtu'] = '$newMtu';
      }
    }

    final oldFwmark = _normalizeFwmark(existing.fwmark);
    final newFwmark = _normalizeFwmark(form.fwmark);
    if (newFwmark != oldFwmark) {
      if (newFwmark == null) {
        ops.add(UciRemove(networkConfig, section: section, option: 'fwmark'));
      } else {
        sets['fwmark'] = newFwmark;
      }
    }

    final oldDescription = _nonEmpty(existing.description);
    final newDescription = _nonEmpty(form.description);
    if (newDescription != oldDescription) {
      if (newDescription == null) {
        ops.add(
          UciRemove(networkConfig, section: section, option: 'description'),
        );
      } else {
        sets['description'] = newDescription;
      }
    }

    if (form.disabled != existing.disabled) {
      sets['disabled'] = form.disabled ? '1' : '0';
    }

    if (sets.isNotEmpty) {
      ops.add(UciSet(networkConfig, section: section, values: sets));
    }
    return ops;
  }

  /// Regenerates a tunnel's server keypair: writes only `private_key`
  /// (`public_key` is not stored in UCI) after validating the pair.
  static List<UciOperation> planRegenerateServerKey({
    required WireGuardTunnel existing,
    required String privateKey,
    String? publicKey,
  }) {
    final section = existing.section;
    if (section == null) {
      throw ArgumentError(
        'Cannot regenerate keys for a tunnel without a UCI section',
      );
    }
    final validation = validateServerKeyPair(
      privateKey: privateKey,
      publicKey: publicKey,
    );
    if (!validation.isValid) {
      throw ArgumentError(validation.errors.join(' '));
    }
    final key = keys.normalizeWireGuardPrivateKey(privateKey);
    final oldKey = _nonEmpty(existing.privateKey);
    if (key == oldKey ||
        (oldKey != null &&
            keys.isValidWireGuardKey(oldKey) &&
            key == keys.normalizeWireGuardPrivateKey(oldKey))) {
      return const [];
    }
    return [
      UciSet(networkConfig, section: section, values: {'private_key': key}),
    ];
  }

  /// Enables or disables an existing tunnel interface. Returns [] unchanged.
  static List<UciOperation> planSetTunnelEnabled({
    required WireGuardTunnel tunnel,
    required bool enabled,
  }) {
    final section = tunnel.section;
    if (section == null) {
      throw ArgumentError('Cannot toggle a live-only tunnel without a section');
    }
    if (tunnel.disabled == !enabled) return const [];
    return [
      UciSet(
        networkConfig,
        section: section,
        values: {'disabled': enabled ? '0' : '1'},
      ),
    ];
  }

  // --------------------------------------------------- tunnel lifecycle

  /// The section names a new WireGuard interface section must avoid: every
  /// existing section in `network` (interfaces, peers, routes, devices)
  /// except this session's own uncommitted adds (a retry of a failed create
  /// may safely re-set the section it created). Mirrors
  /// [FirewallPlanner.takenSectionNames].
  static Set<String> takenNetworkSections(
    Iterable<String> sectionNames,
    UciChangeSet? pending,
  ) => sectionNames.toSet().difference(
    pending?.liveAdds(networkConfig).keys.toSet() ?? const {},
  );

  /// The firewall section names a new app-owned zone must avoid: every
  /// existing firewall section plus every zone name not yet in use on a
  /// section, less this session's pending adds. [zones] is used to also avoid
  /// zone `name` collisions (fw4 identifies zones by name).
  static Set<String> takenFirewallZoneNames(
    Iterable<String> sectionNames,
    Iterable<FirewallZone> zones,
    UciChangeSet? pending,
  ) {
    final taken = FirewallPlanner.takenSectionNames(
      sectionNames.toSet(),
      pending,
    );
    final removed = {
      for (final change
          in pending?.forConfig(FirewallPlanner.firewallConfig) ??
              const <UciChange>[])
        if (change.op == UciOp.remove && change.option == null) change.section,
    };
    for (final zone in zones) {
      if (removed.contains(zone.section)) continue;
      taken.add(zone.name);
    }
    return taken;
  }

  /// Plans creating a WireGuard tunnel from scratch: a named
  /// `config interface '<name>'` section with `proto=wireguard`,
  /// `private_key`, `listen_port`, `addresses` (rpcd array -> list entries),
  /// and optional `mtu`, `fwmark`, `description`, `disabled`, plus the
  /// firewall-zone operations for [zone].
  ///
  /// Pure: the server keypair must already be in [form.privateKey]
  /// ([WireGuardKeyService.generateKeyPair] is done by the caller). Throws
  /// [ArgumentError] when the form fails [validateCreateTunnel] or when
  /// [zone] names an existing zone that is not in [zones]; use
  /// [validateCreateTunnel] first for user-facing errors.
  ///
  /// [zone]:
  /// - [WireGuardZoneKind.owned]: creates an app-owned zone
  ///   (`FirewallPlanner.ownedPrefix`) containing only this tunnel, using
  ///   [WireGuardZonePlanner.planCreateWireGuardZone]. Its section is checked
  ///   against [takenFirewallSections] (all firewall section names, from
  ///   `firewall` config) and zone names.
  /// - [WireGuardZoneKind.existing]: appends the tunnel to that zone's
  ///   `network` list with [WireGuardZonePlanner.planAddZoneNetwork], preserving
  ///   its other members and never touching its rules/policy.
  /// - [WireGuardZoneKind.none] (or a null [zone]): no firewall ops and a
  ///   warning that the tunnel is not reachable until assigned to a zone.
  ///
  /// Deleting the tunnel later only removes its membership from existing
  /// zones; user-owned zones/rules are never deleted.
  static WireGuardCreateTunnelPlan planCreateTunnel({
    required WireGuardConfig config,
    required WireGuardTunnelForm form,
    required WireGuardZoneChoice zone,
    List<FirewallZone> zones = const [],
    Map<String, dynamic>? firewallValues,
    Set<String> takenNetworkSections = const {},
    Set<String> takenFirewallSections = const {},
  }) {
    final validation = validateCreateTunnel(
      form,
      config: config,
      takenSections: takenNetworkSections,
    );
    if (!validation.isValid) {
      throw ArgumentError(validation.errors.join(' '));
    }
    final name = form.name.trim();
    final description = _nonEmpty(form.description);
    final addresses = _cleanList(form.addresses);
    final port = form.listenPort!;
    final privateKey = keys.normalizeWireGuardPrivateKey(form.privateKey!);
    final mtu = form.mtu;
    final fwmark = _normalizeFwmark(form.fwmark);
    final values = <String, dynamic>{
      'proto': wireGuardProto,
      'private_key': privateKey,
      'listen_port': '$port',
      'addresses': addresses,
      'fwmark': ?fwmark,
      if (mtu != null) 'mtu': '$mtu',
      'description': ?description,
      if (form.disabled) 'disabled': '1',
      // NOTE: no `public_key` — UCI stores only the private key.
    };
    final ops = <UciOperation>[
      UciAdd(networkConfig, type: 'interface', name: name, values: values),
    ];
    final warnings = <String>[];
    String? zoneSection;
    String? zoneName;
    switch (zone.kind) {
      case WireGuardZoneKind.none:
        warnings.add(
          'No firewall zone was selected. The tunnel will not accept '
          'traffic until you assign $name to a firewall zone.',
        );
      case WireGuardZoneKind.owned:
        final taken = <String>{
          ...takenFirewallSections,
          for (final z in zones) z.name,
        };
        final zoneOps = WireGuardZonePlanner.planCreateWireGuardZone(
          tunnelName: name,
          network: name,
          takenSections: taken,
        );
        final add = zoneOps.whereType<UciAdd>().firstWhere(
          (op) => op.type == 'zone',
        );
        zoneSection = add.name;
        zoneName = add.values['name'] as String?;
        ops.addAll(zoneOps);
      case WireGuardZoneKind.existing:
        if (!zone.existingConfirmed) {
          throw ArgumentError.value(
            zone.zoneSection,
            'zone',
            'Adding a tunnel to an existing firewall zone requires explicit '
                'confirmation',
          );
        }
        final wanted = zone.zoneSection;
        final matched = [
          for (final z in zones)
            if (wanted != null && (z.section == wanted || z.name == wanted)) z,
        ];
        if (matched.isEmpty) {
          throw ArgumentError.value(
            wanted,
            'zone',
            'The selected firewall zone does not exist',
          );
        }
        final target = matched.first;
        final zoneOps = WireGuardZonePlanner.planAddZoneNetwork(
          zone: target,
          network: name,
        );
        if (zoneOps.isEmpty && !target.networks.contains(name)) {
          throw StateError('Could not add $name to zone ${target.section}');
        }
        zoneSection = target.section;
        zoneName = target.name;
        ops.addAll(zoneOps);
    }
    final bool? udpAllowRulePresent;
    final bool allowRuleNeeded;
    if (zone.kind == WireGuardZoneKind.none) {
      udpAllowRulePresent = false;
      allowRuleNeeded = true;
    } else if (firewallValues != null) {
      final present = WireGuardZonePlanner.hasUdpAllowRuleForPort(
        firewallValues,
        port,
        destZone: zone.kind == WireGuardZoneKind.existing ? zoneName : null,
      );
      udpAllowRulePresent = present;
      allowRuleNeeded = !present;
    } else {
      udpAllowRulePresent = null;
      allowRuleNeeded = true;
    }
    if (zone.kind != WireGuardZoneKind.none && allowRuleNeeded) {
      warnings.add(
        'No firewall rule allowing UDP port $port was found. Clients on the '
        'WAN cannot connect until you allow WireGuard traffic in the Firewall '
        'screen; this app never edits firewall rules.',
      );
    }
    return WireGuardCreateTunnelPlan(
      name: name,
      section: name,
      peerSectionType: peerSectionType(name),
      operations: List.unmodifiable(ops),
      zoneKind: zone.kind,
      zoneSection: zoneSection,
      zoneName: zoneName,
      warnings: List.unmodifiable(warnings),
      udpAllowRulePresent: udpAllowRulePresent,
      udpAllowRuleNeeded: allowRuleNeeded,
    );
  }

  /// Plans deleting a configured WireGuard tunnel and its cascade.
  ///
  /// Operations, in a single batch suitable for `applyUciOperations`:
  /// 1. `UciRemove` every peer section of type `wireguard_<section>` passed in
  ///    [peerSections] (or found in [networkValues] when no explicit list is
  ///    supplied).
  /// 2. `UciRemove` the interface section itself.
  /// 3. Firewall cleanup: for each zone in [zones] whose `network` list
  ///    contains the tunnel (matching `section` or kernel [deviceName]),
  ///    remove only those names from the list (preserving other members;
  ///    removing the option when empty). If a zone is app-owned
  ///    ([WireGuardZonePlanner.isOwnedZoneSection]) and the tunnel was its only
  ///    network, delete the whole zone section. User-owned zones are never
  ///    deleted, and no rules/forwards are touched.
  ///
  /// The tunnel must be configured (have a [WireGuardTunnel.section]); a
  /// live-only tunnel throws [ArgumentError].
  static WireGuardDeleteTunnelPlan planDeleteTunnel({
    required WireGuardTunnel tunnel,
    Map<String, dynamic>? networkValues,
    List<String>? peerSections,
    List<FirewallZone> zones = const [],
    Map<String, Set<String>>? markerSectionsByZone,
    Set<String>? legacyInlineMarkerZones,
  }) {
    final section = tunnel.section;
    if (section == null) {
      throw ArgumentError('Cannot delete a live-only tunnel without a section');
    }
    final members = <String>{
      section.trim(),
      ?_nonEmpty(tunnel.device),
      ?_nonEmpty(tunnel.name),
    }..remove('');
    // Peer sections that belong to this interface (type wireguard_<section>).
    final peers = <String>{
      ...?peerSections,
      for (final peer in tunnel.peers) ?_nonEmpty(peer.section),
      if (networkValues != null)
        for (final entry in networkValues.entries)
          if (entry.value is Map &&
              (entry.value as Map)['.type']?.toString() ==
                  peerSectionType(section))
            entry.key,
    }..removeAll(['', section]);

    final ops = <UciOperation>[
      for (final peer in peers.toList()..sort())
        UciRemove(networkConfig, section: peer),
      UciRemove(networkConfig, section: section),
    ];

    final removedOwned = <String>[];
    final updatedZones = <String>[];
    for (final zone in zones) {
      final existing = uciList(zone.networks);
      final present = [
        for (final n in existing)
          if (members.contains(n)) n,
      ];
      if (present.isEmpty) continue;
      final remaining = [
        for (final n in existing)
          if (!members.contains(n)) n,
      ];
      if (WireGuardZonePlanner.isAppOwnedZone(zone) && remaining.isEmpty) {
        // Remove the ownership sidecar (and a legacy inline marker, if the
        // zone was created by an earlier build) along with the zone so no
        // orphaned marker is left in /etc/config/firewall.
        final markerSections =
            markerSectionsByZone?[zone.section] ?? const <String>{};
        final legacyInline =
            legacyInlineMarkerZones?.contains(zone.section) ?? false;
        ops.addAll(
          WireGuardZonePlanner.planDeleteOwnedZone(
            zone,
            markerSections: markerSections,
            legacyInlineMarker: legacyInline,
          ),
        );
        removedOwned.add(zone.section);
        continue;
      }
      final zoneOps = WireGuardZonePlanner.planRemoveZoneNetworks(
        zone: zone,
        networks: present,
      );
      if (zoneOps.isNotEmpty) {
        ops.addAll(zoneOps);
        updatedZones.add(zone.section);
      }
    }

    final warnings = <String>[];
    if (removedOwned.isEmpty && updatedZones.isEmpty) {
      warnings.add(
        'No firewall zone lists $section; only the tunnel configuration is '
        'being removed.',
      );
    }
    return WireGuardDeleteTunnelPlan(
      section: section,
      operations: List.unmodifiable(ops),
      removedPeerSections: List.unmodifiable(peers.toList()..sort()),
      removedOwnedZoneSections: List.unmodifiable(removedOwned),
      updatedZoneSections: List.unmodifiable(updatedZones),
      warnings: List.unmodifiable(warnings),
    );
  }

  // ------------------------------------------------------- address allocation

  /// Finds the next free host address in the tunnel's IPv4 and IPv6 subnets.
  ///
  /// Existing peer `allowed_ips` (host addresses inside a subnet) and the
  /// tunnel's own addresses count as taken. The IPv4 network and broadcast
  /// addresses and the IPv6 subnet-router anycast (`::`) are skipped; a `/32`
  /// IPv4 host subnet is assignable directly, and a `/31` exposes both
  /// addresses.
  static WireGuardNextAddresses nextAddresses(WireGuardTunnel tunnel) {
    final usedV4 = <int>{};
    final usedV6 = <BigInt>{};
    final usedV4Ranges = <_V4Subnet>[];
    final usedV6Ranges = <_V6Subnet>[];
    final v4Subnets = <_V4Subnet>[];
    final v6Subnets = <_V6Subnet>[];

    for (final raw in tunnel.addresses) {
      final v4 = _V4Subnet.parse(raw);
      if (v4 != null) {
        v4Subnets.add(v4);
        usedV4.add(v4.host);
        continue;
      }
      final v6 = _V6Subnet.parse(raw);
      if (v6 != null) {
        v6Subnets.add(v6);
        usedV6.add(v6.host);
      }
    }
    for (final peer in tunnel.peers) {
      for (final raw in peer.allowedIps) {
        final v4 = _V4Subnet.parse(raw);
        if (v4 != null) {
          // A peer claiming a broad CIDR blocks that whole range for
          // allocation; a host entry blocks just that host.
          if (v4.prefix <= 30) {
            usedV4Ranges.add(v4);
          } else {
            usedV4.add(v4.host);
          }
        }
        final v6 = _V6Subnet.parse(raw);
        if (v6 != null) {
          if (v6.prefix <= 126) {
            usedV6Ranges.add(v6);
          } else {
            usedV6.add(v6.host);
          }
        }
      }
    }

    String? ipv4;
    String? ipv4Tunnel;
    for (final subnet in v4Subnets) {
      final host = _nextV4(subnet, usedV4, usedV4Ranges);
      if (host != null) {
        ipv4 = '${_formatV4(host)}/32';
        ipv4Tunnel = '${_formatV4(host)}/${subnet.prefix}';
        break;
      }
    }

    String? ipv6;
    String? ipv6Tunnel;
    for (final subnet in v6Subnets) {
      final host = _nextV6(subnet, usedV6, usedV6Ranges);
      if (host != null) {
        ipv6 = '${_formatV6(host)}/128';
        ipv6Tunnel = '${_formatV6(host)}/${subnet.prefix}';
        break;
      }
    }

    return WireGuardNextAddresses(
      ipv4: ipv4,
      ipv4TunnelAddress: ipv4Tunnel,
      ipv6: ipv6,
      ipv6TunnelAddress: ipv6Tunnel,
    );
  }

  // --------------------------------------------------------------- helpers

  static String? _findDuplicatePublicKey(
    WireGuardConfig config,
    String interfaceSection,
    String publicKey, {
    String? exceptSection,
  }) {
    for (final tunnel in config.tunnels) {
      if (!_sameInterface(tunnel, interfaceSection)) continue;
      for (final peer in tunnel.peers) {
        if (peer.section == exceptSection) continue;
        if (peer.publicKey == publicKey) return peer.section ?? peer.publicKey;
      }
    }
    return null;
  }

  static bool _sameInterface(WireGuardTunnel tunnel, String section) =>
      tunnel.section == section || tunnel.name == section;

  static String? _findAllowedIpCollision(
    WireGuardConfig config,
    String interfaceSection,
    List<String> wanted, {
    String? exceptSection,
  }) {
    final wantedV4 = <_V4Subnet>[
      for (final entry in wanted) ?_V4Subnet.parse(entry),
    ];
    final wantedV6 = <_V6Subnet>[
      for (final entry in wanted) ?_V6Subnet.parse(entry),
    ];
    if (wantedV4.isEmpty && wantedV6.isEmpty) return null;
    bool overlapsV4(_V4Subnet a, _V4Subnet b) {
      final prefix = a.prefix < b.prefix ? a.prefix : b.prefix;
      if (prefix == 0) return true;
      final mask = (0xffffffff << (32 - prefix)) & 0xffffffff;
      return (a.host & mask) == (b.host & mask);
    }

    bool overlapsV6(_V6Subnet a, _V6Subnet b) {
      final prefix = a.prefix < b.prefix ? a.prefix : b.prefix;
      if (prefix == 0) return true;
      final shift = 128 - prefix;
      return (a.host >> shift) == (b.host >> shift);
    }

    for (final tunnel in config.tunnels) {
      if (!_sameInterface(tunnel, interfaceSection)) continue;
      for (final peer in tunnel.peers) {
        if (peer.section == exceptSection) continue;
        for (final raw in peer.allowedIps) {
          final v4 = _V4Subnet.parse(raw);
          if (v4 != null) {
            for (final w in wantedV4) {
              if (overlapsV4(w, v4)) return raw;
            }
          }
          final v6 = _V6Subnet.parse(raw);
          if (v6 != null) {
            for (final w in wantedV6) {
              if (overlapsV6(w, v6)) return raw;
            }
          }
        }
      }
    }
    return null;
  }

  static String? _findListenPortCollision(
    WireGuardConfig config,
    int port, {
    String? exceptSection,
  }) {
    for (final tunnel in config.tunnels) {
      if (tunnel.section == exceptSection || tunnel.name == exceptSection) {
        continue;
      }
      if (tunnel.listenPort == port) {
        return tunnel.name.isNotEmpty ? tunnel.name : tunnel.section;
      }
    }
    return null;
  }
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

String? _normalizeFwmark(String? raw) {
  final text = _nonEmpty(raw);
  if (text == null) return null;
  final lower = text.toLowerCase();
  if (lower == 'off' || lower == '(none)' || lower == '0' || lower == '0x0') {
    return null;
  }
  return text;
}

int? _parsePrefix(String text, int max) {
  if (!RegExp(r'^(0|[1-9][0-9]{0,2})$').hasMatch(text)) return null;
  final value = int.parse(text);
  return value <= max ? value : null;
}

// ------------------------------------------------------------- IP parsing

int? _parseIpv4(String raw) {
  if (raw.isEmpty) return null;
  final parts = raw.split('.');
  if (parts.length != 4) return null;
  var value = 0;
  for (final part in parts) {
    if (!RegExp(r'^(0|[1-9][0-9]{0,2})$').hasMatch(part)) return null;
    final octet = int.parse(part);
    if (octet > 255) return null;
    value = (value << 8) | octet;
  }
  return value;
}

String _formatV4(int value) =>
    '${(value >> 24) & 0xff}.${(value >> 16) & 0xff}.'
    '${(value >> 8) & 0xff}.${value & 0xff}';

class _V4Subnet {
  const _V4Subnet(this.host, this.network, this.prefix);
  final int host;
  final int network;
  final int prefix;

  static _V4Subnet? parse(String raw) {
    final text = raw.trim();
    final slash = text.indexOf('/');
    if (slash != text.lastIndexOf('/')) return null;
    final host = _parseIpv4(slash < 0 ? text : text.substring(0, slash));
    if (host == null) return null;
    var prefix = 32;
    if (slash >= 0) {
      final parsed = _parsePrefix(text.substring(slash + 1), 32);
      if (parsed == null) return null;
      prefix = parsed;
    }
    final mask = prefix == 0 ? 0 : (0xffffffff << (32 - prefix)) & 0xffffffff;
    return _V4Subnet(host, host & mask, prefix);
  }
}

int? _nextV4(_V4Subnet subnet, Set<int> used, List<_V4Subnet> usedRanges) {
  final hostBits = 32 - subnet.prefix;
  final maxOffset = hostBits >= 32 ? 0xffffffff : (1 << hostBits) - 1;
  // For prefixes <= /30: skip network (.0) and broadcast (.max).
  // For /31 and /32 every address is assignable.
  final first = subnet.prefix <= 30 ? 1 : 0;
  final last = subnet.prefix <= 30 ? maxOffset - 1 : maxOffset;
  // For impractically broad subnets (/8 and broader) do not scan millions
  // of offsets: try a bounded window from the first host instead.
  final hostCount = last - first + 1;
  final limit = hostCount > 65536 ? 65536 : hostCount;
  for (var i = 0; i < limit; i++) {
    final candidate = subnet.network + first + i;
    if (used.contains(candidate)) continue;
    if (usedRanges.any((r) => _v4RangeContains(r, candidate))) continue;
    return candidate;
  }
  return null;
}

bool _v4RangeContains(_V4Subnet range, int host) {
  final mask = range.prefix == 0
      ? 0
      : (0xffffffff << (32 - range.prefix)) & 0xffffffff;
  return (host & mask) == range.network;
}

BigInt? _parseIpv6(String raw) {
  final text = raw.trim();
  if (text.isEmpty || text.contains('%') || text.contains('[')) return null;
  if (text.contains('.')) return _parseIpv6WithV4(text);
  final doubleColon = text.indexOf('::');
  if (doubleColon != text.lastIndexOf('::')) return null;
  final List<String> head;
  final List<String> tail;
  if (doubleColon >= 0) {
    final left = text.substring(0, doubleColon);
    final right = text.substring(doubleColon + 2);
    head = left.isEmpty ? const [] : left.split(':');
    tail = right.isEmpty ? const [] : right.split(':');
    if (head.length + tail.length >= 8) return null;
  } else {
    head = text.split(':');
    tail = const [];
    if (head.length != 8) return null;
  }
  final groups = <int>[];
  for (final part in [...head, ...tail]) {
    if (part.isEmpty || part.length > 4) return null;
    if (!RegExp(r'^[0-9A-Fa-f]{1,4}$').hasMatch(part)) return null;
    groups.add(int.parse(part, radix: 16));
  }
  final ints = <int>[];
  if (doubleColon >= 0) {
    ints.addAll(groups.sublist(0, head.length));
    ints.addAll(List.filled(8 - groups.length, 0));
    ints.addAll(groups.sublist(head.length));
  } else {
    ints.addAll(groups);
  }
  var value = BigInt.zero;
  for (final g in ints) {
    value = (value << 16) | BigInt.from(g);
  }
  return value;
}

BigInt? _parseIpv6WithV4(String text) {
  final lastColon = text.lastIndexOf(':');
  if (lastColon < 0) return null;
  final v4 = _parseIpv4(text.substring(lastColon + 1));
  if (v4 == null) return null;
  final prefix = text.substring(0, lastColon + 1);
  final hi = ((v4 >> 16) & 0xffff).toRadixString(16);
  final lo = (v4 & 0xffff).toRadixString(16);
  return _parseIpv6('$prefix$hi:$lo');
}

class _V6Subnet {
  const _V6Subnet(this.host, this.network, this.prefix);
  final BigInt host;
  final BigInt network;
  final int prefix;

  static _V6Subnet? parse(String raw) {
    final text = raw.trim();
    final slash = text.indexOf('/');
    if (slash != text.lastIndexOf('/')) return null;
    final host = _parseIpv6(slash < 0 ? text : text.substring(0, slash));
    if (host == null) return null;
    var prefix = 128;
    if (slash >= 0) {
      final parsed = _parsePrefix(text.substring(slash + 1), 128);
      if (parsed == null) return null;
      prefix = parsed;
    }
    final allOnes = (BigInt.one << 128) - BigInt.one;
    final mask = prefix == 0
        ? BigInt.zero
        : prefix == 128
        ? allOnes
        : allOnes ^ ((BigInt.one << (128 - prefix)) - BigInt.one);
    return _V6Subnet(host, host & mask, prefix);
  }
}

BigInt? _nextV6(
  _V6Subnet subnet,
  Set<BigInt> used,
  List<_V6Subnet> usedRanges,
) {
  final hostBits = 128 - subnet.prefix;
  // Skip the subnet-router anycast address (all-zero host suffix); a /128
  // has no other host and is therefore exhausted.
  final first = BigInt.one;
  final last = (BigInt.one << hostBits) - BigInt.one;
  if (last < first) return null;
  // Bound the scan for impractically broad prefixes (e.g. /48): walk a
  // bounded window from the first host rather than up to 2^80 iterations.
  final hostCount = last - first + BigInt.one;
  final limit = hostCount > BigInt.from(65536) ? 65536 : hostCount.toInt();
  var offset = first;
  for (var i = 0; i < limit; i++) {
    final candidate = subnet.network + offset;
    if (!used.contains(candidate) &&
        !usedRanges.any((r) => _v6RangeContains(r, candidate))) {
      return candidate;
    }
    offset += BigInt.one;
  }
  return null;
}

bool _v6RangeContains(_V6Subnet range, BigInt host) {
  final shift = 128 - range.prefix;
  return (host >> shift) == (range.network >> shift);
}

String _formatV6(BigInt value) {
  final groups = <int>[];
  for (var i = 7; i >= 0; i--) {
    groups.add(((value >> (i * 16)) & BigInt.from(0xffff)).toInt());
  }
  var bestStart = -1;
  var bestLen = 0;
  var curStart = -1;
  var curLen = 0;
  for (var i = 0; i < 8; i++) {
    if (groups[i] == 0) {
      if (curStart < 0) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toRadixString(16)).join(':');
  }
  final head = groups
      .sublist(0, bestStart)
      .map((g) => g.toRadixString(16))
      .join(':');
  final tail = groups
      .sublist(bestStart + bestLen)
      .map((g) => g.toRadixString(16))
      .join(':');
  if (head.isEmpty && tail.isEmpty) return '::';
  if (head.isEmpty) return '::$tail';
  if (tail.isEmpty) return '$head::';
  return '$head::$tail';
}

/// Typed failure raised by WireGuard mutation planning when a required read
/// fails (network/firewall config) or a key pair cannot be verified. Carries
/// a machine-readable [code], a message safe for display (never key
/// material), and an optional underlying [cause].
class WireGuardMutationException implements Exception {
  const WireGuardMutationException(this.code, this.message, {this.cause});

  final WireGuardMutationErrorCode code;
  final String message;
  final Object? cause;

  @override
  String toString() => 'WireGuardMutationException(${code.name}): $message';
}

enum WireGuardMutationErrorCode {
  /// A required config (network/firewall) could not be read; refusing to
  /// plan a create/delete from an empty stand-in.
  readFailed,

  /// The server/client key pair did not derive/match or was malformed.
  keyInvalid,

  /// A firewall zone selection was invalid or the zone is not app-owned.
  zoneInvalid,

  /// The router/session changed during planning (stale read).
  staleSession,

  /// A client/tunnel export key was not paired with its public key.
  keyMismatch,
}
