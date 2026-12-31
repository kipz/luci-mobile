// Contract adapter for the WireGuard screens.
//
// The screens and widgets are written against the small view models and
// providers declared here, mapped from the backend's WireGuard models
// (`lib/models/wireguard_config.dart`), read providers and mutation provider
// (`lib/state/wireguard_notifier.dart`). Keeping this mapping in one place
// means the screens do not depend on the backend's exact field shapes, and
// the backend can grow its mutation contract without every screen changing.
//
// Everything in this file is UI-facing: server keys are never surfaced here
// except as a boolean, and client private keys are handed out only by the
// single explicit export call in [WireGuardUiMutations].

import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'package:luci_mobile/models/firewall_config.dart';
import 'package:luci_mobile/models/router_capabilities.dart';
import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/screens/wireguard_add_client_screen.dart';
import 'package:luci_mobile/services/interfaces/api_service_interface.dart';
import 'package:luci_mobile/services/uci_changeset_service.dart';
import 'package:luci_mobile/services/wireguard_activation.dart';
import 'package:luci_mobile/services/wireguard_client_config.dart';
import 'package:luci_mobile/services/wireguard_keys.dart';
import 'package:luci_mobile/services/wireguard_planner.dart';
import 'package:luci_mobile/state/app_state_provider.dart';
import 'package:luci_mobile/state/feature_providers.dart';
import 'package:luci_mobile/state/firewall_notifier.dart';
import 'package:luci_mobile/state/router_session.dart';
import 'package:luci_mobile/state/wireguard_notifier.dart';
import 'package:luci_mobile/utils/uci_values.dart';

/// A WireGuard interface as the list and detail screens render it.
///
/// Configuration from `uci.network` merged with live kernel state from
/// `luci.wireguard.getWgInstances` when it is available.
@immutable
class WireGuardTunnelView {
  const WireGuardTunnelView({
    required this.name,
    this.section,
    this.description,
    this.addresses = const [],
    this.listenPort,
    this.publicKey,
    this.privateKeySet = false,
    this.disabled = false,
    this.up = false,
    this.statusKnown = true,
    this.liveStatusAvailable = false,
    this.liveStatusUnavailable = false,
    this.fwmark,
    this.mtu,
    this.peers = const [],
  });

  /// Interface name, such as `wg0`.
  final String name;

  /// UCI section name for the interface (usually the same as [name]).
  final String? section;

  /// Optional interface description.
  final String? description;

  /// Configured addresses, already formatted (`10.10.0.1/24`).
  final List<String> addresses;

  final int? listenPort;

  /// Server public key, derived from UCI or reported live.
  final String? publicKey;

  /// Whether the interface has a private key configured (value redacted).
  final bool privateKeySet;

  final bool disabled;

  /// Whether the interface is up according to live status.
  final bool up;

  /// Whether [up] is known. False when the live read failed and the tunnel is
  /// not confirmed by the kernel, so the UI says "Unavailable" rather than
  /// claiming the tunnel is down.
  final bool statusKnown;

  /// Whether live kernel status for this interface was available.
  final bool liveStatusAvailable;

  /// Whether the live read failed (for this tunnel or globally).
  final bool liveStatusUnavailable;

  final String? fwmark;

  final int? mtu;

  final List<WireGuardPeerView> peers;

  int get peerCount => peers.length;

  int get connectedPeerCount =>
      peers.where((p) => p.connected && !p.disabled).length;
}

/// A WireGuard peer: configured values from UCI plus live handshake and
/// transfer counters when the kernel reports them.
@immutable
class WireGuardPeerView {
  const WireGuardPeerView({
    required this.publicKey,
    this.section,
    this.interfaceSection,
    this.description,
    this.allowedIps = const [],
    this.routeAllowedIps = false,
    this.endpoint,
    this.endpointHost,
    this.endpointPort,
    this.lastHandshake,
    this.rxBytes,
    this.txBytes,
    this.persistentKeepalive,
    this.disabled = false,
    this.connected = false,
    this.liveOnly = false,
    this.hasPrivateKey = false,
    this.hasPresharedKey = false,
  });

  final String publicKey;

  /// UCI peer section name, e.g. `wgclient1`. Null for live-only peers.
  final String? section;
  final String? interfaceSection;
  final String? description;
  final List<String> allowedIps;
  final bool routeAllowedIps;
  final String? endpoint;

  /// Configured endpoint host and port (the server's peer definition, e.g.
  /// a roaming client's observed address).
  final String? endpointHost;
  final int? endpointPort;

  /// When the last handshake happened, if the kernel reported one.
  final DateTime? lastHandshake;

  final int? rxBytes;
  final int? txBytes;

  /// Persistent keepalive in seconds; zero/null means off.
  final int? persistentKeepalive;

  final bool disabled;

  /// Live status says the peer recently completed a handshake.
  final bool connected;

  /// The peer was reported by the kernel but has no matching UCI section.
  final bool liveOnly;

  /// Whether the peer section stores its client private key (so a config/QR
  /// can be shown again). The value itself is not carried here.
  final bool hasPrivateKey;

  /// Whether the peer has a preshared key configured.
  final bool hasPresharedKey;

  String get displayName {
    final name = description?.trim();
    if (name != null && name.isNotEmpty) return name;
    return publicKey;
  }

  /// Stable identity for editing: the UCI section when configured, else the
  /// public key.
  String get identity => section ?? publicKey;
}

/// The WireGuard screen data: tunnels plus whether live status was obtained.
@immutable
class WireGuardOverview {
  const WireGuardOverview({this.tunnels = const [], this.liveStatusError});

  final List<WireGuardTunnelView> tunnels;

  /// The error from live status, if the RPC failed while UCI loaded. Tunnels
  /// still list, with their live fields absent.
  final Object? liveStatusError;

  bool get liveStatusUnavailable => liveStatusError != null;

  WireGuardTunnelView? byName(String name) {
    for (final tunnel in tunnels) {
      if (tunnel.name == name) return tunnel;
    }
    return null;
  }
}

/// Combined configuration + live-status provider.
///
/// Loads tunnels from `uci.get network` and live status from
/// `luci.wireguard.getWgInstances`. A live-status failure degrades to
/// [WireGuardOverview.liveStatusError] instead of failing the load.
final wireGuardOverviewProvider = Provider<AsyncValue<WireGuardOverview>>((
  ref,
) {
  final tunnels = ref.watch(wireguardTunnelsProvider);
  final live = ref.watch(wireguardLiveProvider).value;
  final liveError = live?.error;
  return tunnels.when(
    data: (list) => AsyncValue.data(
      WireGuardOverview(
        tunnels: [for (final t in list) _toView(t)],
        liveStatusError: liveError,
      ),
    ),
    loading: () => const AsyncValue.loading(),
    error: (error, stack) => AsyncValue.error(error, stack),
  );
});

/// Per-tunnel view, for the detail screen.
final wireGuardTunnelProvider =
    Provider.family<AsyncValue<WireGuardTunnelView?>, String>((ref, name) {
      return ref
          .watch(wireGuardOverviewProvider)
          .whenData((overview) => overview.byName(name));
    });

/// Raw parsed backend tunnel (includes stored keys for the edit forms).
///
/// The edit sheet reads the stored private key through the explicit export
/// hook below, not through this provider, so keys do not linger in widget
/// state longer than a form needs them.
final wireGuardRawTunnelProvider =
    Provider.family<AsyncValue<WireGuardTunnel?>, String>((ref, name) {
      return ref.watch(wireguardTunnelsProvider).whenData((list) {
        for (final t in list) {
          if (t.name == name) return t;
        }
        return null;
      });
    });

/// Best-effort router LAN IPv4 address from `uci.network`, used as the
/// default client DNS. Null when the config is unreadable or has no LAN IPv4.
final wireGuardLanIpv4Provider = FutureProvider<String?>((ref) async {
  final session = ref.watch(sessionProvider);
  final api = ref.watch(apiServiceProvider);
  if (session == null || api == null) return null;
  try {
    final network = await uciConfigValues(api, session, 'network');
    return WireGuardEndpointHints.fromConfigs(networkValues: network).lanIpv4;
  } catch (_) {
    return null;
  }
}, retry: (_, _) => null);

/// Whether this login may edit WireGuard configuration.
final wireGuardManageProvider = Provider<FeatureAvailability>((ref) {
  return ref.watch(featureProvider(RouterFeature.wireguardManage));
});

/// Whether the WireGuard module can be inspected.
final wireGuardInspectProvider = Provider<FeatureAvailability>((ref) {
  return ref.watch(featureProvider(RouterFeature.wireguardInspect));
});

/// Package that supplies the LuCI WireGuard RPC.
const String wireGuardRequiredPackage = wireGuardLuCiPackage;

/// Invalidate the WireGuard providers after a change or install.
///
/// Accepts both `WidgetRef` (from a screen) and `Ref` (from a provider).
void invalidateWireGuard(dynamic ref) {
  ref.invalidate(wireguardConfigProvider);
  ref.invalidate(wireguardLiveProvider);
  ref.invalidate(wireguardTunnelsProvider);
}

/// Invalidate everything a confirmed WireGuard change can affect: the
/// WireGuard providers, dashboard data, firewall view and capabilities.
void invalidateAfterWireGuardChange(dynamic ref) {
  invalidateWireGuard(ref);
  try {
    ref.invalidate(firewallProvider);
  } catch (_) {
    // Screens may be pumped without the dashboard/firewall providers having
    // been read; invalidation is harmless either way, but a minimal provider
    // scope in tests should not break the mutation path.
  }
  try {
    ref.invalidate(wireGuardNetworkSectionsProvider);
    ref.invalidate(wireGuardCreateContextProvider);
  } catch (_) {
    // Same as above: optional providers may not be in a minimal test scope.
  }
}

/// Every section name present in `uci.get network` (interfaces, peers,
/// routes, devices). Used to keep a new tunnel's named `uci.add` from
/// colliding with an existing section and silently overwriting it.
///
/// Best-effort: returns an empty set when the config cannot be read (the
/// create form still validates against the configured tunnel list).
final wireGuardNetworkSectionsProvider = FutureProvider<Set<String>>((
  ref,
) async {
  final session = ref.watch(sessionProvider);
  final api = ref.watch(apiServiceProvider);
  if (session == null || api == null) return const <String>{};
  try {
    final network = await uciConfigValues(api, session, 'network');
    return network.keys.toSet();
  } catch (_) {
    return const <String>{};
  }
}, retry: (_, _) => null);

/// Everything the create-tunnel form needs that is derived from the router
/// state: existing firewall zones, section-name collision sets and sensible
/// defaults (unique interface name, listen port and tunnel subnet).
@immutable
class WireGuardCreateContext {
  const WireGuardCreateContext({
    this.zones = const [],
    this.takenNetworkSections = const {},
    this.takenFirewallSections = const {},
    this.config = WireGuardConfig.empty,
    this.suggestedName = 'wg0',
    this.suggestedListenPort = wireGuardDefaultListenPort,
    this.suggestedAddress = '10.10.0.1/24',
    this.zonesUnavailable = false,
  });

  /// Existing firewall zones the tunnel may join.
  final List<FirewallZone> zones;

  /// True when the firewall config could not be read: [zones] is then empty
  /// because it is unknown, not because the router has no zones. The create
  /// form explains this instead of silently presenting "no zones".
  final bool zonesUnavailable;

  /// Section names of `network` a new interface must avoid (already excluding
  /// this session's pending adds).
  final Set<String> takenNetworkSections;

  /// Firewall section names and zone names an app-owned zone must avoid
  /// (already excluding this session's pending adds).
  final Set<String> takenFirewallSections;

  /// Configured tunnels, for collision validation in the form.
  final WireGuardConfig config;

  /// First free `wg<N>` interface name.
  final String suggestedName;

  /// First free WireGuard listen port (51820, then 51821, ...).
  final int suggestedListenPort;

  /// First non-overlapping `10.<x>.0.1/24` server subnet.
  final String suggestedAddress;
}

/// Loads [WireGuardCreateContext]: firewall zones, section collision sets and
/// create-form defaults. Pending staged changes are consulted best-effort so
/// a retry of a failed create can reuse the same sections.
final wireGuardCreateContextProvider = FutureProvider<WireGuardCreateContext>((
  ref,
) async {
  // Merge both configs' pending rows from ONE `uci.changes` read up front.
  // Only read when there is a session; tests (and a signed-out scope) can
  // still override the config/firewall providers to drive the form.
  final session = ref.watch(sessionProvider);
  final changes = ref.watch(uciChangesetServiceProvider);
  // No API/session yet (signed out, or a test pumping a screen without one):
  // nothing to read, so don't queue delayed mock calls that would race the
  // widget tree's disposal.
  if (session == null || ref.watch(apiServiceProvider) == null) {
    return const WireGuardCreateContext();
  }
  UciChangeSet? pendingNetwork;
  UciChangeSet? pendingFirewall;
  if (changes != null) {
    try {
      final pending = await changes.pending(session);
      if (pending.isNotEmpty) {
        pendingNetwork = pending;
        pendingFirewall = pending;
      }
    } catch (_) {
      pendingNetwork = null;
      pendingFirewall = null;
    }
  }
  // Resolve these concurrently; they are three independent reads and
  // awaiting them serially made opening the screen take three round trips.
  final firewallFuture = ref.read(firewallProvider.future);
  final configFuture = ref.read(wireguardConfigProvider.future);
  final networkSectionsFuture = ref.watch(
    wireGuardNetworkSectionsProvider.future,
  );
  FirewallState firewall;
  var zonesUnavailable = false;
  try {
    firewall = await firewallFuture;
  } catch (_) {
    firewall = const FirewallState();
    zonesUnavailable = true;
  }
  WireGuardConfig config;
  try {
    config = await configFuture;
  } catch (_) {
    config = WireGuardConfig.empty;
  }
  final networkSections = await networkSectionsFuture;
  final takenNetwork = WireGuardPlanner.takenNetworkSections({
    ...networkSections,
    for (final t in config.tunnels) ?t.section,
  }, pendingNetwork);
  for (final tunnel in config.tunnels) {
    if (tunnel.section != null) takenNetwork.add(tunnel.section!);
    if (tunnel.name.trim().isNotEmpty) takenNetwork.add(tunnel.name.trim());
  }
  final takenFirewall = WireGuardPlanner.takenFirewallZoneNames(
    firewall.sectionNames,
    firewall.zones,
    pendingFirewall,
  );
  return WireGuardCreateContext(
    zones: firewall.zones,
    zonesUnavailable: zonesUnavailable,
    takenNetworkSections: takenNetwork,
    takenFirewallSections: takenFirewall,
    config: config,
    suggestedName: suggestTunnelName(
      existingSections: takenNetwork,
      tunnels: config.tunnels,
    ),
    suggestedListenPort: suggestListenPort(config.tunnels),
    suggestedAddress: suggestTunnelAddress(config.tunnels),
  );
}, retry: (_, _) => null);

/// First `wg<N>` interface name not already used by a tunnel or network
/// section.
String suggestTunnelName({
  required Iterable<String> existingSections,
  required Iterable<WireGuardTunnel> tunnels,
}) {
  final taken = <String>{
    ...existingSections,
    for (final t in tunnels) ...[
      t.name,
      ?t.section,
      if (t.device != null) t.device!.trim(),
    ],
  };
  for (var i = 0; ; i++) {
    final candidate = 'wg$i';
    if (!taken.contains(candidate)) return candidate;
  }
}

/// First WireGuard listen port not used by an existing tunnel, starting at
/// the conventional 51820.
int suggestListenPort(Iterable<WireGuardTunnel> tunnels) {
  final used = <int>{for (final t in tunnels) t.effectiveListenPort};
  for (var port = wireGuardDefaultListenPort; port <= 65535; port++) {
    if (!used.contains(port)) return port;
  }
  return wireGuardDefaultListenPort;
}

/// A default server address (`10.x.0.1/24`) whose subnet does not overlap
/// any existing tunnel's IPv4 addresses.
String suggestTunnelAddress(Iterable<WireGuardTunnel> tunnels) {
  final existing = <int>[];
  for (final tunnel in tunnels) {
    for (final raw in tunnel.addresses) {
      final parsed = _parseIpv4Subnet(raw);
      if (parsed != null) existing.add(parsed);
    }
  }
  bool overlaps(int subnet) {
    for (final other in existing) {
      if ((subnet & 0xffffff00) == (other & 0xffffff00)) return true;
    }
    return false;
  }

  for (var third = 10; third <= 254; third++) {
    final host = (10 << 24) | (third << 16) | 1;
    if (!overlaps(host)) {
      return '10.$third.0.1/24';
    }
  }
  return '10.10.0.1/24';
}

int? _parseIpv4Subnet(String cidr) {
  final parts = cidr.trim().split('/');
  if (parts.length != 2 || parts[1] != '24') return null;
  final octets = parts[0].split('.');
  if (octets.length != 4 || octets[0] != '10') return null;
  final third = int.tryParse(octets[2]);
  final last = int.tryParse(octets[3]);
  if (third == null || last == null) return null;
  if (int.tryParse(octets[1]) == null) return null;
  return (10 << 24) | (int.parse(octets[1]) << 16) | (third << 8) | last;
}

// ---------------------------------------------------------------------------
// Mutation contract
// ---------------------------------------------------------------------------

/// A client export produced by the explicit export action.
@immutable
class WireGuardClientExport {
  const WireGuardClientExport({
    required this.privateKey,
    required this.publicKey,
    this.presharedKey,
    this.peerAddresses = const [],
    this.endpointHost,
    this.endpointPort,
    this.serverListenPort,
  });

  /// Client private key (stored or freshly generated for the export only).
  final String privateKey;
  final String publicKey;
  final String? presharedKey;

  /// Client `Address` entries derived from the peer's `allowed_ips` host
  /// entries.
  final List<String> peerAddresses;

  /// Server listen port from the tunnel (`listen_port` in UCI, else live,
  /// else null when unknown). This is the client `Endpoint` port, NOT the
  /// server peer's `endpoint_port` (which is the client's ListenPort).
  final int? serverListenPort;

  /// Server-side peer's configured `endpoint_host`/`endpoint_port` (usually
  /// the observed roaming client address; not the server endpoint). Kept for
  /// callers that display peer details; never used as the client Endpoint.
  final String? endpointHost;
  final int? endpointPort;

  @override
  String toString() =>
      'WireGuardClientExport(publicKey: ${_redacted(publicKey)}, '
      'privateKey: ${_redacted(privateKey)}, '
      'presharedKey: ${_redacted(presharedKey)}, '
      'addresses: $peerAddresses, endpoint: $endpointHost:$endpointPort, '
      'serverListenPort: $serverListenPort)';
}

String _redacted(String? value) {
  if (value == null || value.isEmpty) return 'null';
  return '<redacted ${value.length} chars>';
}

/// Result of a WireGuard mutation: the UCI apply outcome plus whether the
/// affected interface was activated (peer sections are not watched by
/// netifd, so an apply without activation can leave the kernel stale).
@immutable
class WireGuardMutationResult {
  const WireGuardMutationResult({
    this.outcome,
    this.activated = false,
    this.activationUnverified = false,
    this.activationError,
    this.message,
    this.export,
    this.clientConfig,
    this.peerSection,
    this.peerPublicKey,
    this.planWarnings = const [],
    this.udpAllowRulePresent,
    this.udpAllowRuleNeeded = false,
  });

  /// The result of [applyUciOperations] (null when no operations were
  /// needed or the router refused to stage anything).
  final ApplyOutcome? outcome;

  /// True only when apply was confirmed *and* the reload succeeded (live
  /// verification passed or was not requested).
  final bool activated;

  /// True when apply was confirmed and the reload command succeeded, but
  /// live state could not be read to verify the outcome (module missing /
  /// denied / transport). Treat like saved-but-inactive for showing config/QR:
  /// the UI must not claim the tunnel is ready until a later live read
  /// confirms; retry activation is offered.
  final bool activationUnverified;

  /// Why activation failed, when [activated] is false and [outcome] was
  /// confirmed. The change is saved on the router but not active. Never
  /// contains key material (sanitized by the adapter).
  final Object? activationError;

  /// Optional error from a plan/validation/export step that did not reach
  /// apply.
  final Object? message;

  /// Populated by key-export helpers only.
  final WireGuardClientExport? export;

  /// Client `wg-quick`/QR config produced right after a successful, activated
  /// add when the client's private key is available. Never populated on a
  /// failed or unactivated result.
  final String? clientConfig;

  /// UCI section name of the peer created/updated by [addClient], when known.
  final String? peerSection;

  /// Public key of the client peer created by [addClient], when it reached
  /// the router. Lets the config/QR screen match the refreshed peer when its
  /// section name is not known.
  final String? peerPublicKey;

  /// Non-fatal warnings from the create-tunnel plan (e.g. no firewall zone),
  /// surfaced to the user after creation.
  final List<String> planWarnings;

  /// Whether the create-tunnel plan found a UDP allow rule for the listen
  /// port (null when not applicable). The app never edits user rules; when
  /// [udpAllowRuleNeeded] is true the UI should warn that clients cannot
  /// connect until a rule exists.
  final bool? udpAllowRulePresent;
  final bool udpAllowRuleNeeded;

  bool get applied => outcome?.succeeded ?? false;

  /// Apply was confirmed (the config is saved) but activation failed or was
  /// unverified: the config is committed and must not be rolled back.
  bool get savedButInactive =>
      applied &&
      (activationError != null || activationUnverified || !activated);

  /// Apply was confirmed and the reload command succeeded, but live state
  /// could not verify it.
  bool get unverified =>
      applied && activationUnverified && !activationError.notNull;

  /// Apply failed, rolled back, was blocked by foreign changes, or did not
  /// run because staging/planning failed.
  bool get failed => !applied;

  /// Fully ready: confirmed and live-verified. Never true for an unverified
  /// result.
  bool get ready => applied && activated && !activationUnverified;
}

extension on Object? {
  bool get notNull => this != null;
}

/// Fields a new client peer needs; everything else has defaults.
@immutable
class WireGuardNewClient {
  const WireGuardNewClient({
    required this.description,
    required this.allowedIps,
    required this.endpointHost,
    required this.endpointPort,
    this.keepalive,
    this.presharedKey,
    this.keepPrivateKey = true,
    this.routeAllowedIps = true,
  });

  /// Client name / UCI description.
  final String description;

  /// Client tunnel address (host CIDR, e.g. `10.10.0.2/32`) and any extra
  /// server-side AllowedIPs to route to this client. Stored as the peer's
  /// `allowed_ips`.
  final List<String> allowedIps;

  /// Public endpoint host the client should connect to (stored on the peer
  /// only for display; the server-side peer usually has no endpoint).
  final String endpointHost;
  final int endpointPort;

  /// Server-side persistent keepalive (0/off -> null).
  final int? keepalive;

  /// Optional preshared key (44-char Base64), null when unused.
  final String? presharedKey;

  /// Keep the generated client private key in UCI so the config/QR can be
  /// re-shown.
  final bool keepPrivateKey;

  final bool routeAllowedIps;
}

/// Editable fields of an existing peer. Null means unchanged; empty strings
/// clear the option.
@immutable
class WireGuardPeerEdit {
  const WireGuardPeerEdit({
    this.description,
    this.publicKey,
    this.presharedKey,
    this.presharedKeyUpdated = false,
    this.clearPresharedKey = false,
    this.allowedIps,
    this.endpointHost,
    this.endpointPort,
    this.clearEndpoint = false,
    this.keepalive,
    this.clearKeepalive = false,
    this.routeAllowedIps,
    this.disabled,
    this.privateKey,
    this.removeStoredPrivateKey = false,
    this.replaceKeys = false,
  });

  final String? description;
  final String? publicKey;

  /// New preshared key; [clearPresharedKey] removes it.
  final String? presharedKey;

  /// True when [presharedKey] carries a user-entered value (even if the field
  /// was cleared while [clearPresharedKey] is pending).
  final bool presharedKeyUpdated;
  final bool clearPresharedKey;
  final List<String>? allowedIps;
  final String? endpointHost;
  final int? endpointPort;
  final bool clearEndpoint;
  final int? keepalive;
  final bool clearKeepalive;
  final bool? routeAllowedIps;
  final bool? disabled;

  /// New client private key entered by the user (to enable export) or
  /// generated as part of an explicit key replacement.
  final String? privateKey;

  /// Remove the stored client private key from UCI.
  final bool removeStoredPrivateKey;

  /// Explicitly replace the peer's keys (destructive: every client must be
  /// reconfigured). When true with no [privateKey], the adapter generates a
  /// new pair and derives the public key as well.
  final bool replaceKeys;
}

/// Editable fields of an existing tunnel.
@immutable
class WireGuardTunnelEdit {
  const WireGuardTunnelEdit({
    this.description,
    this.listenPort,
    this.addresses,
    this.mtu,
    this.clearMtu = false,
    this.fwmark,
    this.clearFwmark = false,
    this.disabled,
  });

  final String? description;
  final int? listenPort;
  final List<String>? addresses;
  final int? mtu;
  final bool clearMtu;
  final String? fwmark;
  final bool clearFwmark;
  final bool? disabled;
}

/// The completed create-tunnel form: interface name, optional description,
/// listen port, server addresses, optional MTU, the locally generated server
/// key pair and the firewall-zone choice.
@immutable
class WireGuardCreateTunnelRequest {
  const WireGuardCreateTunnelRequest({
    required this.name,
    required this.listenPort,
    required this.addresses,
    required this.privateKey,
    required this.publicKey,
    required this.zone,
    this.description,
    this.mtu,
  });

  /// Interface name (also the UCI section name for a new tunnel).
  final String name;
  final String? description;
  final int listenPort;
  final List<String> addresses;
  final int? mtu;

  /// Server private key; secret, redacted from [toString].
  final String privateKey;

  /// Server public key derived from [privateKey], shown to the user.
  final String publicKey;

  /// Firewall zone selection (`owned`, `existing` or `none`).
  final WireGuardZoneChoice zone;

  @override
  String toString() =>
      'WireGuardCreateTunnelRequest(name: $name, listenPort: $listenPort, '
      'addresses: $addresses, mtu: $mtu, zone: ${zone.kind.name}:'
      '${zone.zoneSection}, privateKey: <redacted ${privateKey.length} chars>)';
}

/// The UI-facing mutation surface for WireGuard.
///
/// Default implementation plans UCI operations with [WireGuardPlanner],
/// generates keys with [WireGuardKeyService] and commits through the backend
/// [WireGuardMutations] provider (`applyUciOperations` + activation +
/// invalidation). Overridable in tests.
class WireGuardUiMutations {
  WireGuardUiMutations(this.ref, {WireGuardKeyService? keyService})
    : _keyService = keyService ?? WireGuardKeyService.instance;

  final Ref ref;
  final WireGuardKeyService _keyService;

  RouterSession? get _session => ref.read(sessionProvider);
  IApiService? get _api => ref.read(apiServiceProvider);

  WireGuardMutations get _mutations => ref.read(wireguardMutationsProvider);

  Future<WireGuardKeyPair> _generateKeyPair() => _keyService.generateKeyPair();

  Future<String?> _derivePublicKey(String privateKey) async {
    if (!isValidWireGuardKey(privateKey)) return null;
    try {
      return await _keyService.derivePublicKey(privateKey.trim());
    } catch (_) {
      return null;
    }
  }

  Future<WireGuardTunnel?> _rawTunnel(WireGuardTunnelView view) async {
    final list = await ref.read(wireguardTunnelsProvider.future);
    for (final t in list) {
      if (t.name == view.name) return t;
    }
    return null;
  }

  /// The kernel interface name to reload/verify, trimmed like the activation
  /// service trims the [affectedInterfaces] entries.
  static String _interfaceName(WireGuardTunnel raw) =>
      (raw.device ?? raw.name).trim();

  /// Builds the activation expectations map keyed by the same trimmed
  /// interface name the activation service looks up, so an untrimmed device
  /// or interface name still matches its expectation.
  static Map<String, WireGuardActivationExpectation> _expectationsFor(
    String interfaceName,
    WireGuardActivationExpectation expectation,
  ) => {interfaceName.trim(): expectation};

  static WireGuardMutationResult _fromOutcome(
    WireGuardMutationOutcome outcome, {
    String? clientConfig,
    String? peerSection,
  }) {
    final apply = outcome.applyOutcome;
    final activation = outcome.activation;
    final failedActivation = activation?.failures;
    final activationError = failedActivation == null || failedActivation.isEmpty
        ? null
        : (failedActivation.first.error ??
              'WireGuard interface did not activate');
    final saved = apply?.succeeded == true;
    final unverified = saved && outcome.savedUnverified;
    return WireGuardMutationResult(
      outcome: apply,
      activated: saved && outcome.active,
      activationUnverified: unverified,
      activationError: saved && !unverified ? activationError : null,
      clientConfig: saved && outcome.verified ? clientConfig : null,
      peerSection: peerSection,
      planWarnings: outcome.tunnelPlan?.warnings ?? const [],
      udpAllowRulePresent: outcome.tunnelPlan?.udpAllowRulePresent,
      udpAllowRuleNeeded: outcome.tunnelPlan?.udpAllowRuleNeeded ?? false,
    );
  }

  static const WireGuardMutationResult _notConfigured = WireGuardMutationResult(
    message: 'WireGuard is not configured on this router.',
  );

  static const String _invalidPlanMessage =
      'The client details are not valid. Check the tunnel address, endpoint '
      'and all optional fields.';

  /// Parses a comma/space separated DNS field into entries without silently
  /// truncating `host:port`; entries are validated with
  /// [isValidWireGuardDnsEntry] before staging (see [addClient]).
  static List<String> _splitDns(String dns) => parseWireGuardDnsList(dns);

  static String? _invalidDnsEntry(List<String> entries) {
    for (final entry in entries) {
      if (!isValidWireGuardDnsEntry(entry)) return entry;
    }
    return null;
  }

  static String _message(Object error) {
    if (error is WireGuardMutationException) return error.message;
    return redactWireGuardSecrets(error.toString());
  }

  Future<WireGuardMutationResult> addClient(
    WireGuardTunnelView tunnel,
    WireGuardAddClientPlan plan, {
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    BuildContext? context,
  }) async {
    final raw = await _rawTunnel(tunnel);
    if (raw == null || raw.section == null) return _notConfigured;
    final client = plan.client;
    try {
      // Endpoint host/port in the add-client plan is the SERVER endpoint for
      // the client config/QR only. It must NOT be written into the server
      // peer's `endpoint_host`/`endpoint_port` (those describe the client's
      // roaming address in the server peer definition). Keep it out of the
      // peer form and validate it for the export plan instead.
      // The host may be typed with brackets ([IPv6]) or trailing whitespace;
      // normalise to the unbracketed host the config builder expects.
      var endpointHost = plan.endpointHost.trim();
      if (endpointHost.startsWith('[') && endpointHost.endsWith(']')) {
        endpointHost = endpointHost
            .substring(1, endpointHost.length - 1)
            .trim();
      }
      final endpointPort = plan.endpointPort;
      if (endpointHost.isEmpty ||
          !WireGuardPlanner.isValidEndpointHost(endpointHost)) {
        return const WireGuardMutationResult(
          message: 'The server endpoint host is not valid.',
        );
      }
      if (!WireGuardPlanner.isValidListenPort(endpointPort)) {
        return const WireGuardMutationResult(
          message: 'The server endpoint port must be between 1 and 65535.',
        );
      }
      final dnsEntries = _splitDns(plan.dns);
      final invalidDns = _invalidDnsEntry(dnsEntries);
      if (invalidDns != null) {
        return WireGuardMutationResult(
          message: 'Invalid DNS entry: $invalidDns',
        );
      }
      final pair = await _generateKeyPair();
      final form = WireGuardPeerForm(
        publicKey: pair.publicKey,
        privateKey: client.keepPrivateKey ? pair.privateKey : null,
        presharedKey: client.presharedKey,
        description: client.description,
        allowedIps: client.allowedIps,
        routeAllowedIps: client.routeAllowedIps,
        persistentKeepalive: client.keepalive,
      );
      // Validate before staging anything so an invalid plan never reaches
      // the router (and never leaks a generated key).
      final tunnels = await ref.read(wireguardTunnelsProvider.future);
      final validation = WireGuardPlanner.validatePeer(
        form,
        config: WireGuardConfig(tunnels: tunnels),
        interfaceSection: raw.section,
      );
      if (!validation.isValid) {
        return const WireGuardMutationResult(message: _invalidPlanMessage);
      }
      // Build and validate the final client config BEFORE applying, so a
      // peer is never added without a usable config when the key is kept on
      // the router (and the one-time config in memory is also valid when the
      // key is not kept). A missing/unknown server key fails here rather
      // than after commit.
      final serverPublicKey = raw.effectivePublicKey?.trim() ?? '';
      if (!isValidWireGuardKey(serverPublicKey)) {
        return const WireGuardMutationResult(
          message:
              'The server public key is not available; cannot build a client '
              'configuration.',
        );
      }
      final addresses = plan.clientAddresses.isNotEmpty
          ? plan.clientAddresses
          : WireGuardClientConfig.clientAddressesFromAllowedIps(
              client.allowedIps,
            );
      final options = WireGuardClientConfigOptions(
        serverPublicKey: serverPublicKey,
        endpointHost: endpointHost,
        endpointPort: endpointPort,
        clientPrivateKey: pair.privateKey,
        clientPublicKey: pair.publicKey,
        clientAddresses: addresses,
        clientAllowedIps: plan.clientAllowedIps,
        dns: dnsEntries,
        clientKeepalive: plan.clientKeepalive,
        presharedKey: client.presharedKey,
        listenPort: plan.clientListenPort,
      );
      final configErrors = WireGuardClientConfig.validate(options);
      if (configErrors.isNotEmpty) {
        return WireGuardMutationResult(
          message:
              'The client configuration is not valid: '
              '${redactWireGuardSecrets(configErrors.join(' '))}',
        );
      }
      final clientConfig = WireGuardClientConfig.build(options);
      final ops = WireGuardPlanner.planCreatePeer(
        interfaceSection: raw.section!,
        form: form,
        keepPrivateKey: client.keepPrivateKey,
      );
      final interfaceName = _interfaceName(raw);
      final outcome = await _mutations.apply(
        ops,
        affectedInterfaces: [interfaceName],
        expectations: _expectationsFor(
          interfaceName,
          WireGuardActivationExpectation(
            expectedPeers: {pair.publicKey},
            allowedIpsByPeer: {pair.publicKey: client.allowedIps},
          ),
        ),
        context: context?.mounted == true ? context : null,
        onPhase: onPhase,
      );
      final result = _fromOutcome(outcome);
      // The new peer section is an anonymous add: resolve its section name
      // after the apply so the config/QR screen can read the stored key.
      String? peerSection;
      if (outcome.saved) {
        try {
          final list = await ref.read(wireguardTunnelsProvider.future);
          for (final t in list) {
            if (t.name != tunnel.name) continue;
            for (final p in t.peers) {
              if (p.publicKey == pair.publicKey && p.section != null) {
                peerSection = p.section;
                break;
              }
            }
            break;
          }
        } catch (_) {
          // Section lookup is best-effort; the screen also matches on the
          // handed-over peer public key.
        }
      }
      return WireGuardMutationResult(
        outcome: result.outcome,
        activated: result.activated,
        activationError: result.activationError,
        activationUnverified: result.activationUnverified,
        message: result.message,
        // One-time config/QR is returned after confirmed + verified
        // activation whether or not the private key was kept in UCI (the
        // key pair is in memory); it is never persisted when keepPrivateKey
        // is off.
        clientConfig: outcome.verified ? clientConfig : null,
        peerSection: peerSection,
        peerPublicKey: outcome.saved ? pair.publicKey : null,
      );
    } catch (e) {
      return WireGuardMutationResult(message: _message(e));
    }
  }

  Future<WireGuardMutationResult> updatePeer(
    WireGuardTunnelView tunnel,
    WireGuardPeerView peer,
    WireGuardPeerEdit edit, {
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    BuildContext? context,
  }) async {
    final raw = await _rawTunnel(tunnel);
    if (raw == null || raw.section == null) return _notConfigured;
    WireGuardPeerStatus? existing;
    for (final p in raw.peers) {
      if (p.publicKey == peer.publicKey && p.section == peer.section) {
        existing = p;
        break;
      }
    }
    if (existing == null || existing.section == null) {
      return const WireGuardMutationResult(
        message: 'This peer has no configuration section to edit.',
      );
    }
    try {
      var form = WireGuardPeerForm.fromPeer(existing);
      // The edited peer's own section must never collide with itself, so the
      // existing form is the base; validation below checks duplicates and
      // AllowedIPs collisions against the other peers on the interface.
      if (edit.publicKey != null) {
        form = form.copyWith(publicKey: edit.publicKey!);
      }
      if (edit.description != null) {
        form = form.copyWith(
          description: edit.description!.trim().isEmpty
              ? null
              : edit.description!.trim(),
        );
      }
      if (edit.clearPresharedKey) {
        form = form.copyWith(presharedKey: null);
      } else if (edit.presharedKeyUpdated || edit.presharedKey != null) {
        final psk = edit.presharedKey?.trim();
        form = form.copyWith(
          presharedKey: (psk == null || psk.isEmpty) ? null : psk,
        );
      }
      if (edit.allowedIps != null) {
        form = form.copyWith(allowedIps: edit.allowedIps);
      }
      if (edit.routeAllowedIps != null) {
        form = form.copyWith(routeAllowedIps: edit.routeAllowedIps);
      }
      if (edit.disabled != null) form = form.copyWith(disabled: edit.disabled);
      // Endpoint clearing: host+port are cleared together when both are
      // empty (clearEndpoint) or when host is empty and no port is supplied;
      // a port without a host or a host without a port is rejected by
      // validatePeer.
      final hostWasProvided = edit.endpointHost != null;
      final hostEmpty =
          edit.clearEndpoint ||
          (hostWasProvided && edit.endpointHost!.trim().isEmpty);
      if (hostWasProvided || edit.clearEndpoint) {
        form = form.copyWith(
          endpointHost: hostEmpty ? null : edit.endpointHost!.trim(),
          endpointPort: hostEmpty && edit.endpointPort == null
              ? null
              : form.endpointPort,
        );
      }
      if (edit.endpointPort != null) {
        if (edit.endpointPort! <= 0) {
          form = form.copyWith(endpointPort: null);
        } else {
          // Port without a host is an error (keep it for validatePeer).
          form = form.copyWith(endpointPort: edit.endpointPort);
        }
      } else if (hostEmpty) {
        form = form.copyWith(endpointPort: null);
      }
      if (edit.keepalive != null) {
        form = form.copyWith(persistentKeepalive: edit.keepalive);
      } else if (edit.clearKeepalive) {
        form = form.copyWith(persistentKeepalive: null);
      }
      // Key operations are mutually exclusive: replaceKeys,
      // removeStoredPrivateKey, or an entered private key.
      final hasEnteredKey =
          edit.privateKey != null && edit.privateKey!.trim().isNotEmpty;
      final keyOpCount = [
        edit.replaceKeys,
        edit.removeStoredPrivateKey,
        hasEnteredKey,
      ].where((e) => e).length;
      if (keyOpCount > 1) {
        return const WireGuardMutationResult(
          message:
              'Choose only one key operation: replace keys, remove the '
              'stored key, or enter a private key.',
        );
      }
      if (edit.removeStoredPrivateKey) {
        form = form.copyWith(privateKey: null, removeStoredPrivateKey: true);
      }
      if (edit.replaceKeys) {
        final pair = await _generateKeyPair();
        form = form.copyWith(
          publicKey: pair.publicKey,
          privateKey: pair.privateKey,
          replaceKeys: true,
        );
      } else if (hasEnteredKey) {
        final priv = edit.privateKey!.trim();
        final derived = await _derivePublicKey(priv);
        if (derived == null) {
          return const WireGuardMutationResult(
            message: 'The private key could not be validated.',
          );
        }
        form = form.copyWith(privateKey: priv);
        // If the entered key doesn't pair with the existing public key, the
        // public key must follow the private key to keep a valid peer.
        if (derived != form.publicKey && edit.publicKey == null) {
          form = form.copyWith(publicKey: derived);
        }
      }
      final tunnels = await ref.read(wireguardTunnelsProvider.future);
      final validation = WireGuardPlanner.validatePeer(
        form,
        existing: existing,
        config: WireGuardConfig(tunnels: tunnels),
        interfaceSection: raw.section,
      );
      if (!validation.isValid) {
        return const WireGuardMutationResult(message: _invalidPlanMessage);
      }
      final ops = WireGuardPlanner.planUpdatePeer(
        existing: existing,
        form: form,
      );
      if (ops.isEmpty) {
        return const WireGuardMutationResult(
          outcome: ApplyOutcome(
            phase: ApplyPhase.confirmed,
            applied: UciChangeSet.empty(),
          ),
          activated: true,
        );
      }
      final interfaceName = _interfaceName(raw);
      final removedPeers = <String>{
        if (existing.publicKey.isNotEmpty &&
            existing.publicKey != form.publicKey)
          existing.publicKey,
      };
      final outcome = await _mutations.apply(
        ops,
        affectedInterfaces: [interfaceName],
        expectations: _expectationsFor(
          interfaceName,
          WireGuardActivationExpectation(
            expectedPeers: {form.publicKey},
            removedPeers: removedPeers,
            allowedIpsByPeer: {form.publicKey: form.allowedIps},
            listenPort: raw.listenPort,
          ),
        ),
        context: context?.mounted == true ? context : null,
        onPhase: onPhase,
      );
      return _fromOutcome(outcome);
    } catch (e) {
      return WireGuardMutationResult(message: _message(e));
    }
  }

  Future<WireGuardMutationResult> deletePeer(
    WireGuardTunnelView tunnel,
    WireGuardPeerView peer, {
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    BuildContext? context,
  }) async {
    final raw = await _rawTunnel(tunnel);
    if (raw == null) return _notConfigured;
    WireGuardPeerStatus? existing;
    for (final p in raw.peers) {
      if (p.section != null &&
          p.section == peer.section &&
          p.publicKey == peer.publicKey) {
        existing = p;
        break;
      }
    }
    if (existing == null) {
      return const WireGuardMutationResult(
        message: 'This peer has no configuration section to remove.',
      );
    }
    try {
      final ops = WireGuardPlanner.planDeletePeer(existing);
      final interfaceName = _interfaceName(raw);
      final outcome = await _mutations.apply(
        ops,
        affectedInterfaces: [interfaceName],
        expectations: _expectationsFor(
          interfaceName,
          WireGuardActivationExpectation(
            removedPeers: {existing.publicKey},
            listenPort: raw.listenPort,
          ),
        ),
        context: context?.mounted == true ? context : null,
        onPhase: onPhase,
      );
      return _fromOutcome(outcome);
    } catch (e) {
      return WireGuardMutationResult(message: _message(e));
    }
  }

  Future<WireGuardMutationResult> updateTunnel(
    WireGuardTunnelView tunnel,
    WireGuardTunnelEdit edit, {
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    BuildContext? context,
  }) async {
    final raw = await _rawTunnel(tunnel);
    if (raw == null || raw.section == null) return _notConfigured;
    try {
      final existingForm = WireGuardTunnelForm.fromTunnel(raw);
      final form = WireGuardTunnelForm(
        name: existingForm.name,
        description: edit.description ?? existingForm.description,
        listenPort: edit.listenPort ?? existingForm.listenPort,
        addresses: edit.addresses ?? existingForm.addresses,
        mtu: edit.clearMtu ? null : (edit.mtu ?? existingForm.mtu),
        fwmark: edit.clearFwmark ? null : (edit.fwmark ?? existingForm.fwmark),
        disabled: edit.disabled ?? existingForm.disabled,
      );
      // A rename is rejected by validateTunnel; the interface name cannot be
      // changed in place. Make the check explicit in case a caller passes a
      // form whose name differs.
      if (form.name.trim() != raw.name.trim()) {
        return const WireGuardMutationResult(
          message:
              'The interface name cannot be changed by an edit. Delete and '
              'recreate the tunnel instead.',
        );
      }
      final tunnels = await ref.read(wireguardTunnelsProvider.future);
      final validation = WireGuardPlanner.validateTunnel(
        form,
        config: WireGuardConfig(tunnels: tunnels),
        existing: raw,
      );
      if (!validation.isValid) {
        return const WireGuardMutationResult(message: _invalidPlanMessage);
      }
      final ops = WireGuardPlanner.planUpdateTunnel(existing: raw, form: form);
      if (ops.isEmpty) {
        return const WireGuardMutationResult(
          outcome: ApplyOutcome(
            phase: ApplyPhase.confirmed,
            applied: UciChangeSet.empty(),
          ),
          activated: true,
        );
      }
      final interfaceName = _interfaceName(raw);
      final expectedPeers = <String>{
        for (final p in raw.peers)
          if (!p.disabled && p.publicKey.isNotEmpty) p.publicKey,
      };
      final outcome = await _mutations.apply(
        ops,
        affectedInterfaces: [interfaceName],
        expectations: _expectationsFor(
          interfaceName,
          WireGuardActivationExpectation(
            shouldBeActive: !form.disabled,
            expectedPeers: form.disabled ? null : expectedPeers,
            listenPort: form.disabled ? null : form.listenPort,
          ),
        ),
        context: context?.mounted == true ? context : null,
        onPhase: onPhase,
      );
      return _fromOutcome(outcome);
    } catch (e) {
      return WireGuardMutationResult(message: _message(e));
    }
  }

  Future<WireGuardMutationResult> regenerateServerKeys(
    WireGuardTunnelView tunnel, {
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    BuildContext? context,
  }) async {
    final raw = await _rawTunnel(tunnel);
    if (raw == null || raw.section == null) return _notConfigured;
    try {
      final pair = await _generateKeyPair();
      // Verify the derived public key matches the private key before writing.
      final pairCheck = await WireGuardPlanner.validateServerKeyPairDerived(
        privateKey: pair.privateKey,
        publicKey: pair.publicKey,
        keyService: _keyService,
      );
      if (!pairCheck.isValid) {
        return WireGuardMutationResult(message: pairCheck.errors.join(' '));
      }
      final ops = WireGuardPlanner.planRegenerateServerKey(
        existing: raw,
        privateKey: pair.privateKey,
        publicKey: pair.publicKey,
      );
      if (ops.isEmpty) {
        return const WireGuardMutationResult(
          outcome: ApplyOutcome(
            phase: ApplyPhase.confirmed,
            applied: UciChangeSet.empty(),
          ),
          activated: true,
        );
      }
      final interfaceName = _interfaceName(raw);
      final outcome = await _mutations.apply(
        ops,
        affectedInterfaces: [interfaceName],
        expectations: _expectationsFor(
          interfaceName,
          WireGuardActivationExpectation(
            shouldBeActive: !raw.disabled,
            expectedPeers: raw.disabled
                ? null
                : {
                    for (final p in raw.peers)
                      if (!p.disabled && p.publicKey.isNotEmpty) p.publicKey,
                  },
            listenPort: raw.disabled ? null : raw.listenPort,
          ),
        ),
        context: context?.mounted == true ? context : null,
        onPhase: onPhase,
      );
      return _fromOutcome(outcome);
    } catch (e) {
      return WireGuardMutationResult(message: _message(e));
    }
  }

  Future<WireGuardMutationResult> removeStoredClientKey(
    WireGuardTunnelView tunnel,
    WireGuardPeerView peer, {
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    BuildContext? context,
  }) async {
    final raw = await _rawTunnel(tunnel);
    if (raw == null) return _notConfigured;
    WireGuardPeerStatus? existing;
    for (final p in raw.peers) {
      if (p.section == peer.section && p.publicKey == peer.publicKey) {
        existing = p;
        break;
      }
    }
    if (existing == null) {
      return const WireGuardMutationResult(
        message: 'This peer has no configuration section.',
      );
    }
    try {
      final ops = WireGuardPlanner.planRemoveStoredPeerKey(existing);
      if (ops.isEmpty) {
        return const WireGuardMutationResult(
          outcome: ApplyOutcome(
            phase: ApplyPhase.confirmed,
            applied: UciChangeSet.empty(),
          ),
          activated: true,
        );
      }
      final outcome = await _mutations.apply(
        ops,
        affectedInterfaces: [_interfaceName(raw)],
        context: context?.mounted == true ? context : null,
        onPhase: onPhase,
      );
      return _fromOutcome(outcome);
    } catch (e) {
      return WireGuardMutationResult(message: _message(e));
    }
  }

  /// Validates a wg-quick [config]'s PrivateKey/PublicKey pairing against the
  /// expected client [peerPublicKey]. Returns true only when the config
  /// carries a canonical private key that derives [peerPublicKey] and, when
  /// a client PublicKey line exists, it is a valid key. A null/invalid
  /// [peerPublicKey] fails closed. Does not expose the key.
  Future<bool> configKeyPairValid(
    String config, {
    required String? peerPublicKey,
  }) async {
    String? privateKey;
    String? publicKey;
    var inInterface = false;
    var inPeer = false;
    for (final raw in config.split('\n')) {
      final line = raw.trim();
      if (line.startsWith('[') && line.endsWith(']')) {
        final section = line.substring(1, line.length - 1).trim();
        inInterface = section == 'Interface';
        inPeer = section == 'Peer';
        continue;
      }
      final eq = line.indexOf('=');
      if (eq <= 0) continue;
      final key = line.substring(0, eq).trim();
      final value = line.substring(eq + 1).trim();
      if (value.isEmpty) continue;
      if (inInterface && key.toLowerCase() == 'privatekey') {
        privateKey = value;
      } else if (inPeer && key.toLowerCase() == 'publickey') {
        publicKey = value;
      }
    }
    if (privateKey == null || !isValidWireGuardKey(privateKey)) return false;
    final expected = peerPublicKey?.trim();
    if (expected == null || !isValidWireGuardKey(expected)) return false;
    // The [Peer] PublicKey in a client config is the server key, not the
    // client's, so it is only checked for syntax; the client private key must
    // derive the peer's public key handed over by the caller.
    final derived = await _derivePublicKey(privateKey);
    if (derived == null || derived != expected) return false;
    if (publicKey != null && !isValidWireGuardKey(publicKey)) return false;
    return true;
  }

  /// Explicit export: returns the client's stored (or override) private key
  /// and PSK to build the config/QR. Does not write to the router. The
  /// private key is always verified to derive the peer's public key, whether
  /// it came from UCI or an override — a mismatched stored key returns null
  /// rather than producing a config no peer accepts.
  Future<WireGuardClientExport?> exportClient(
    WireGuardTunnelView tunnel,
    WireGuardPeerView peer, {
    String? privateKeyOverride,
  }) async {
    final raw = await _rawTunnel(tunnel);
    if (raw == null) return null;
    WireGuardPeerStatus? existing;
    for (final p in raw.peers) {
      if (p.section == peer.section && p.publicKey == peer.publicKey) {
        existing = p;
        break;
      }
    }
    final stored = existing?.privateKey?.trim();
    final override = privateKeyOverride?.trim();
    final privateKey = (override != null && override.isNotEmpty)
        ? override
        : stored;
    if (privateKey == null || privateKey.isEmpty) return null;
    if (!isValidWireGuardKey(privateKey)) return null;
    final publicKey = existing?.publicKey ?? peer.publicKey;
    if (publicKey.isEmpty || !isValidWireGuardKey(publicKey)) return null;
    // The private key (stored or override) must derive the peer public key;
    // otherwise the config would be rejected by the server.
    final derived = await _derivePublicKey(privateKey);
    if (derived == null || derived != publicKey) return null;
    return WireGuardClientExport(
      privateKey: privateKey,
      publicKey: publicKey,
      presharedKey: existing?.presharedKey,
      peerAddresses: WireGuardClientConfig.clientAddressesFromAllowedIps(
        existing?.allowedIps ?? peer.allowedIps,
      ),
      // The stored peer endpoint is the roaming client's observed address,
      // never the router's public endpoint to dial.
      endpointHost: null,
      endpointPort: null,
      serverListenPort: raw.listenPort ?? raw.live?.listenPort,
    );
  }

  /// Re-checks the apply state and retries activation after a saved-but-
  /// inactive result.
  Future<WireGuardMutationResult> retryActivation(
    WireGuardTunnelView tunnel, {
    BuildContext? context,
  }) async {
    final raw = await _rawTunnel(tunnel);
    if (raw == null) return _notConfigured;
    try {
      final interfaceName = _interfaceName(raw);
      final expectation = WireGuardActivationExpectation(
        shouldBeActive: !raw.disabled,
        expectedPeers: raw.disabled
            ? null
            : {
                for (final p in raw.peers)
                  if (!p.disabled && p.publicKey.isNotEmpty) p.publicKey,
              },
        allowedIpsByPeer: {
          for (final p in raw.peers)
            if (!p.disabled && p.publicKey.isNotEmpty)
              p.publicKey: p.allowedIps,
        },
        listenPort: raw.disabled ? null : raw.listenPort,
      );
      final result = await _mutations.retryActivation([
        interfaceName,
      ], expectations: _expectationsFor(interfaceName, expectation));
      final succeeded = result?.succeeded ?? false;
      final verified = result?.verifiedReady ?? false;
      final failures = result?.failures ?? const [];
      final unverified = succeeded && !verified;
      return WireGuardMutationResult(
        outcome: const ApplyOutcome(
          phase: ApplyPhase.confirmed,
          applied: UciChangeSet.empty(),
        ),
        activated: succeeded,
        activationUnverified: unverified,
        activationError: !succeeded
            ? (failures.isEmpty
                  ? 'WireGuard interface did not activate'
                  : (failures.first.error ??
                        'WireGuard interface did not activate'))
            : null,
      );
    } catch (e) {
      return WireGuardMutationResult(
        outcome: const ApplyOutcome(
          phase: ApplyPhase.confirmed,
          applied: UciChangeSet.empty(),
        ),
        activated: false,
        activationError: WireGuardActivation.safeActivationError(e),
      );
    }
  }

  /// Generates a fresh server key pair locally via the backend key service.
  /// The private key never leaves the form; only the public key is displayed.
  Future<WireGuardKeyPair> generateServerKeyPair() => _generateKeyPair();

  /// Reads the full firewall state (zones, ownership markers) fresh. Null
  /// when the firewall config could not be read; delete refuses rather than
  /// proceeding without ownership/cleanup information.
  Future<FirewallState?> _firewallState() async {
    try {
      return await ref.read(firewallProvider.future);
    } catch (_) {
      return null;
    }
  }

  Future<Set<String>> _takenFirewallZones(
    Set<String> fallbackSectionNames,
  ) async {
    List<FirewallZone> zones;
    Set<String> sectionNames;
    try {
      final state = await ref.read(firewallProvider.future);
      zones = state.zones;
      sectionNames = state.sectionNames;
    } catch (_) {
      zones = const [];
      sectionNames = fallbackSectionNames;
    }
    final session = _session;
    final changes = ref.read(uciChangesetServiceProvider);
    UciChangeSet? pending;
    if (session != null && changes != null) {
      try {
        pending = await changes.pending(session, config: 'firewall');
      } catch (_) {
        pending = null;
      }
    }
    return WireGuardPlanner.takenFirewallZoneNames(
      sectionNames,
      zones,
      pending,
    );
  }

  Future<Set<String>> _takenNetworkSections(WireGuardConfig config) async {
    Set<String> names;
    try {
      names = await ref.read(wireGuardNetworkSectionsProvider.future);
    } catch (_) {
      names = const {};
    }
    final session = _session;
    final changes = ref.read(uciChangesetServiceProvider);
    UciChangeSet? pending;
    if (session != null && changes != null) {
      try {
        pending = await changes.pending(session, config: 'network');
      } catch (_) {
        pending = null;
      }
    }
    final taken = WireGuardPlanner.takenNetworkSections(names, pending);
    for (final tunnel in config.tunnels) {
      if (tunnel.section != null) taken.add(tunnel.section!);
      if (tunnel.name.trim().isNotEmpty) taken.add(tunnel.name.trim());
    }
    return taken;
  }

  /// Creates a WireGuard tunnel (network interface plus the selected firewall
  /// zone operations) and activates it after a confirmed apply.
  ///
  /// Delegates to the backend [WireGuardMutations.createTunnel], which reads
  /// the network/firewall config, plans the cross-config batch, applies it
  /// through `applyUciOperations` and activates the new interface.
  Future<WireGuardMutationResult> createTunnel(
    WireGuardCreateTunnelRequest request, {
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    BuildContext? context,
  }) async {
    try {
      // The backend create flow reads the network/firewall configs itself and
      // merges pending adds into its collision sets, so it works with a live
      // session even when the screen was opened without preloading the
      // create-context providers. The tunnel list is only needed for
      // validation and the firewall section names are passed as a hint.
      final existing = <WireGuardTunnel>[];
      try {
        existing.addAll(await ref.read(wireguardTunnelsProvider.future));
      } catch (_) {
        // Best effort; validation still rejects invalid forms.
      }
      final config = WireGuardConfig(tunnels: existing);
      final takenNetwork = await _takenNetworkSections(config);
      final takenFirewall = await _takenFirewallZones(const {});
      final form = WireGuardTunnelForm(
        name: request.name.trim(),
        description: request.description,
        listenPort: request.listenPort,
        addresses: request.addresses,
        mtu: request.mtu,
        privateKey: request.privateKey,
      );
      // The submitted public key must derive from the private key: the UI
      // showed it to the user, so a mismatch must be rejected before staging.
      final pairCheck = await WireGuardPlanner.validateServerKeyPairDerived(
        privateKey: request.privateKey,
        publicKey: request.publicKey,
        keyService: _keyService,
      );
      if (!pairCheck.isValid) {
        return WireGuardMutationResult(
          message:
              'WireGuard server key validation failed: '
              '${pairCheck.errors.join(' ')}',
        );
      }
      // Validate before staging anything so an invalid form never reaches
      // the router (and never leaks a generated key).
      final validation = WireGuardPlanner.validateCreateTunnel(
        form,
        config: config,
        takenSections: takenNetwork,
      );
      if (!validation.isValid) {
        return WireGuardMutationResult(
          message:
              'WireGuard create validation failed: '
              '${validation.errors.join(' ')}',
        );
      }
      // The backend re-reads network and firewall configs under its own
      // planning step (fresh section names) before staging; the adapter's
      // snapshot here is a validation hint only, never authoritative.
      final outcome = await _mutations.createTunnel(
        form: form,
        zone: request.zone,
        takenFirewallSections: takenFirewall,
        context: context?.mounted == true ? context : null,
        onPhase: onPhase,
      );
      return _fromOutcome(outcome);
    } catch (e) {
      return WireGuardMutationResult(message: _message(e));
    }
  }

  /// Deletes a configured tunnel: its interface, every peer section and its
  /// firewall zone membership (an app-owned zone that contains only this
  /// tunnel is removed; user zones and rules are never deleted). After a
  /// confirmed apply the removed interface is verified absent (live read
  /// failure/still-live leaves the result unverified/failed so the UI can
  /// show saved-but-inactive and retry).
  Future<WireGuardMutationResult> deleteTunnel(
    WireGuardTunnelView tunnel, {
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    BuildContext? context,
  }) async {
    final raw = await _rawTunnel(tunnel);
    if (raw == null || raw.section == null) return _notConfigured;
    try {
      // Read the firewall zones fresh: an inaccessible firewall config must
      // fail deletion rather than silently skipping owned-zone/membership
      // cleanup. A read failure is distinct from "no zones" (null vs []) and
      // stops deletion before the backend is called: passing an empty list
      // would look like a router with no zones and bypass the backend's
      // readFailed refusal.
      final firewallState = await _firewallState();
      if (firewallState == null) {
        return const WireGuardMutationResult(
          message:
              'Could not read the router firewall configuration; refusing to '
              'delete a tunnel without cleaning up its firewall zone.',
        );
      }
      final outcome = await _mutations.deleteTunnel(
        tunnel: raw,
        zones: firewallState.zones,
        ownedMarkerSections: firewallState.ownedMarkerSections,
        legacyInlineMarkerZones: firewallState.legacyInlineMarkerZones,
        context: context?.mounted == true ? context : null,
        onPhase: onPhase,
      );
      return _fromOutcome(outcome);
    } catch (e) {
      return WireGuardMutationResult(message: _message(e));
    }
  }

  /// Enables or disables an existing tunnel (`disabled` in UCI) and reloads
  /// the interface after a confirmed apply.
  Future<WireGuardMutationResult> setTunnelEnabled(
    WireGuardTunnelView tunnel,
    bool enabled, {
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    BuildContext? context,
  }) async {
    final raw = await _rawTunnel(tunnel);
    if (raw == null || raw.section == null) return _notConfigured;
    try {
      if (raw.disabled == !enabled) {
        return WireGuardMutationResult(
          outcome: ApplyOutcome(
            phase: ApplyPhase.confirmed,
            applied: UciChangeSet.empty(),
          ),
          activated: true,
        );
      }
      final ops = WireGuardPlanner.planSetTunnelEnabled(
        tunnel: raw,
        enabled: enabled,
      );
      final interfaceName = _interfaceName(raw);
      final outcome = await _mutations.apply(
        ops,
        affectedInterfaces: [interfaceName],
        expectations: _expectationsFor(
          interfaceName,
          WireGuardActivationExpectation(
            shouldBeActive: enabled,
            expectedPeers: enabled
                ? {
                    for (final p in raw.peers)
                      if (!p.disabled && p.publicKey.isNotEmpty) p.publicKey,
                  }
                : null,
            listenPort: enabled ? raw.listenPort : null,
          ),
        ),
        context: context?.mounted == true ? context : null,
        onPhase: onPhase,
      );
      return _fromOutcome(outcome);
    } catch (e) {
      return WireGuardMutationResult(message: _message(e));
    }
  }

  /// Best-effort endpoint hints (ddns, system hostname, WAN/WAN6/LAN).
  Future<List<({String source, String host})>> endpointHints({
    required WireGuardTunnelView tunnel,
  }) async {
    final session = _session;
    final api = _api;
    if (session == null || api == null) return const [];
    Future<Map<String, dynamic>?> safeRead(String config) async {
      try {
        return await uciConfigValues(api, session, config);
      } catch (_) {
        return null;
      }
    }

    Future<Object?> safeDump() async {
      try {
        final raw = await api.call(
          session.ipAddress,
          session.sysauth,
          session.useHttps,
          object: 'network.interface',
          method: 'dump',
          params: const {},
        );
        if (raw is List && raw.length > 1 && raw[0] == 0) {
          final body = raw[1];
          if (body is Map && body['interface'] is List) {
            return [
              for (final row in body['interface'] as List)
                if (row is Map) Map<String, dynamic>.from(row),
            ];
          }
        }
      } catch (_) {
        // Live interface dump is best-effort (restricted accounts may deny
        // it); config hints still work.
      }
      return null;
    }

    final ddns = await safeRead('ddns');
    final system = await safeRead('system');
    final network = await safeRead('network');
    final dump = await safeDump();
    final hints = WireGuardEndpointHints.fromConfigs(
      ddnsValues: ddns,
      systemValues: system,
      networkValues: network,
      interfaceDump: dump,
    );
    final out = <({String source, String host})>[];
    for (final h in hints.ddnsHostnames) {
      out.add((source: 'ddns', host: h));
    }
    if (hints.systemHostname != null) {
      out.add((source: 'hostname', host: hints.systemHostname!));
    }
    if (hints.wanIpv4 != null) out.add((source: 'wan', host: hints.wanIpv4!));
    for (final v in hints.wanIpv6) {
      out.add((source: 'wan6', host: v));
    }
    // `all` also carries the LAN IPv4 (used as the DNS default); it is not a
    // public endpoint hint.
    for (final h in hints.all) {
      if (h == hints.lanIpv4) continue;
      if (!out.any((e) => e.host == h)) {
        out.add((source: 'hostname', host: h));
      }
    }
    return out;
  }
}

/// Persisted "saved but not active" state per tunnel name.
///
/// A confirmed apply whose activation failed stays visible when the user
/// leaves the detail screen or backgrounds the app: the detail screen shows
/// the retry banner and the list marks the tunnel with a retry affordance.
/// Kept in memory for the app session (the backend outcome is not stored on
/// disk).
class WireGuardInactiveNotifier extends Notifier<Map<String, Object>> {
  @override
  Map<String, Object> build() => <String, Object>{};

  void mark(String tunnelName, Object error) {
    state = {...state, tunnelName: error};
  }

  /// Marks a tunnel whose activation could not be verified (the config is
  /// saved; a later live read may confirm). Stored separately from failures
  /// so the list/banner can say "unverified" instead of "not active".
  final Set<String> _unverified = <String>{};

  bool isUnverified(String tunnelName) => _unverified.contains(tunnelName);

  void markUnverified(String tunnelName, Object error) {
    _unverified.add(tunnelName);
    state = {...state, tunnelName: error};
  }

  void clearUnverified(String tunnelName) {
    _unverified.remove(tunnelName);
  }

  void clear(String tunnelName) {
    _unverified.remove(tunnelName);
    if (!state.containsKey(tunnelName)) return;
    final next = Map<String, Object>.of(state)..remove(tunnelName);
    state = next;
  }
}

final wireGuardInactiveProvider =
    NotifierProvider<WireGuardInactiveNotifier, Map<String, Object>>(
      WireGuardInactiveNotifier.new,
    );

/// Mutation provider: overridden in tests with a fake.
final wireGuardMutationsProvider = Provider<WireGuardUiMutations>(
  WireGuardUiMutations.new,
);

// ---------------------------------------------------------------------------
// Backend mapping
// ---------------------------------------------------------------------------

WireGuardTunnelView _toView(WireGuardTunnel tunnel) {
  final live = tunnel.live;
  final liveAvailable = live != null;
  return WireGuardTunnelView(
    name: tunnel.name,
    section: tunnel.section,
    description: tunnel.description,
    addresses: tunnel.addresses,
    listenPort: tunnel.effectiveListenPort,
    publicKey: tunnel.effectivePublicKey,
    privateKeySet:
        tunnel.privateKey != null && tunnel.privateKey!.trim().isNotEmpty,
    disabled: tunnel.disabled,
    // With live data, the kernel reporting the interface means it is up.
    // Without it, a successful live read that omitted the interface means it
    // is down; a failed live read leaves the status unknown.
    up: liveAvailable,
    statusKnown: liveAvailable || !tunnel.liveUnavailable,
    liveStatusAvailable: liveAvailable,
    liveStatusUnavailable: tunnel.liveUnavailable,
    fwmark: live?.fwmark ?? tunnel.fwmark,
    mtu: tunnel.mtu,
    peers: [for (final p in tunnel.peers) _peerToView(p)],
  );
}

WireGuardPeerView _peerToView(WireGuardPeerStatus peer) {
  final handshakeEpoch = peer.lastHandshake;
  final DateTime? handshake = handshakeEpoch != null && handshakeEpoch > 0
      ? DateTime.fromMillisecondsSinceEpoch(handshakeEpoch * 1000)
      : null;
  return WireGuardPeerView(
    publicKey: peer.publicKey,
    section: peer.section,
    interfaceSection: peer.interfaceSection,
    description: peer.description,
    allowedIps: peer.allowedIps,
    routeAllowedIps: peer.routeAllowedIps,
    endpoint: peer.effectiveEndpoint,
    endpointHost: peer.endpointHost,
    endpointPort: peer.endpointPort,
    lastHandshake: handshake,
    rxBytes: peer.transferRx,
    txBytes: peer.transferTx,
    persistentKeepalive: peer.effectivePersistentKeepalive,
    disabled: peer.disabled,
    connected: peer.hasHandshake,
    liveOnly: peer.origin == WireGuardPeerOrigin.liveOnly,
    hasPrivateKey:
        peer.privateKey != null && peer.privateKey!.trim().isNotEmpty,
    hasPresharedKey:
        peer.presharedKey != null && peer.presharedKey!.trim().isNotEmpty,
  );
}
