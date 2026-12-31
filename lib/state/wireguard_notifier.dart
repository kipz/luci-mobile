import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'package:luci_mobile/models/firewall_config.dart';
import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/services/firewall_planner.dart';
import 'package:luci_mobile/services/interfaces/api_service_interface.dart';
import 'package:luci_mobile/services/uci_changeset_service.dart';
import 'package:luci_mobile/services/wireguard_activation.dart';
import 'package:luci_mobile/services/wireguard_keys.dart';
import 'package:luci_mobile/services/wireguard_planner.dart';
import 'package:luci_mobile/state/router_session.dart';
import 'package:luci_mobile/state/app_state_provider.dart';
import 'package:luci_mobile/state/feature_providers.dart';
import 'package:luci_mobile/state/firewall_notifier.dart';
import 'package:luci_mobile/state/uci_mutation.dart';
import 'package:luci_mobile/utils/logger.dart';
import 'package:luci_mobile/utils/uci_values.dart';

/// WireGuard read providers.
///
/// Three layers, each separately observable so a screen can degrade one
/// without blanking the others:
///
/// - [wireguardConfigProvider] reads `uci.get network` and parses the
///   configured tunnels and peers. This is the authority for *what exists*
///   (including disabled peers and zero-peer tunnels). Its errors are the
///   screen's error state when the config cannot be read.
/// - [wireguardLiveProvider] reads `luci.wireguard.getWgInstances` through the
///   typed API and returns the live instances. A failure here is kept as part
///   of the value ([WireGuardLiveStatus.error] / [unavailable]) so the config
///   still renders — a missing module or denied read must not hide the
///   configured tunnels.
/// - [wireguardTunnelsProvider] combines the two into [WireGuardTunnel]s with
///   live status merged when available.
///
/// All three watch [sessionProvider] and [apiServiceProvider], so a router
/// switch, re-login or reviewer-mode toggle rebuilds them. `retry` is disabled
/// because Riverpod's exponential retry would turn an unreachable router into
/// a stream of probes.

/// Result of the live-status read. Never throws: failures are carried so the
/// UI can distinguish "couldn't read live status" from "no interfaces up".
@immutable
class WireGuardLiveStatus {
  const WireGuardLiveStatus({
    this.instances = const {},
    this.unavailable = false,
    this.error,
    this.interfaceUp,
  });

  /// Live instances keyed by interface name. Empty when the read failed or
  /// there are no active interfaces.
  final Map<String, WireGuardLiveInstance> instances;

  /// The live read failed (missing module, denied, transport). When false the
  /// read succeeded and [instances] is authoritative (possibly empty).
  final bool unavailable;

  /// The failure that made [unavailable] true, for diagnostics/screens.
  final Object? error;

  /// Administrative link state from `network.interface dump`, keyed by
  /// interface name and kernel device. Null when the dump could not be read;
  /// a successful dump that omits an entry also leaves it unknown.
  final Map<String, bool>? interfaceUp;

  static const WireGuardLiveStatus empty = WireGuardLiveStatus();
}

/// Configured WireGuard tunnels parsed from `uci.get network`.
///
/// Errors propagate as an [AsyncError] so the screen can show the router's
/// error without mistaking it for "no tunnels".
final wireguardConfigProvider = FutureProvider<WireGuardConfig>((ref) async {
  final session = ref.watch(sessionProvider);
  final api = ref.watch(apiServiceProvider);
  if (session == null || api == null) return WireGuardConfig.empty;

  final values = await uciConfigValues(api, session, 'network');
  return WireGuardConfig.parse(values);
}, retry: (_, _) => null);

/// Live WireGuard status from `luci.wireguard.getWgInstances`.
///
/// Errors are caught and carried in the value rather than throwing: the
/// configured tunnels remain usable without live status, and the combined
/// provider marks each tunnel `liveUnavailable`.
final wireguardLiveProvider = FutureProvider<WireGuardLiveStatus>((ref) async {
  final session = ref.watch(sessionProvider);
  final api = ref.watch(apiServiceProvider);
  if (session == null || api == null) return WireGuardLiveStatus.empty;

  try {
    final results = await Future.wait([
      api.fetchWireGuardInstances(
        ipAddress: session.ipAddress,
        sysauth: session.sysauth,
        useHttps: session.useHttps,
      ),
      _fetchInterfaceLinkState(api, session),
    ]);
    final instances = results[0] as Map<String, WireGuardLiveInstance>;
    final interfaceUp = results[1] as Map<String, bool>?;
    return WireGuardLiveStatus(instances: instances, interfaceUp: interfaceUp);
  } catch (e) {
    return WireGuardLiveStatus(unavailable: true, error: e);
  }
}, retry: (_, _) => null);

/// Best-effort `network.interface dump` link states (`interface` and
/// `device`/`l3_device` -> `up`). Null when the dump is unavailable or
/// denied; the live read still works without it.
Future<Map<String, bool>?> _fetchInterfaceLinkState(
  IApiService api,
  RouterSession session,
) async {
  try {
    final dump = await api.networkInterfaceDump(
      ipAddress: session.ipAddress,
      sysauth: session.sysauth,
      useHttps: session.useHttps,
    );
    final list = dump['interface'];
    if (list is! List) return null;
    final out = <String, bool>{};
    for (final raw in list) {
      if (raw is! Map || raw['up'] is! bool) continue;
      final up = raw['up'] as bool;
      for (final key in [raw['interface'], raw['device'], raw['l3_device']]) {
        if (key != null && key.toString().isNotEmpty) {
          out[key.toString()] = up;
        }
      }
    }
    return out;
  } catch (_) {
    return null;
  }
}

/// Configured tunnels merged with live status, ready for the list/detail
/// screens.
///
/// Waits for both sources. If the config read fails this provider throws that
/// error (the screen shows it). If the live read fails, the configured
/// tunnels are still returned with `liveUnavailable: true` — the live
/// provider carries errors in its value rather than throwing, so this never
/// rejects because of live status alone.
final wireguardTunnelsProvider = FutureProvider<List<WireGuardTunnel>>((
  ref,
) async {
  // Fetch the UCI config and live kernel state concurrently; the config read
  // and the live probe are independent network round-trips.
  final configFuture = ref.watch(wireguardConfigProvider.future);
  final liveFuture = ref.watch(wireguardLiveProvider.future);
  final config = await configFuture;
  final live = await liveFuture;
  return WireGuardConfig.merge(
    config,
    live: live.instances,
    liveUnavailable: live.unavailable,
    interfaceUp: live.interfaceUp,
  );
}, retry: (_, _) => null);

// ------------------------------------------------------------- mutations

/// The outcome of a WireGuard mutation batch: the UCI apply result plus the
/// post-apply activation result for the affected interface(s).
///
/// [applyOutcome] is null when [applyUciOperations] returned null (no API
/// service/session, or an empty operation list). [activation] is null when
/// nothing was applied (apply failed or returned null) or no activation was
/// needed; when it is present and `!activation.succeeded` the configuration
/// was saved (apply confirmed) but the interface did not reload — show
/// "saved but not active" with a retry rather than claiming the client is
/// ready.
@immutable
class WireGuardMutationOutcome {
  const WireGuardMutationOutcome({
    this.applyOutcome,
    this.activation,
    this.tunnelPlan,
    this.deletePlan,
  });

  final ApplyOutcome? applyOutcome;
  final WireGuardActivationResult? activation;

  /// The create-tunnel plan that was applied, when this outcome came from
  /// [WireGuardMutations.createTunnel]. Carries the chosen firewall zone
  /// section/name and any warnings.
  final WireGuardCreateTunnelPlan? tunnelPlan;

  /// The delete-tunnel plan that was applied, when this outcome came from
  /// [WireGuardMutations.deleteTunnel].
  final WireGuardDeleteTunnelPlan? deletePlan;

  /// True when the change was committed (confirmed or unchecked commit).
  bool get saved => applyOutcome?.phase == ApplyPhase.confirmed;

  /// True when the change was saved and every affected interface activated
  /// (including activated-but-unverified: the reload command succeeded).
  bool get active => saved && (activation?.succeeded ?? true);

  /// True when the change was saved, all affected interfaces are activated,
  /// and live state verified the expected result. An unverified activation
  /// (live read unavailable) is not ready.
  bool get verified => saved && (activation?.verifiedReady ?? true);

  /// True when the change was saved but activation failed: the config is
  /// committed and must not be rolled back; retry activation.
  bool get savedButInactive => saved && !active;

  /// True when the change was saved and activation succeeded but live state
  /// could not be read to verify it; the UI must show "saved / activation
  /// unverified" and retry activation rather than claiming ready.
  bool get savedUnverified => saved && active && !verified;

  @override
  String toString() =>
      'WireGuardMutationOutcome(apply: ${applyOutcome?.phase.name}, '
      'activation: $activation)';
}

/// Applies WireGuard UCI ops via the shared `applyUciOperations` path, then
/// reloads the affected interface(s) and invalidates the WireGuard/firewall/
/// dashboard providers once the apply is confirmed.
///
/// [affectedInterfaces] are kernel interface names (`wg0`) to reload;
/// optional [expectedPeersByInterface] maps an interface to the peer public
/// keys that should appear in live state after the reload.
///
/// [describe] labels the operation in staging/apply logs and error messages
/// (e.g. "Create WireGuard tunnel").
///
/// Note on cross-config batches: [ops] may contain both `network` and
/// `firewall` operations (as planned by
/// [WireGuardPlanner.planCreateTunnel] / [WireGuardPlanner.planDeleteTunnel]).
/// Passing them together is required: `applyUciOperations` derives its
/// ownership set from the batch, so both configs are protected from foreign
/// pending changes and cleanup.
final wireguardMutationsProvider = Provider<WireGuardMutations>(
  WireGuardMutations.new,
);

class WireGuardMutations {
  WireGuardMutations(
    this.ref, {
    this.activation,
    WireGuardKeyService? keyService,
  }) : _keyService = keyService ?? WireGuardKeyService.instance;

  final Ref ref;
  final WireGuardActivation? activation;
  final WireGuardKeyService _keyService;

  /// Stages and applies [ops], then activates [affectedInterfaces].
  Future<WireGuardMutationOutcome> apply(
    List<UciOperation> ops, {
    Iterable<String> affectedInterfaces = const [],
    Map<String, Set<String>> expectedPeersByInterface = const {},
    Map<String, WireGuardActivationExpectation> expectations = const {},
    BuildContext? context,
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    bool verifyActivation = true,
    String describe = 'WireGuard change',
    WireGuardCreateTunnelPlan? tunnelPlan,
    WireGuardDeleteTunnelPlan? deletePlan,
  }) async {
    if (ops.isEmpty) return const WireGuardMutationOutcome();
    // Capture the router/session this batch was planned against; an apply
    // that lands on a different router is refused rather than applied.
    final plannedFor = ref.read(sessionProvider);
    final outcome = await applyUciOperations(
      ref,
      ops,
      describe: describe,
      context: context,
      onPhase: onPhase,
      expectedSession: plannedFor,
    );
    if (outcome == null) return const WireGuardMutationOutcome();

    if (outcome.phase == ApplyPhase.confirmed && ref.mounted) {
      ref.invalidate(wireguardConfigProvider);
      ref.invalidate(wireguardLiveProvider);
      ref.invalidate(wireguardTunnelsProvider);
      ref.invalidate(firewallProvider);
    }

    if (outcome.phase != ApplyPhase.confirmed) {
      return WireGuardMutationOutcome(
        applyOutcome: outcome,
        tunnelPlan: tunnelPlan,
        deletePlan: deletePlan,
      );
    }

    WireGuardActivationResult? activationResult;
    if (affectedInterfaces.isNotEmpty) {
      // Only act on the session the operation was planned for; a re-login
      // or router switch during the apply must not trigger renew/ifup on
      // a different router.
      final session = ref.read(sessionProvider);
      final api = ref.read(apiServiceProvider);
      if (session != null &&
          api != null &&
          (plannedFor == null || session.routerId == plannedFor.routerId)) {
        final service = activation ?? WireGuardActivation(api);
        final normalizedExpectations = <String, WireGuardActivationExpectation>{
          for (final entry in expectations.entries)
            entry.key.trim(): entry.value,
        };
        final normalizedLegacy = <String, Set<String>>{
          for (final entry in expectedPeersByInterface.entries)
            entry.key.trim(): entry.value,
        };
        final merged = <String, WireGuardActivationExpectation>{
          ...normalizedExpectations,
          for (final entry in normalizedLegacy.entries)
            if (!normalizedExpectations.containsKey(entry.key))
              entry.key: WireGuardActivationExpectation(
                expectedPeers: entry.value,
              ),
        };
        activationResult = await service.activate(
          session,
          affectedInterfaces,
          expectations: merged,
          verify: verifyActivation,
        );
      }
    }
    // Firewall changes (owned zone add/delete, zone network membership):
    // UCI apply triggers procd's reload trigger for `firewall`
    // (`luci-app-firewall`/`luci-base`), but on OpenWrt 25.12 deleting a zone
    // can leave empty nft chains behind until the firewall is restarted
    // (`/etc/init.d/firewall reload` via `rc.init`). That ACL is not part of
    // the stock network-config grant, so this is best-effort and never fails
    // the already-confirmed change; a denied/unsupported call is ignored.
    if (outcome.phase == ApplyPhase.confirmed &&
        ops.any((op) => op.config == FirewallPlanner.firewallConfig)) {
      await _reloadFirewallBestEffort(ref, plannedFor: plannedFor);
    }
    if (ref.mounted) {
      ref.invalidate(wireguardConfigProvider);
      ref.invalidate(wireguardLiveProvider);
      ref.invalidate(wireguardTunnelsProvider);
      ref.invalidate(firewallProvider);
    }
    return WireGuardMutationOutcome(
      applyOutcome: outcome,
      activation: activationResult,
      tunnelPlan: tunnelPlan,
      deletePlan: deletePlan,
    );
  }

  /// Reloads the router firewall via `rc.init firewall reload` when the
  /// login is permitted to. Best-effort: a denied or failed call is
  /// swallowed because configuration is already committed and fw4 will pick
  /// the zone changes up on its own reload trigger.
  Future<void> _reloadFirewallBestEffort(
    Ref ref, {
    required RouterSession? plannedFor,
  }) async {
    try {
      final session = ref.read(sessionProvider);
      final api = ref.read(apiServiceProvider);
      if (session == null || api == null) return;
      if (plannedFor != null && session.routerId != plannedFor.routerId) {
        return;
      }
      final ok = await api.rcInit(
        session.ipAddress,
        session.sysauth,
        session.useHttps,
        name: 'firewall',
        action: 'reload',
      );
      if (!ok) {
        Logger.warning('Firewall reload returned false after WireGuard change');
      }
    } catch (e, stack) {
      // Expected on logins whose ACL does not grant `rc.init`; the config
      // change itself is already confirmed.
      Logger.exception('Best-effort firewall reload failed', e, stack);
    }
  }

  /// Creates a WireGuard tunnel end to end:
  ///
  /// 1. Reads the current `network` and `firewall` configs (and the pending
  ///    firewall/network adds, so section names avoid collisions).
  /// 2. Generates the server keypair locally with [WireGuardKeyService] when
  ///    [form.privateKey] is empty (a supplied key is used as-is after
  ///    validation).
  /// 3. Plans the cross-config batch with [WireGuardPlanner.planCreateTunnel].
  /// 4. Applies `network` + `firewall` operations together via [apply], then
  ///    activates the new interface (`renew`, falling back to an explicit
  ///    `/sbin/ifup` or `/sbin/ifdown`+`/sbin/ifup` when live state stays
  ///    stale) and verifies the interface is up with no peers.
  ///
  /// Returns the [WireGuardMutationOutcome] with `tunnelPlan` set. A thrown
  /// [ArgumentError] from planning propagates; callers should validate the
  /// form first with [WireGuardPlanner.validateCreateTunnel].
  ///
  /// [takenFirewallSections] may be supplied by the caller (e.g. from the
  /// loaded [FirewallState.sectionNames]) to avoid re-reading the firewall
  /// config; when omitted it is read best-effort.
  Future<WireGuardMutationOutcome> createTunnel({
    required WireGuardTunnelForm form,
    required WireGuardZoneChoice zone,
    Set<String> takenFirewallSections = const {},
    BuildContext? context,
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    bool verifyActivation = true,
  }) async {
    final session = ref.read(sessionProvider);
    final api = ref.read(apiServiceProvider);
    if (session == null || api == null) return const WireGuardMutationOutcome();

    final Map<String, dynamic> networkValues;
    try {
      networkValues = await uciConfigValues(api, session, 'network');
    } catch (e, stack) {
      Logger.exception(
        'Network config unavailable for tunnel planning',
        e,
        stack,
      );
      throw WireGuardMutationException(
        WireGuardMutationErrorCode.readFailed,
        'Could not read the router network configuration; refusing to '
        'create a tunnel from an unknown state.',
        cause: e,
      );
    }
    _assertSameSession(session);
    final config = WireGuardConfig.parse(networkValues);

    // A create always needs the firewall config: either to validate the
    // selected existing zone or to avoid overwriting an app-owned zone
    // section. Never fall back to an empty stand-in.
    final Map<String, dynamic> firewallValues;
    try {
      firewallValues = await uciConfigValues(api, session, 'firewall');
    } catch (e, stack) {
      Logger.exception(
        'Firewall config unavailable for zone planning',
        e,
        stack,
      );
      throw WireGuardMutationException(
        WireGuardMutationErrorCode.readFailed,
        'Could not read the router firewall configuration; refusing to '
        'create a tunnel without verifying zone state.',
        cause: e,
      );
    }
    _assertSameSession(session);
    final zones = FirewallPlanner.zones(firewallValues);

    UciChangeSet? pendingFirewall;
    UciChangeSet? pendingNetwork;
    final changeset = ref.read(uciChangesetServiceProvider);
    if (changeset != null) {
      try {
        pendingFirewall = await changeset.pending(session, config: 'firewall');
      } catch (_) {
        // Best effort: without it, a leftover uncommitted add could push the
        // owned zone name to `_2`; the apply still protects foreign rows.
      }
      try {
        pendingNetwork = await changeset.pending(session, config: 'network');
      } catch (_) {
        // Best effort as above.
      }
    }

    // Re-read the firewall section list under a fresh read rather than
    // trusting a stale caller snapshot (caller-provided names are still
    // honored as extra guards).
    final takenNetwork = WireGuardPlanner.takenNetworkSections(
      networkValues.keys,
      pendingNetwork,
    );
    final takenFirewall = {
      ...takenFirewallSections,
      ...FirewallPlanner.takenSectionNames(
        firewallValues.keys.toSet(),
        pendingFirewall,
      ),
      ...WireGuardPlanner.takenFirewallZoneNames(
        firewallValues.keys,
        zones,
        pendingFirewall,
      ),
    };

    var effective = form;
    final suppliedKey = (effective.privateKey ?? '').trim();
    if (suppliedKey.isEmpty) {
      final pair = await _keyService.generateKeyPair();
      effective = effective.copyWith(privateKey: pair.privateKey);
    } else {
      // A supplied key must be canonical/valid before it is written.
      final check = WireGuardPlanner.validateServerKeyPair(
        privateKey: suppliedKey,
      );
      if (!check.isValid) {
        throw WireGuardMutationException(
          WireGuardMutationErrorCode.keyInvalid,
          check.errors.join(' '),
        );
      }
      // The planner writes the private key; derive and validate the public
      // pair so the UI can show the matching public key.
      try {
        await _keyService.derivePublicKey(suppliedKey);
      } catch (e) {
        throw WireGuardMutationException(
          WireGuardMutationErrorCode.keyInvalid,
          'The server private key could not be validated.',
          cause: e,
        );
      }
    }
    _assertSameSession(session);

    final plan = WireGuardPlanner.planCreateTunnel(
      config: config,
      form: effective,
      zone: zone,
      zones: zones,
      firewallValues: firewallValues,
      takenNetworkSections: takenNetwork,
      takenFirewallSections: takenFirewall,
    );

    return apply(
      plan.operations,
      affectedInterfaces: [plan.name],
      expectations: {
        plan.name: const WireGuardActivationExpectation(
          expectedPeers: <String>{},
        ),
      },
      context: context?.mounted == true ? context : null,
      onPhase: onPhase,
      verifyActivation: verifyActivation,
      describe: 'Create WireGuard tunnel',
      tunnelPlan: plan,
    );
  }

  void _assertSameSession(RouterSession session) {
    final current = ref.read(sessionProvider);
    if (current == null ||
        current.routerId != session.routerId ||
        current.token != session.token) {
      throw const WireGuardMutationException(
        WireGuardMutationErrorCode.staleSession,
        'The router session changed while planning the change. Refresh and '
        'try again.',
      );
    }
  }

  /// Deletes a configured WireGuard tunnel and its cascade (peers, interface,
  /// firewall zone memberships, and app-owned zones that only served this
  /// tunnel). User-owned zones and all rules are left intact except for
  /// removing this tunnel from a zone's `network` list.
  ///
  /// After the confirmed apply the removed interface is verified absent via
  /// activation (with `shouldBeActive: false`): a successful `renew` is not
  /// trusted on its own — if the interface is still live on OpenWrt 25.12.7,
  /// `/sbin/ifdown <iface>` is run as the explicit fallback. Returns the
  /// outcome with `deletePlan` set; invalidates WireGuard and firewall
  /// providers on confirmed apply.
  Future<WireGuardMutationOutcome> deleteTunnel({
    required WireGuardTunnel tunnel,
    List<FirewallZone>? zones,
    Map<String, Set<String>>? ownedMarkerSections,
    Set<String>? legacyInlineMarkerZones,
    Set<String>? takenFirewallSections,
    BuildContext? context,
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    bool verifyActivation = true,
  }) async {
    final session = ref.read(sessionProvider);
    final api = ref.read(apiServiceProvider);
    if (session == null || api == null) return const WireGuardMutationOutcome();

    // Both configs are required: delete must remove every peer section of the
    // interface (networkValues) and the tunnel's firewall memberships/owned
    // zone (firewall). Never silently delete from an empty stand-in.
    final Map<String, dynamic> networkValues;
    try {
      networkValues = await uciConfigValues(api, session, 'network');
    } catch (e, stack) {
      Logger.exception(
        'Network config unavailable for tunnel delete',
        e,
        stack,
      );
      throw WireGuardMutationException(
        WireGuardMutationErrorCode.readFailed,
        'Could not read the router network configuration; refusing to '
        'delete a tunnel without enumerating its peers.',
        cause: e,
      );
    }
    _assertSameSession(session);

    Map<String, dynamic>? firewallValues;
    var firewallZones = zones;
    var resolvedMarkers = ownedMarkerSections;
    var resolvedLegacy = legacyInlineMarkerZones;
    if (firewallZones == null) {
      try {
        firewallValues = await uciConfigValues(api, session, 'firewall');
        firewallZones = FirewallPlanner.zones(firewallValues);
        resolvedMarkers ??= FirewallPlanner.ownedMarkerSections(firewallValues);
        resolvedLegacy ??= {
          for (final entry in firewallValues.entries)
            if (entry.value is Map &&
                (entry.value as Map).containsKey(
                  FirewallPlanner.legacyOwnedMarkerOption,
                ))
              entry.key,
        };
      } catch (e, stack) {
        Logger.exception(
          'Firewall config unavailable for tunnel delete',
          e,
          stack,
        );
        throw WireGuardMutationException(
          WireGuardMutationErrorCode.readFailed,
          'Could not read the router firewall configuration; refusing to '
          'delete a tunnel without cleaning up its firewall zone.',
          cause: e,
        );
      }
      _assertSameSession(session);
    } else if (resolvedMarkers == null || resolvedLegacy == null) {
      // The caller supplied zones (typically from the firewall provider) but
      // not the ownership sidecar/legacy marker information; read it
      // best-effort so deleting the owned zone also removes its marker.
      try {
        firewallValues = await uciConfigValues(api, session, 'firewall');
        resolvedMarkers ??= FirewallPlanner.ownedMarkerSections(firewallValues);
        resolvedLegacy ??= {
          for (final entry in firewallValues.entries)
            if (entry.value is Map &&
                (entry.value as Map).containsKey(
                  FirewallPlanner.legacyOwnedMarkerOption,
                ))
              entry.key,
        };
      } catch (_) {
        // Best effort; the zone/membership cleanup still proceeds.
      }
    }

    final plan = WireGuardPlanner.planDeleteTunnel(
      tunnel: tunnel,
      networkValues: networkValues,
      zones: firewallZones,
      markerSectionsByZone: resolvedMarkers,
      legacyInlineMarkerZones: resolvedLegacy,
    );

    final interfaceName = (tunnel.device ?? tunnel.name).trim();
    final validName = WireGuardPlanner.isValidInterfaceName(interfaceName);
    return apply(
      plan.operations,
      affectedInterfaces: verifyActivation && validName
          ? [interfaceName]
          : const [],
      expectations: verifyActivation && validName
          ? {
              interfaceName: const WireGuardActivationExpectation(
                shouldBeActive: false,
              ),
            }
          : const {},
      context: context?.mounted == true ? context : null,
      onPhase: onPhase,
      verifyActivation: verifyActivation,
      describe: 'Delete WireGuard tunnel',
      deletePlan: plan,
    );
  }

  /// Retries activation only, after a saved-but-inactive outcome.
  ///
  /// Does not stage or apply any UCI operation: the configuration is already
  /// committed. Returns null when there is no session/API service.
  Future<WireGuardActivationResult?> retryActivation(
    Iterable<String> interfaces, {
    Map<String, Set<String>> expectedPeersByInterface = const {},
    Map<String, WireGuardActivationExpectation> expectations = const {},
    bool verify = true,
  }) async {
    final session = ref.read(sessionProvider);
    final api = ref.read(apiServiceProvider);
    if (session == null || api == null) return null;
    final service = activation ?? WireGuardActivation(api);
    final result = await service.activate(
      session,
      interfaces,
      expectedPeersByInterface: expectedPeersByInterface,
      expectations: expectations,
      verify: verify,
    );
    if (ref.mounted) {
      ref.invalidate(wireguardLiveProvider);
      ref.invalidate(wireguardTunnelsProvider);
    }
    return result;
  }
}
