import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/services/interfaces/api_service_interface.dart';
import 'package:luci_mobile/services/uci_changeset_service.dart';
import 'package:luci_mobile/services/wireguard_activation.dart';
import 'package:luci_mobile/services/wireguard_keys.dart';
import 'package:luci_mobile/state/router_session.dart';
import 'package:luci_mobile/state/app_state_provider.dart';
import 'package:luci_mobile/state/firewall_notifier.dart';
import 'package:luci_mobile/state/uci_mutation.dart';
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
  const WireGuardMutationOutcome({this.applyOutcome, this.activation});

  final ApplyOutcome? applyOutcome;
  final WireGuardActivationResult? activation;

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
final wireguardMutationsProvider = Provider<WireGuardMutations>(
  WireGuardMutations.new,
);

class WireGuardMutations {
  WireGuardMutations(
    this.ref, {
    this.activation,
    WireGuardKeyService? keyService,
  });

  final Ref ref;
  final WireGuardActivation? activation;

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
      return WireGuardMutationOutcome(applyOutcome: outcome);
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
    if (ref.mounted) {
      ref.invalidate(wireguardConfigProvider);
      ref.invalidate(wireguardLiveProvider);
      ref.invalidate(wireguardTunnelsProvider);
      ref.invalidate(firewallProvider);
    }
    return WireGuardMutationOutcome(
      applyOutcome: outcome,
      activation: activationResult,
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
