/// Post-apply activation for WireGuard changes.
///
/// `uci.apply` triggers netifd's config-change reload, but netifd does not
/// watch `wireguard_<iface>` peer sections: a peer add/edit/delete can leave
/// `wg show` stale until the interface is reloaded. This service runs *after*
/// `applyUciOperations` confirmed and asks the router to reload the affected
/// interface(s):
///
/// 1. Prefer `network.interface.<iface> renew` (OpenWrt 25.12+/main, in-place
///    `wg syncconf`) when the router supports and permits it.
/// 2. Fall back to `/sbin/ifup <iface>` through `file.exec` when renew is
///    unsupported/denied (or `/sbin/ifdown <iface>` when the interface is
///    expected to be inactive).
/// 3. On OpenWrt 25.12.7 edge verification, `renew` returns success but can
///    silently fail to apply tunnel/peer changes (peer disable/enable,
///    tunnel disable/enable, peer removal, changed `allowed_ips`,
///    interface disable/enable stay stale in the kernel). A successful
///    `renew` is therefore never trusted on its own when live state is
///    verifiable: if verification still shows the stale state after the
///    short retry window, the service performs an explicit restart:
///    `/sbin/ifdown <iface>` followed by `/sbin/ifup <iface>` for an active
///    interface (just `/sbin/ifup` if the interface is not live), or
///    `/sbin/ifdown <iface>` for an interface expected to be inactive. It
///    then verifies live state again.
///
/// It never calls a full `network restart`. Activation failures happen after
/// the configuration is already committed, so callers must report **saved but
/// not active** rather than trying to roll back. When live status is readable
/// the service verifies the interface came up and its peers, allowed IPs and
/// listen port match the expected post-apply state (and removed peers are
/// gone); when live state is not readable the reload is reported as
/// **unverified** (never verified-ready).
///
/// Verification caveat: `luci.wireguard.getWgInstances` on OpenWrt 25.12
/// returns `allowed_ips: []` for a peer whose live endpoint is `(none)`
/// (no endpoint, e.g. a server-side peer that has never connected). The
/// parser preserves that as an empty list, so verification cannot require
/// the configured AllowedIPs for those peers: peer presence is still
/// required, and AllowedIPs are compared whenever the live peer has an
/// endpoint or reports non-empty allowed IPs. This is an API-only check —
/// the app does not shell out to `wg` for verification.
library;

import 'package:flutter/foundation.dart';

import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/services/api_service.dart';
import 'package:luci_mobile/services/interfaces/api_service_interface.dart';
import 'package:luci_mobile/services/wireguard_keys.dart'
    show redactWireGuardSecrets;
import 'package:luci_mobile/services/wireguard_planner.dart';
import 'package:luci_mobile/state/router_session.dart';

/// What activation did for one interface.
enum WireGuardActivationStage {
  /// No reload was needed (nothing that requires it changed, or the
  /// interface is disabled).
  notNeeded,

  /// The interface was reloaded and (when verifiable) came up with the
  /// expected peers.
  activated,

  /// The reload was attempted and failed, or the interface did not come up /
  /// did not show the expected peers. Configuration is saved but inactive.
  failed,
}

/// How the interface was reloaded.
enum WireGuardActivationMethod {
  /// `ubus call network.interface.<iface> renew` succeeded and live state
  /// verified (or was unavailable).
  renew,

  /// `/sbin/ifup <iface>` succeeded (either after renew was
  /// unsupported/denied, or after a successful renew left the kernel state
  /// stale and the interface was not live).
  ifup,

  /// `/sbin/ifdown <iface>` + `/sbin/ifup <iface>` succeeded after a
  /// successful renew left the kernel state stale.
  ifdownIfup,

  /// `/sbin/ifdown <iface>` succeeded for an interface expected to be
  /// disabled/deleted.
  ifdown,

  /// Neither path ran or all failed.
  none,
}

/// What the caller expects the live kernel state to show for an interface
/// after activation. All fields are optional; when omitted that aspect is
/// not checked.
@immutable
class WireGuardActivationExpectation {
  const WireGuardActivationExpectation({
    this.shouldBeActive = true,
    this.expectedPeers,
    this.removedPeers = const {},
    this.allowedIpsByPeer = const {},
    this.listenPort,
  });

  /// False when the interface was disabled/deleted: activation succeeds only
  /// when the live state no longer shows the interface.
  final bool shouldBeActive;

  /// Public keys that must be present (empty set means no peers expected).
  final Set<String>? expectedPeers;

  /// Per-peer expected `allowed_ips` (peer public key -> list). Checked for
  /// live peers that report usable evidence; `getWgInstances` returns an
  /// empty `allowed_ips` list for endpoint-less peers (`endpoint: "(none)"`),
  /// where this field is not verifiable and peer presence is still checked.
  final Map<String, List<String>> allowedIpsByPeer;

  /// Public keys that must NOT be present (e.g. replaced key's old peer).
  final Set<String> removedPeers;

  /// Expected kernel listen port.
  final int? listenPort;
}

/// Result for one interface.
@immutable
class WireGuardInterfaceActivation {
  const WireGuardInterfaceActivation({
    required this.interfaceName,
    required this.stage,
    this.method = WireGuardActivationMethod.none,
    this.error,
    this.verified = false,
    this.missingPeers = const [],
    this.stalePeers = const [],
    this.listenPortMismatch = false,
    this.allowedIpsMismatch = const [],
    this.shouldBeActive = true,
    this.liveUnavailable = false,
    this.restartedAfterRenew = false,
  });

  /// The kernel interface name (`wg0`) passed to `renew`/`ifup`.
  final String interfaceName;
  final WireGuardActivationStage stage;
  final WireGuardActivationMethod method;

  /// The failure that left the interface inactive, for diagnostics/UI.
  /// Sanitized (no key material).
  final Object? error;

  /// True when live state was read and confirmed the expected post-apply
  /// state (interface up/absent, peers, AllowedIPs, listen port).
  final bool verified;

  /// Expected peer public keys not present in live state, when verified is
  /// false after a reload.
  final List<String> missingPeers;

  /// Public keys that should have been removed by the reload but are still
  /// reported live (stale kernel state).
  final List<String> stalePeers;

  /// True when the live listen port differs from the configured one.
  final bool listenPortMismatch;

  /// Peer public keys whose live AllowedIPs differ from the configured list.
  final List<String> allowedIpsMismatch;

  /// Whether the interface was expected to be active (false for a disable
  /// or delete, where "absent" is the success condition).
  final bool shouldBeActive;

  /// True when live status could not be read after the command; the result
  /// is activated (if the command succeeded) but never [verified] and the
  /// UI must not show QR/config until a later live read confirms.
  final bool liveUnavailable;

  /// True when `renew` reported success but live verification still showed
  /// stale state, so the service fell back to an explicit ifdown/ifup (or
  /// ifdown) restart before verifying again.
  final bool restartedAfterRenew;

  bool get isActive => stage != WireGuardActivationStage.failed;

  /// True when the interface is ready to be shown as active to the user:
  /// activated *and* live-verified.
  bool get ready => stage == WireGuardActivationStage.activated && verified;

  @override
  String toString() =>
      'WireGuardInterfaceActivation(interface: $interfaceName, '
      'stage: ${stage.name}, method: ${method.name}, verified: $verified, '
      'missingPeers: $missingPeers, stalePeers: $stalePeers, '
      'listenPortMismatch: $listenPortMismatch, '
      'allowedIpsMismatch: $allowedIpsMismatch, '
      'shouldBeActive: $shouldBeActive, liveUnavailable: $liveUnavailable, '
      'restartedAfterRenew: $restartedAfterRenew, error: $error)';
}

/// Result for a batch of affected interfaces.
@immutable
class WireGuardActivationResult {
  const WireGuardActivationResult({this.interfaces = const []});

  final List<WireGuardInterfaceActivation> interfaces;

  /// True when every interface is either not-needed or activated (including
  /// activated-but-unverified: the reload command succeeded).
  bool get succeeded =>
      interfaces.every((i) => i.stage != WireGuardActivationStage.failed);

  /// True when every interface is not-needed, or activated and verified by a
  /// live read. Unverified (live read unavailable) is not ready.
  bool get verifiedReady => interfaces.every(
    (i) => i.ready || i.stage == WireGuardActivationStage.notNeeded,
  );

  /// The interfaces whose activation failed (saved but not active).
  List<WireGuardInterfaceActivation> get failures => [
    for (final i in interfaces)
      if (i.stage == WireGuardActivationStage.failed) i,
  ];

  /// The interfaces that were reloaded (renew or ifup).
  List<WireGuardInterfaceActivation> get activated => [
    for (final i in interfaces)
      if (i.stage == WireGuardActivationStage.activated) i,
  ];

  static const WireGuardActivationResult notNeeded =
      WireGuardActivationResult();

  @override
  String toString() =>
      'WireGuardActivationResult(succeeded: $succeeded, interfaces: '
      '${interfaces.map((i) => '${i.interfaceName}:${i.stage.name}').join(', ')})';
}

/// The parsed live verification of one interface.
typedef _Verification = ({
  bool ok,
  bool up,
  List<String> missingPeers,
  List<String> stalePeers,
  bool listenPortMismatch,
  List<String> allowedIpsMismatch,
});

/// The outcome of one explicit reload attempt (`ifdown`/`ifup`).
class _ExplicitReloadOutcome {
  const _ExplicitReloadOutcome({this.error, required this.method});

  final Object? error;
  final WireGuardActivationMethod method;

  bool get ok => error == null;
}

/// Runs the post-apply reload and optional live verification.
class WireGuardActivation {
  WireGuardActivation(
    this._api, {
    Future<void> Function(Duration)? delay,
    this.verifyAttempts = 3,
    this.verifyDelay = const Duration(milliseconds: 600),
  }) : _delay = delay ?? _defaultDelay;

  final IApiService _api;
  final Future<void> Function(Duration) _delay;
  final int verifyAttempts;
  final Duration verifyDelay;

  static Future<void> _defaultDelay(Duration d) => Future<void>.delayed(d);

  /// Reloads each affected interface ([interfaces]: kernel interface names,
  /// e.g. `wg0`) on [session].
  ///
  /// [expectations] maps an interface name to the expected live state
  /// ([WireGuardActivationExpectation]). An entry may also set
  /// `shouldBeActive: false` for disable/delete: activation succeeds only
  /// when the live state no longer shows the interface.
  ///
  /// [expectedPeersByInterface] is the legacy convenience map (empty set =
  /// must have no peers) merged into the expectations.
  /// [verify] can be turned off for tests or when live reads are known
  /// unavailable; with verify off the result is never [verified] and never
  /// [ready].
  Future<WireGuardActivationResult> activate(
    RouterSession session,
    Iterable<String> interfaces, {
    Map<String, Set<String>> expectedPeersByInterface = const {},
    Map<String, WireGuardActivationExpectation> expectations = const {},
    bool verify = true,
  }) async {
    final unique = <String>[];
    for (final name in interfaces) {
      final trimmed = name.trim();
      if (trimmed.isEmpty || unique.contains(trimmed)) continue;
      unique.add(trimmed);
    }
    if (unique.isEmpty) return WireGuardActivationResult.notNeeded;

    // Callers may key expectations by an untrimmed interface name; the
    // affected interface names are trimmed above, so merge the lookup maps
    // with trimmed keys to avoid silently dropping an expectation.
    final trimmedExpectations = <String, WireGuardActivationExpectation>{
      for (final entry in expectations.entries) entry.key.trim(): entry.value,
    };
    final trimmedLegacy = <String, Set<String>>{
      for (final entry in expectedPeersByInterface.entries)
        entry.key.trim(): entry.value,
    };

    final results = <WireGuardInterfaceActivation>[];
    for (final name in unique) {
      final existingExpectation =
          expectations[name] ?? trimmedExpectations[name];
      final legacyPeers = expectedPeersByInterface[name] ?? trimmedLegacy[name];
      final expectation = WireGuardActivationExpectation(
        shouldBeActive: existingExpectation?.shouldBeActive ?? true,
        expectedPeers: existingExpectation?.expectedPeers ?? legacyPeers,
        allowedIpsByPeer: existingExpectation?.allowedIpsByPeer ?? const {},
        removedPeers: existingExpectation?.removedPeers ?? const {},
        listenPort: existingExpectation?.listenPort,
      );
      if (!WireGuardPlanner.isValidInterfaceName(name)) {
        // Never pass a malformed name to renew/ifup/ifdown (shell/ubus arg).
        results.add(
          WireGuardInterfaceActivation(
            interfaceName: name,
            stage: WireGuardActivationStage.failed,
            error: 'Invalid WireGuard interface name.',
          ),
        );
        continue;
      }
      results.add(
        await _activateOne(
          session,
          name,
          expectation: expectation,
          verify: verify,
        ),
      );
    }
    return WireGuardActivationResult(interfaces: List.unmodifiable(results));
  }

  Future<WireGuardInterfaceActivation> _activateOne(
    RouterSession session,
    String interfaceName, {
    required WireGuardActivationExpectation expectation,
    required bool verify,
  }) async {
    // 1. renew via ubus network.interface (in-place syncconf on 25.12+).
    WireGuardActivationMethod method = WireGuardActivationMethod.none;
    Object? failure;
    final renewed = await _tryRenew(session, interfaceName);
    if (renewed == null) {
      method = WireGuardActivationMethod.renew;
    } else {
      failure = renewed;
      // 2. Fall back when renew was denied, missing, or unsupported. A
      //    transport/session failure is not retried (the router may be
      //    unreachable / session expired).
      if (_shouldTryIfup(renewed)) {
        final fallback = await _explicitReload(
          session,
          interfaceName,
          shouldBeActive: expectation.shouldBeActive,
        );
        if (fallback.ok) {
          method = fallback.method;
          failure = null;
        } else {
          failure = fallback.error;
        }
      }
    }

    if (method == WireGuardActivationMethod.none) {
      return WireGuardInterfaceActivation(
        interfaceName: interfaceName,
        stage: WireGuardActivationStage.failed,
        method: method,
        error: safeActivationError(failure),
        shouldBeActive: expectation.shouldBeActive,
      );
    }

    if (!verify) {
      return WireGuardInterfaceActivation(
        interfaceName: interfaceName,
        stage: WireGuardActivationStage.activated,
        method: method,
        verified: false,
        shouldBeActive: expectation.shouldBeActive,
      );
    }

    // Verify live state after activation, with a few short retries while
    // netifd brings the interface up.
    final verification = await _verify(
      session,
      interfaceName,
      expectation: expectation,
    );
    if (verification == null) {
      // Live read unavailable (module missing / denied / transport). The
      // reload command succeeded, so report activated but unverified; the UI
      // must not treat it as ready or show QR/config yet.
      return WireGuardInterfaceActivation(
        interfaceName: interfaceName,
        stage: WireGuardActivationStage.activated,
        method: method,
        verified: false,
        liveUnavailable: true,
        shouldBeActive: expectation.shouldBeActive,
      );
    }
    if (verification.ok) {
      return WireGuardInterfaceActivation(
        interfaceName: interfaceName,
        stage: WireGuardActivationStage.activated,
        method: method,
        verified: true,
        shouldBeActive: expectation.shouldBeActive,
      );
    }

    // 3. Renew can report success on OpenWrt 25.12.7 while the kernel still
    //    shows the pre-change state (peer/tunnel disable/enable, peer
    //    removal, changed allowed_ips). Never mark success on renew alone:
    //    escalate to an explicit restart and verify again. Only renew
    //    results take this path so that a failed ifup does not get retried
    //    with a second restart.
    if (method == WireGuardActivationMethod.renew) {
      final restarted = await _explicitReload(
        session,
        interfaceName,
        shouldBeActive: expectation.shouldBeActive,
      );
      if (!restarted.ok) {
        // The restart command itself failed; report that failure with the
        // stale-state details from the renew verification.
        return _failedVerification(
          interfaceName,
          expectation,
          method: restarted.method,
          verification: verification,
          error: restarted.error,
          restartedAfterRenew: true,
        );
      }
      final afterRestart = await _verify(
        session,
        interfaceName,
        expectation: expectation,
      );
      if (afterRestart == null) {
        return WireGuardInterfaceActivation(
          interfaceName: interfaceName,
          stage: WireGuardActivationStage.activated,
          method: restarted.method,
          verified: false,
          liveUnavailable: true,
          shouldBeActive: expectation.shouldBeActive,
          restartedAfterRenew: true,
        );
      }
      if (afterRestart.ok) {
        return WireGuardInterfaceActivation(
          interfaceName: interfaceName,
          stage: WireGuardActivationStage.activated,
          method: restarted.method,
          verified: true,
          shouldBeActive: expectation.shouldBeActive,
          restartedAfterRenew: true,
        );
      }
      return _failedVerification(
        interfaceName,
        expectation,
        method: restarted.method,
        verification: afterRestart,
        restartedAfterRenew: true,
      );
    }

    return _failedVerification(
      interfaceName,
      expectation,
      method: method,
      verification: verification,
    );
  }

  WireGuardInterfaceActivation _failedVerification(
    String interfaceName,
    WireGuardActivationExpectation expectation, {
    required WireGuardActivationMethod method,
    required _Verification verification,
    bool restartedAfterRenew = false,
    Object? error,
  }) {
    final message = error != null
        ? safeActivationError(error)
        : !expectation.shouldBeActive
        ? 'WireGuard interface is still present after disabling or deleting it.'
        : verification.up
        ? verification.listenPortMismatch
              ? 'WireGuard interface listen port did not match the configured port after reload.'
              : verification.allowedIpsMismatch.isNotEmpty
              ? 'WireGuard peer AllowedIPs did not match the configuration after reload.'
              : verification.stalePeers.isNotEmpty
              ? 'WireGuard interface still reports removed peers after reload.'
              : 'WireGuard interface did not report all configured peers after reload.'
        : 'WireGuard interface did not come up after reload.';
    return WireGuardInterfaceActivation(
      interfaceName: interfaceName,
      stage: WireGuardActivationStage.failed,
      method: method,
      verified: true,
      missingPeers: verification.missingPeers,
      stalePeers: verification.stalePeers,
      listenPortMismatch: verification.listenPortMismatch,
      allowedIpsMismatch: verification.allowedIpsMismatch,
      error: message,
      shouldBeActive: expectation.shouldBeActive,
      restartedAfterRenew: restartedAfterRenew,
    );
  }

  /// Performs an explicit reload via `/sbin/ifdown` and/or `/sbin/ifup`.
  ///
  /// - Disabled/deleted expectation (`shouldBeActive: false`): only
  ///   `/sbin/ifdown <iface>` is run (`/sbin/ifup` would bring it back up).
  /// - Active expectation: `/sbin/ifup <iface>` when the interface is not
  ///   currently live; otherwise `/sbin/ifdown <iface>` followed by
  ///   `/sbin/ifup <iface>`. On a live interface, the result reported is the
  ///   ifup result; if ifup succeeds the interface is up again.
  Future<_ExplicitReloadOutcome> _explicitReload(
    RouterSession session,
    String interfaceName, {
    required bool shouldBeActive,
  }) async {
    if (!shouldBeActive) {
      final err = await _tryExec(session, '/sbin/ifdown', interfaceName);
      return _ExplicitReloadOutcome(
        error: err,
        method: WireGuardActivationMethod.ifdown,
      );
    }
    final live = await _isLive(session, interfaceName);
    if (live == false) {
      // Interface is not live (new tunnel, or already torn down): ifup
      // creates/brings it up. No ifdown needed.
      final ifupError = await _tryExec(session, '/sbin/ifup', interfaceName);
      return _ExplicitReloadOutcome(
        error: ifupError,
        method: WireGuardActivationMethod.ifup,
      );
    }
    // Live (or unknown): tear the interface down first so netifd re-reads
    // the unchanged peer sections, then bring it back up. A failed ifdown
    // is not fatal if ifup succeeds (the interface may have vanished
    // concurrently); ifup is the authoritative result.
    await _tryExec(session, '/sbin/ifdown', interfaceName);
    final ifupError = await _tryExec(session, '/sbin/ifup', interfaceName);
    return _ExplicitReloadOutcome(
      error: ifupError,
      method: WireGuardActivationMethod.ifdownIfup,
    );
  }

  /// Best-effort live presence check used to pick `/sbin/ifup` vs
  /// ifdown+ifup. Returns null when live state is unreadable (treated as
  /// "unknown -> try ifdown+ifup").
  Future<bool?> _isLive(RouterSession session, String interfaceName) async {
    try {
      final instances = await _api.fetchWireGuardInstances(
        ipAddress: session.ipAddress,
        sysauth: session.sysauth,
        useHttps: session.useHttps,
      );
      return _findInstance(instances, interfaceName) != null;
    } catch (_) {
      return null;
    }
  }

  /// Attempts `network.interface.<iface> renew`. Returns null on success or
  /// the error.
  Future<Object?> _tryRenew(RouterSession session, String interfaceName) async {
    try {
      await _api.call(
        session.ipAddress,
        session.sysauth,
        session.useHttps,
        object: 'network.interface.$interfaceName',
        method: 'renew',
        params: const {},
      );
      return null;
    } catch (e) {
      return e;
    }
  }

  /// Attempts `/sbin/<command> <iface>`. Returns null on success or the
  /// error.
  Future<Object?> _tryExec(
    RouterSession session,
    String command,
    String interfaceName,
  ) async {
    try {
      final result = await _api.systemExec(
        session.ipAddress,
        session.sysauth,
        session.useHttps,
        command: command,
        params: [interfaceName],
      );
      // rpcd's file.exec returns ubus status 0 with a `code` in the result
      // map; a non-zero exit code is a failure even though the RPC
      // succeeded.
      if (result is List && result.length > 1 && result[1] is Map) {
        final code = (result[1] as Map)['code'];
        if (code is num && code != 0) {
          final stderr = (result[1] as Map)['stderr'];
          return Exception(
            '$command $interfaceName exited with code $code'
            '${stderr is String && stderr.trim().isNotEmpty ? ': ${stderr.trim()}' : ''}',
          );
        }
      }
      return null;
    } catch (e) {
      return e;
    }
  }

  /// Whether a failed `renew` should fall back to an explicit reload.
  ///
  /// Falls back only when the router answered and refused/missed the renew
  /// object or method: ubus status 3 (method not found), 4 (object not
  /// found), 6 (permission denied) or 8 (not supported). A transport
  /// failure, a session expiry (HTTP 401/403 / "access denied" with no
  /// status, timeouts) or any generic error is NOT retried — the router may
  /// be unreachable or the session gone.
  static bool _shouldTryIfup(Object error) {
    if (error is RpcException) {
      return switch (error.status) {
        // ubus status codes from a direct `/ubus` call: method/object not
        // found, permission denied, or unsupported.
        3 || 4 || 6 || 8 => true,
        // LuCI's `/admin/ubus` JSON-RPC proxy refuses an ungranted call with
        // `{"error":{"code":-32002,"message":"Access denied"}}` before ubus
        // is reached, so the RpcException carries no ubus status — only the
        // detail text. That is the normal shape of a denied
        // `network.interface.<iface>.renew` on stock OpenWrt ACLs
        // (measured on 25.12.7), and must fall back to ifup/ifdown.
        null when error.isAccessDenied => true,
        _ => false,
      };
    }
    return false;
  }

  Future<_Verification?> _verify(
    RouterSession session,
    String interfaceName, {
    required WireGuardActivationExpectation expectation,
  }) async {
    Map<String, WireGuardLiveInstance> instances;
    try {
      instances = await _api.fetchWireGuardInstances(
        ipAddress: session.ipAddress,
        sysauth: session.sysauth,
        useHttps: session.useHttps,
      );
    } catch (_) {
      return null;
    }
    for (var attempt = 0; attempt < verifyAttempts; attempt++) {
      final result = _check(instances, interfaceName, expectation);
      if (result.ok) return result;
      if (attempt == verifyAttempts - 1) return result;
      await _delay(verifyDelay);
      try {
        instances = await _api.fetchWireGuardInstances(
          ipAddress: session.ipAddress,
          sysauth: session.sysauth,
          useHttps: session.useHttps,
        );
      } catch (_) {
        return null;
      }
    }
    return null;
  }

  static _Verification _check(
    Map<String, WireGuardLiveInstance> instances,
    String interfaceName,
    WireGuardActivationExpectation expectation,
  ) {
    final instance = _findInstance(instances, interfaceName);
    if (!expectation.shouldBeActive) {
      // Disabled/deleted: interface must be gone from live state.
      return (
        ok: instance == null,
        up: instance != null,
        missingPeers: const <String>[],
        stalePeers: const <String>[],
        listenPortMismatch: false,
        allowedIpsMismatch: const <String>[],
      );
    }
    if (instance == null) {
      return (
        ok: false,
        up: false,
        missingPeers: [...?expectation.expectedPeers],
        stalePeers: const <String>[],
        listenPortMismatch: false,
        allowedIpsMismatch: const <String>[],
      );
    }
    final present = {for (final p in instance.peers) p.publicKey};
    final missing = <String>[];
    if (expectation.expectedPeers != null) {
      for (final key in expectation.expectedPeers!) {
        if (!present.contains(key)) missing.add(key);
      }
    }
    final stale = <String>[
      for (final key in expectation.removedPeers)
        if (present.contains(key)) key,
    ];
    final listenMismatch =
        expectation.listenPort != null &&
        instance.listenPort != null &&
        instance.listenPort != expectation.listenPort;
    final allowedMismatch = <String>[];
    for (final entry in expectation.allowedIpsByPeer.entries) {
      final livePeer = instance.peerByKey(entry.key);
      if (livePeer == null) continue; // reported as missing if expected
      // OpenWrt 25.12 `getWgInstances` populates `allowed_ips` only when the
      // peer has a live endpoint; an endpoint-less peer (`endpoint: "(none)"`,
      // parsed as null) always comes back with `allowed_ips: []`. Do not
      // treat that API quirk as a mismatch: peer presence and state are
      // still verified, and AllowedIPs are compared whenever the live peer
      // has an endpoint or reports allowed IPs. A peer WITH an endpoint that
      // reports the wrong (or empty) list still fails.
      final hasLiveAllowedIpsEvidence =
          livePeer.endpoint != null || livePeer.allowedIps.isNotEmpty;
      if (!hasLiveAllowedIpsEvidence) continue;
      final expected = {
        for (final e in entry.value)
          if (e.trim().isNotEmpty) e.trim(),
      };
      final actual = {
        for (final e in livePeer.allowedIps)
          if (e.trim().isNotEmpty) e.trim(),
      };
      if (expected.length != actual.length || !expected.containsAll(actual)) {
        allowedMismatch.add(entry.key);
      }
    }
    final ok =
        !listenMismatch &&
        missing.isEmpty &&
        stale.isEmpty &&
        allowedMismatch.isEmpty;
    return (
      ok: ok,
      up: true,
      missingPeers: missing,
      stalePeers: stale,
      listenPortMismatch: listenMismatch,
      allowedIpsMismatch: allowedMismatch,
    );
  }

  /// Sanitized activation failure text: strips any Base64 key material.
  static Object? safeActivationError(Object? error) {
    if (error == null) return null;
    return redactWireGuardSecrets(error.toString());
  }

  static WireGuardLiveInstance? _findInstance(
    Map<String, WireGuardLiveInstance> instances,
    String interfaceName,
  ) {
    final direct = instances[interfaceName];
    if (direct != null) return direct;
    for (final instance in instances.values) {
      if (instance.name == interfaceName) return instance;
    }
    return null;
  }
}
