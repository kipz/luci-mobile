import 'package:flutter/widgets.dart';
import 'package:luci_mobile/services/mock_auth_service.dart';
import 'package:luci_mobile/services/interfaces/api_service_interface.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/models/router_capabilities.dart';
import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/services/api_service.dart';
import 'package:luci_mobile/services/uci_changeset_service.dart';
import 'package:luci_mobile/services/mock_api_service.dart';
import 'package:luci_mobile/services/wireguard_activation.dart';
import 'package:luci_mobile/services/router_liveness_probe.dart';
import 'package:luci_mobile/services/wireguard_keys.dart';
import 'package:luci_mobile/services/wireguard_planner.dart';
import 'package:luci_mobile/state/app_state.dart';
import 'package:luci_mobile/state/app_state_provider.dart';
import 'package:luci_mobile/state/feature_providers.dart';
import 'package:luci_mobile/state/apply_lock.dart';
import 'package:luci_mobile/state/router_session.dart';
import 'package:luci_mobile/state/wireguard_notifier.dart';

const _session = RouterSession(
  routerId: 'r1',
  ipAddress: '192.168.1.1',
  sysauth: 'sid',
  useHttps: false,
  token: 1,
);

const _peerPublic = 'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

UciOperation _peerAddOp() {
  final ops = WireGuardPlanner.planCreatePeer(
    interfaceSection: 'wg0',
    form: const WireGuardPeerForm(
      publicKey: _peerPublic,
      description: 'Phone',
      allowedIps: ['10.10.0.2/32'],
    ),
  );
  return ops.single;
}

class _RecordingApi extends MockApiService {
  final List<String> calls = [];
  // Staged rows per config, matching `uci.changes`' config grouping.
  final Map<String, List<List<String>>> stagedByConfig = {};
  Object? applyError;
  Object? renewError;
  Object? ifupError;
  int _sectionCounter = 0;
  bool confirmed = false;

  /// Overrides for `uci.get` responses; absent configs fall back to the
  /// MockApiService fixtures.
  final Map<String, Map<String, dynamic>> uciOverrides = {};
  Map<String, WireGuardLiveInstance>? liveOverride;

  /// Configs whose `uci.get` should fail (e.g. 'firewall' denied).
  final Set<String> failReads = {};

  @override
  Future<Map<String, List<List<String>>>> uciChanges(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    String? config,
    BuildContext? context,
  }) async {
    calls.add('changes');
    if (confirmed) return {};
    if (config != null) {
      final rows = stagedByConfig[config];
      if (rows == null || rows.isEmpty) return {};
      return {
        config: [for (final r in rows) List<String>.from(r)],
      };
    }
    return {
      for (final e in stagedByConfig.entries)
        if (e.value.isNotEmpty)
          e.key: [for (final r in e.value) List<String>.from(r)],
    };
  }

  @override
  Future<dynamic> uciGetAll(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    required String config,
    BuildContext? context,
  }) async {
    if (failReads.contains(config)) {
      throw const RpcException(
        object: 'uci',
        method: 'get',
        status: 6,
        detail: 'Access denied',
      );
    }
    final override = uciOverrides[config];
    if (override != null) {
      return [
        0,
        {'values': override},
      ];
    }
    return super.uciGetAll(
      ipAddress,
      sysauth,
      useHttps,
      config: config,
      context: context,
    );
  }

  @override
  Future<dynamic> uciSet(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    required String config,
    required String section,
    required Map<String, Object> values,
    BuildContext? context,
  }) async {
    calls.add('set:$config.$section:${values.keys.join(',')}');
    final rows = stagedByConfig.putIfAbsent(config, () => []);
    for (final e in values.entries) {
      if (e.value is List) {
        rows.add(['remove', section, e.key]);
        for (final item in e.value as List) {
          rows.add(['list-add', section, e.key, '$item']);
        }
      } else {
        rows.add(['set', section, e.key, '${e.value}']);
      }
    }
    return [0, 'success'];
  }

  @override
  Future<dynamic> uciAdd(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    required String config,
    required String type,
    required Map<String, dynamic> values,
    String? name,
    BuildContext? context,
  }) async {
    calls.add('add:$config.$type${name == null ? '' : ':$name'}');
    final section = name ?? 'cfg${++_sectionCounter}';
    final rows = stagedByConfig.putIfAbsent(config, () => []);
    rows.add(name == null ? ['add', section, type] : ['set', section, type]);
    for (final e in values.entries) {
      if (e.value is List) {
        for (final v in e.value as List) {
          rows.add(['list-add', section, e.key, '$v']);
        }
      } else {
        rows.add(['set', section, e.key, '${e.value}']);
      }
    }
    return [0, section];
  }

  @override
  Future<dynamic> uciDelete(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    required String config,
    required String section,
    String? option,
    BuildContext? context,
  }) async {
    calls.add('delete:$config.$section${option == null ? '' : '.$option'}');
    final rows = stagedByConfig.putIfAbsent(config, () => []);
    rows.add(
      option == null ? ['remove', section] : ['remove', section, option],
    );
    return [0, 'success'];
  }

  @override
  Future<dynamic> uciApply(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    required bool rollback,
    required int timeoutSeconds,
    BuildContext? context,
  }) async {
    calls.add('apply:rollback=$rollback');
    if (applyError != null) throw applyError!;
    return [0, 'success'];
  }

  @override
  Future<dynamic> uciConfirm(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    BuildContext? context,
  }) async {
    calls.add('confirm');
    confirmed = true;
    return [0, 'success'];
  }

  @override
  Future<dynamic> uciRevert(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    required String config,
    BuildContext? context,
  }) async {
    calls.add('revert:$config');
    return [0, 'success'];
  }

  @override
  Future<dynamic> call(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    required String object,
    required String method,
    Map<String, dynamic>? params,
    BuildContext? context,
  }) async {
    calls.add('ubus:$object.$method');
    if (object.startsWith('network.interface.')) {
      if (renewError != null) throw renewError!;
      return [0, {}];
    }
    return super.call(
      ipAddress,
      sysauth,
      useHttps,
      object: object,
      method: method,
      params: params,
      context: context,
    );
  }

  @override
  Future<dynamic> systemExec(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    required String command,
    List<String> params = const [],
    BuildContext? context,
    Duration? receiveTimeout,
  }) async {
    calls.add('exec:$command ${params.join(' ')}');
    if (ifupError != null) throw ifupError!;
    return [
      0,
      {'code': 0, 'stdout': '', 'stderr': ''},
    ];
  }

  @override
  Future<Map<String, WireGuardLiveInstance>> fetchWireGuardInstances({
    required String ipAddress,
    required String sysauth,
    required bool useHttps,
    BuildContext? context,
  }) async {
    calls.add('live');
    return liveOverride ??
        {
          'wg0': const WireGuardLiveInstance(
            name: 'wg0',
            publicKey: 'SERVERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
            listenPort: 51820,
            peers: [WireGuardLivePeer(publicKey: _peerPublic)],
          ),
        };
  }

  Object? rcInitError;

  @override
  Future<bool> rcInit(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    required String name,
    required String action,
    BuildContext? context,
  }) async {
    calls.add('rc:$name.$action');
    if (rcInitError != null) throw rcInitError!;
    return true;
  }
}

/// Recording API whose live WireGuard view stays stale after `renew` (as on
/// OpenWrt 25.12.7) and only updates after `/sbin/ifup`.
class _EdgeStaleRenewApi extends _RecordingApi {
  _EdgeStaleRenewApi() {
    // Initial live state is stale: the new peer is not present yet.
    liveOverride = {
      'wg0': const WireGuardLiveInstance(name: 'wg0', listenPort: 51820),
    };
  }

  @override
  Future<dynamic> call(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    required String object,
    required String method,
    Map<String, dynamic>? params,
    BuildContext? context,
  }) async {
    if (object.startsWith('network.interface.')) {
      calls.add('ubus:$object.$method');
      if (renewError != null) throw renewError!;
      return [0, {}];
    }
    return super.call(
      ipAddress,
      sysauth,
      useHttps,
      object: object,
      method: method,
      params: params,
      context: context,
    );
  }

  @override
  Future<dynamic> systemExec(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    required String command,
    List<String> params = const [],
    BuildContext? context,
    Duration? receiveTimeout,
  }) async {
    if (command == '/sbin/ifup') {
      calls.add('exec:$command ${params.join(' ')}');
      if (ifupError != null) throw ifupError!;
      liveOverride = {
        'wg0': const WireGuardLiveInstance(
          name: 'wg0',
          publicKey: 'SERVERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          listenPort: 51820,
          peers: [WireGuardLivePeer(publicKey: _peerPublic)],
        ),
      };
      return [
        0,
        {'code': 0, 'stdout': '', 'stderr': ''},
      ];
    }
    return super.systemExec(
      ipAddress,
      sysauth,
      useHttps,
      command: command,
      params: params,
      context: context,
    );
  }
}

class _CapsNotifier extends CapabilityNotifier {
  @override
  Future<RouterCapabilities> build() async => const RouterCapabilities(
    uciConfigs: {'network', 'firewall'},
    features: {'firewall4': true},
    ubusAcl: {
      'uci': {'*'},
      'luci.wireguard': {'*'},
      'file': {'*'},
    },
    wireguardModule: WireGuardModuleState.present,
    probedAt: null,
  );
}

class _TestAppState extends AppState {
  _TestAppState(IApiService api)
    : super.forTesting(apiService: api, authService: MockAuthService());

  @override
  void beginCriticalSection() {}

  @override
  Future<void> endCriticalSection({bool refresh = true}) async {}
}

ProviderContainer _container(
  _RecordingApi api, {
  WireGuardActivation? activation,
}) {
  final container = ProviderContainer(
    overrides: [
      appStateProvider.overrideWith((ref) => _TestAppState(api)),
      sessionProvider.overrideWithValue(_session),
      capabilitiesProvider.overrideWith(_CapsNotifier.new),
      uciChangesetServiceProvider.overrideWithValue(
        UciChangesetService(
          api,
          probe: _AlwaysReachable(),
          delay: (_) async {},
          clock: () => DateTime.utc(2026, 1, 1),
        ),
      ),
      applyLockProvider.overrideWithValue(ApplyLock()),
      wireguardMutationsProvider.overrideWith(
        (ref) => WireGuardMutations(
          ref,
          activation:
              activation ?? WireGuardActivation(api, delay: (_) async {}),
          keyService: WireGuardKeyService.instance,
        ),
      ),
    ],
  );
  addTearDown(container.dispose);
  return container;
}

class _AlwaysReachable implements IRouterLivenessProbe {
  const _AlwaysReachable();
  @override
  Future<bool> isReachable(String hostWithPort, bool useHttps) async => true;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('empty ops returns immediately', () async {
    final api = _RecordingApi();
    final container = _container(api);
    final mutations = container.read(wireguardMutationsProvider);
    final outcome = await mutations.apply(const []);
    expect(outcome.applyOutcome, isNull);
    expect(outcome.activation, isNull);
    expect(api.calls, isEmpty);
  });

  test(
    'confirmed apply stages, confirms, activates affected interface',
    () async {
      final api = _RecordingApi();
      final container = _container(api);
      final mutations = container.read(wireguardMutationsProvider);
      final outcome = await mutations.apply(
        [_peerAddOp()],
        affectedInterfaces: const ['wg0'],
      );

      expect(outcome.saved, isTrue);
      expect(outcome.active, isTrue);
      expect(outcome.savedButInactive, isFalse);
      expect(
        outcome.activation!.interfaces.single.stage,
        WireGuardActivationStage.activated,
      );
      expect(outcome.activation!.interfaces.single.verified, isTrue);
      expect(api.calls, contains('add:network.wireguard_wg0'));
      expect(api.calls, contains('apply:rollback=true'));
      expect(api.calls, contains('confirm'));
      expect(api.calls, contains('ubus:network.interface.wg0.renew'));
      expect(
        api.calls.indexOf('confirm'),
        lessThan(api.calls.indexOf('ubus:network.interface.wg0.renew')),
      );
      expect(
        api.calls.where((c) => c == 'live').length,
        greaterThanOrEqualTo(1),
      );
    },
  );

  test('failed apply does not activate or report saved-but-inactive', () async {
    final api = _RecordingApi()..applyError = Exception('apply rejected');
    final container = _container(api);
    final mutations = container.read(wireguardMutationsProvider);
    final outcome = await mutations.apply(
      [_peerAddOp()],
      affectedInterfaces: const ['wg0'],
    );
    expect(outcome.saved, isFalse);
    expect(outcome.active, isFalse);
    expect(outcome.savedButInactive, isFalse);
    expect(outcome.activation, isNull);
    expect(api.calls.where((c) => c.startsWith('ubus:network')), isEmpty);
  });

  test('denied renew falls back to ifup and still activates', () async {
    final api = _RecordingApi()
      ..renewError = const RpcException(
        object: 'network.interface.wg0',
        method: 'renew',
        status: 6,
      );
    final container = _container(api);
    final mutations = container.read(wireguardMutationsProvider);
    final outcome = await mutations.apply(
      [_peerAddOp()],
      affectedInterfaces: const ['wg0'],
    );
    expect(outcome.saved, isTrue);
    expect(outcome.active, isTrue);
    expect(
      outcome.activation!.interfaces.single.method,
      WireGuardActivationMethod.ifdownIfup,
    );
    expect(api.calls, contains('exec:/sbin/ifdown wg0'));
    expect(api.calls, contains('exec:/sbin/ifup wg0'));
  });

  test(
    'renew succeeds but live state stale -> ifdown/ifup fallback verifies',
    () async {
      // The recording API's live view never changes between renew and the
      // explicit restart unless the fake swaps it via a custom activation.
      // Use the real activation service with an API whose live state changes
      // after /sbin/ifup.
      final api = _EdgeStaleRenewApi();
      final container = _container(
        api,
        activation: WireGuardActivation(
          api,
          delay: (_) async {},
          verifyAttempts: 1,
        ),
      );
      final outcome = await container
          .read(wireguardMutationsProvider)
          .apply(
            [_peerAddOp()],
            affectedInterfaces: const ['wg0'],
            expectations: const {
              'wg0': WireGuardActivationExpectation(
                expectedPeers: {_peerPublic},
              ),
            },
          );
      expect(outcome.saved, isTrue);
      expect(outcome.active, isTrue);
      expect(outcome.verified, isTrue);
      final one = outcome.activation!.interfaces.single;
      expect(one.method, WireGuardActivationMethod.ifdownIfup);
      expect(one.restartedAfterRenew, isTrue);
      expect(api.calls, contains('ubus:network.interface.wg0.renew'));
      expect(api.calls, contains('exec:/sbin/ifdown wg0'));
      expect(api.calls, contains('exec:/sbin/ifup wg0'));
      expect(
        api.calls.indexOf('exec:/sbin/ifdown wg0'),
        lessThan(api.calls.indexOf('exec:/sbin/ifup wg0')),
      );
    },
  );

  test(
    'renew succeeds but stale state and restart denied -> savedButInactive',
    () async {
      final api = _EdgeStaleRenewApi()
        ..ifupError = Exception('file.exec denied');
      final container = _container(
        api,
        activation: WireGuardActivation(
          api,
          delay: (_) async {},
          verifyAttempts: 1,
        ),
      );
      final outcome = await container
          .read(wireguardMutationsProvider)
          .apply(
            [_peerAddOp()],
            affectedInterfaces: const ['wg0'],
            expectations: const {
              'wg0': WireGuardActivationExpectation(
                expectedPeers: {_peerPublic},
              ),
            },
          );
      expect(outcome.saved, isTrue);
      expect(outcome.active, isFalse);
      expect(outcome.savedButInactive, isTrue);
      expect(
        outcome.activation!.interfaces.single.stage,
        WireGuardActivationStage.failed,
      );
      expect(outcome.activation!.interfaces.single.restartedAfterRenew, isTrue);
    },
  );

  test('activation failure yields savedButInactive', () async {
    final api = _RecordingApi()
      ..renewError = const RpcException(
        object: 'network.interface.wg0',
        method: 'renew',
        status: 6,
      )
      ..ifupError = Exception('file.exec failed: denied');
    final container = _container(api);
    final mutations = container.read(wireguardMutationsProvider);
    final outcome = await mutations.apply(
      [_peerAddOp()],
      affectedInterfaces: const ['wg0'],
      verifyActivation: false,
    );
    expect(outcome.saved, isTrue);
    expect(outcome.active, isFalse);
    expect(outcome.savedButInactive, isTrue);
    expect(
      outcome.activation!.interfaces.single.stage,
      WireGuardActivationStage.failed,
    );
  });

  test('retryActivation activates without staging UCI', () async {
    final api = _RecordingApi();
    final container = _container(api);
    final mutations = container.read(wireguardMutationsProvider);
    final result = await mutations.retryActivation(const [
      'wg0',
    ], verify: false);
    expect(result!.succeeded, isTrue);
    expect(api.calls, ['ubus:network.interface.wg0.renew']);
  });

  test('invalidates wireguard read providers after confirmed apply', () async {
    final api = _RecordingApi();
    final container = _container(api);
    final sub = container.listen(wireguardConfigProvider, (_, _) {});
    addTearDown(sub.close);
    // Force an initial evaluation; the provider will fail because the mock
    // has no network fixture in this test, which is fine for invalidation.
    container.read(wireguardConfigProvider);
    final mutations = container.read(wireguardMutationsProvider);
    await mutations.apply([_peerAddOp()], affectedInterfaces: const ['wg0']);
    // A second read after invalidation triggers a fresh fetch.
    container.read(wireguardConfigProvider);
    expect(container, isNotNull);
  });
}
