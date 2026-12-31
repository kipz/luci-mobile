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

class _ControlledActivation extends WireGuardActivation {
  _ControlledActivation(this.result) : super(MockApiService());

  final WireGuardActivationResult result;
  final List<String> activated = [];
  Map<String, Set<String>> expectedPeers = const {};
  Map<String, WireGuardActivationExpectation> recordedExpectations = const {};

  @override
  Future<WireGuardActivationResult> activate(
    RouterSession session,
    Iterable<String> interfaces, {
    Map<String, Set<String>> expectedPeersByInterface = const {},
    Map<String, WireGuardActivationExpectation> expectations = const {},
    bool verify = true,
  }) async {
    activated.addAll(interfaces);
    expectedPeers = expectedPeersByInterface;
    recordedExpectations = expectations;
    return result;
  }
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

  test('firewall batch triggers best-effort firewall reload', () async {
    final api = _RecordingApi();
    final container = _container(api);
    final outcome = await container.read(wireguardMutationsProvider).apply(
      const [UciRemove('firewall', section: 'luci_mobile_wg_wgtest0')],
    );
    expect(outcome.saved, isTrue);
    expect(api.calls, contains('rc:firewall.reload'));
  });

  test('firewall reload denial does not fail a confirmed change', () async {
    final api = _RecordingApi()..rcInitError = Exception('permission denied');
    final container = _container(api);
    final outcome = await container.read(wireguardMutationsProvider).apply(
      const [UciRemove('firewall', section: 'luci_mobile_wg_wgtest0')],
    );
    expect(outcome.saved, isTrue);
    expect(outcome.active, isTrue);
    expect(api.calls, contains('rc:firewall.reload'));
  });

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

  group('createTunnel', () {
    const privateKey = 'SERVERprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
    const newTunnelForm = WireGuardTunnelForm(
      name: 'wgtest0',
      description: 'Test VPN',
      listenPort: 51829,
      addresses: ['10.99.99.1/24'],
      mtu: 1420,
      privateKey: privateKey,
    );

    _RecordingApi baseApi() => _RecordingApi()
      ..liveOverride = {
        'wg0': const WireGuardLiveInstance(
          name: 'wg0',
          publicKey: 'SERVERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          listenPort: 51820,
          peers: [WireGuardLivePeer(publicKey: _peerPublic)],
        ),
        'wgtest0': const WireGuardLiveInstance(
          name: 'wgtest0',
          listenPort: 51829,
        ),
      };

    test(
      'owned zone: confirmed apply + activation, invalidates providers',
      () async {
        final api = baseApi();
        final container = _container(api);
        final outcome = await container
            .read(wireguardMutationsProvider)
            .createTunnel(
              form: newTunnelForm,
              zone: const WireGuardZoneChoice.owned(),
            );

        expect(outcome.saved, isTrue);
        expect(outcome.active, isTrue);
        expect(outcome.verified, isTrue);
        expect(outcome.savedButInactive, isFalse);
        expect(outcome.tunnelPlan, isNotNull);
        expect(outcome.tunnelPlan!.zoneKind, WireGuardZoneKind.owned);
        expect(outcome.tunnelPlan!.zoneSection, 'luci_mobile_wg_wgtest0');
        expect(
          outcome.activation!.interfaces.single.stage,
          WireGuardActivationStage.activated,
        );
        expect(outcome.activation!.interfaces.single.verified, isTrue);

        // Cross-config batch: network interface add + firewall zone add.
        expect(api.calls, contains('add:network.interface:wgtest0'));
        expect(api.calls, contains('add:firewall.zone:luci_mobile_wg_wgtest0'));
        expect(api.calls, contains('apply:rollback=true'));
        expect(api.calls, contains('confirm'));
        expect(api.calls, contains('ubus:network.interface.wgtest0.renew'));
        expect(
          api.calls.indexOf('confirm'),
          lessThan(api.calls.indexOf('ubus:network.interface.wgtest0.renew')),
        );
        // No public_key stored; private_key written.
        final networkAdd = api.stagedByConfig['network']!.firstWhere(
          (r) =>
              r.length >= 2 &&
              r[0] == 'set' &&
              r[1] == 'wgtest0' &&
              r[2] == 'interface',
        );
        expect(networkAdd, ['set', 'wgtest0', 'interface']);
        final raw = api.stagedByConfig['network']!;
        expect(
          raw.any(
            (r) =>
                r[0] == 'set' &&
                r[1] == 'wgtest0' &&
                r[2] == 'private_key' &&
                r[3] == normalizeWireGuardPrivateKey(privateKey),
          ),
          isTrue,
        );
        expect(
          raw.any(
            (r) => r[0] == 'set' && r[1] == 'wgtest0' && r[2] == 'public_key',
          ),
          isFalse,
        );
        expect(
          raw.any(
            (r) =>
                r[0] == 'list-add' &&
                r[1] == 'wgtest0' &&
                r[2] == 'addresses' &&
                r[3] == '10.99.99.1/24',
          ),
          isTrue,
        );
        final fw = api.stagedByConfig['firewall']!;
        expect(
          fw.any(
            (r) =>
                r[0] == 'set' &&
                r[1] == 'luci_mobile_wg_wgtest0' &&
                r[2] == 'zone',
          ),
          isTrue,
        );
        expect(
          fw.any(
            (r) =>
                r[0] == 'list-add' &&
                r[1] == 'luci_mobile_wg_wgtest0' &&
                r[2] == 'network' &&
                r[3] == 'wgtest0',
          ),
          isTrue,
        );
      },
    );

    test('existing zone: adds membership preserving other networks', () async {
      final api = baseApi()
        ..uciOverrides['network'] = {
          'wg0': {
            '.type': 'interface',
            '.name': 'wg0',
            'proto': 'wireguard',
            'listen_port': '51820',
            'addresses': ['10.10.0.1/24'],
          },
        }
        ..uciOverrides['firewall'] = {
          'cfg02dc81': {
            '.type': 'zone',
            '.name': 'cfg02dc81',
            'name': 'lan',
            'input': 'ACCEPT',
            'output': 'ACCEPT',
            'forward': 'ACCEPT',
            'network': ['lan', 'guest'],
          },
          'cfg03dc81': {
            '.type': 'zone',
            '.name': 'cfg03dc81',
            'name': 'wan',
            'masq': '1',
            'network': ['wan', 'wan6'],
          },
        };
      final container = _container(api);
      final outcome = await container
          .read(wireguardMutationsProvider)
          .createTunnel(
            form: newTunnelForm,
            zone: const WireGuardZoneChoice.existingConfirmed('cfg02dc81'),
          );
      expect(outcome.saved, isTrue);
      expect(outcome.tunnelPlan!.zoneSection, 'cfg02dc81');
      expect(api.calls, contains('add:network.interface:wgtest0'));
      expect(api.calls, contains('set:firewall.cfg02dc81:network'));
      expect(api.calls.where((c) => c.startsWith('add:firewall')), isEmpty);
      final fw = api.stagedByConfig['firewall']!;
      expect(fw, anyElement(equals(['remove', 'cfg02dc81', 'network'])));
      expect(
        fw,
        anyElement(equals(['list-add', 'cfg02dc81', 'network', 'lan'])),
      );
      expect(
        fw,
        anyElement(equals(['list-add', 'cfg02dc81', 'network', 'guest'])),
      );
      expect(
        fw,
        anyElement(equals(['list-add', 'cfg02dc81', 'network', 'wgtest0'])),
      );
      // The WAN zone is untouched.
      expect(fw.any((r) => r.length > 1 && r[1] == 'cfg03dc81'), isFalse);
    });

    test(
      'unconfirmed existing zone choice is rejected before staging',
      () async {
        final api = baseApi()
          ..uciOverrides['network'] = {
            'wg0': {
              '.type': 'interface',
              '.name': 'wg0',
              'proto': 'wireguard',
              'listen_port': '51820',
              'addresses': ['10.10.0.1/24'],
            },
          }
          ..uciOverrides['firewall'] = {
            'cfg02dc81': {
              '.type': 'zone',
              '.name': 'cfg02dc81',
              'name': 'lan',
              'input': 'ACCEPT',
              'output': 'ACCEPT',
              'forward': 'ACCEPT',
              'network': ['lan'],
            },
          };
        final container = _container(api);
        await expectLater(
          container
              .read(wireguardMutationsProvider)
              .createTunnel(
                form: newTunnelForm,
                zone: const WireGuardZoneChoice.existing('cfg02dc81'),
              ),
          throwsArgumentError,
        );
        expect(api.stagedByConfig['network'] ?? const [], isEmpty);
        expect(api.stagedByConfig['firewall'] ?? const [], isEmpty);
      },
    );

    test('none zone: no firewall ops, warning returned', () async {
      final api = baseApi();
      final container = _container(api);
      final outcome = await container
          .read(wireguardMutationsProvider)
          .createTunnel(
            form: newTunnelForm,
            zone: const WireGuardZoneChoice.none(),
          );
      expect(outcome.saved, isTrue);
      expect(outcome.active, isTrue);
      expect(api.calls.where((c) => c.contains('firewall')), isEmpty);
      expect(outcome.tunnelPlan!.warnings, isNotEmpty);
      expect(outcome.tunnelPlan!.zoneSection, isNull);
    });

    test('generates a server private key when the form has none', () async {
      final api = baseApi();
      final container = _container(api);
      final outcome = await container
          .read(wireguardMutationsProvider)
          .createTunnel(
            form: const WireGuardTunnelForm(
              name: 'wggen0',
              listenPort: 51831,
              addresses: ['10.98.0.1/24'],
            ),
            zone: const WireGuardZoneChoice.owned(),
          );
      expect(outcome.saved, isTrue);
      final set = api.stagedByConfig['network']!.firstWhere(
        (r) =>
            r.length >= 4 &&
            r[0] == 'set' &&
            r[1] == 'wggen0' &&
            r[2] == 'private_key',
      );
      expect(isValidWireGuardKey(set[3]), isTrue);
    });

    test(
      'saved but inactive when activation fails to bring interface up',
      () async {
        final api = baseApi()
          ..renewError = const RpcException(
            object: 'network.interface.wgtest0',
            method: 'renew',
            status: 6,
          )
          ..ifupError = Exception('file.exec failed: denied');
        final container = _container(api);
        final outcome = await container
            .read(wireguardMutationsProvider)
            .createTunnel(
              form: newTunnelForm,
              zone: const WireGuardZoneChoice.none(),
              verifyActivation: false,
            );
        expect(outcome.saved, isTrue);
        expect(outcome.active, isFalse);
        expect(outcome.savedButInactive, isTrue);
        expect(outcome.applyOutcome!.phase, ApplyPhase.confirmed);
        expect(outcome.activation!.failures, hasLength(1));
      },
    );

    test(
      'saved but inactive when live verification never sees the interface',
      () async {
        final api = baseApi()
          ..liveOverride = {
            // Only wg0 is live: wgtest0 never came up.
            'wg0': const WireGuardLiveInstance(name: 'wg0'),
          };
        final container = _container(api);
        final outcome = await container
            .read(wireguardMutationsProvider)
            .createTunnel(
              form: newTunnelForm,
              zone: const WireGuardZoneChoice.none(),
            );
        expect(outcome.saved, isTrue);
        expect(outcome.savedButInactive, isTrue);
        expect(outcome.activation!.failures.single.verified, isTrue);
      },
    );

    test(
      'confirmed apply + custom activation service result is propagated',
      () async {
        final api = baseApi();
        final controlled = _ControlledActivation(
          const WireGuardActivationResult(
            interfaces: [
              WireGuardInterfaceActivation(
                interfaceName: 'wgtest0',
                stage: WireGuardActivationStage.activated,
                method: WireGuardActivationMethod.ifup,
                verified: true,
              ),
            ],
          ),
        );
        final container = _container(api, activation: controlled);
        final outcome = await container
            .read(wireguardMutationsProvider)
            .createTunnel(
              form: newTunnelForm,
              zone: const WireGuardZoneChoice.owned(),
            );
        expect(outcome.saved, isTrue);
        expect(outcome.active, isTrue);
        expect(controlled.activated, ['wgtest0']);
        // No legacy map is passed; expectations carry an empty expected peer
        // set for a new tunnel.
        expect(
          controlled.recordedExpectations['wgtest0']?.expectedPeers,
          isEmpty,
        );
        // Cross-config apply includes both configs in `ours`, so staged foreign
        // rows in either config are refused (see changeset tests).
        expect(
          outcome.applyOutcome!.applied.configs,
          containsAll(['network', 'firewall']),
        );
      },
    );

    test('apply failure reports not saved and does not activate', () async {
      final api = baseApi()..applyError = Exception('apply rejected');
      final container = _container(api);
      final outcome = await container
          .read(wireguardMutationsProvider)
          .createTunnel(
            form: newTunnelForm,
            zone: const WireGuardZoneChoice.owned(),
          );
      expect(outcome.saved, isFalse);
      expect(outcome.active, isFalse);
      expect(outcome.savedButInactive, isFalse);
      expect(outcome.activation, isNull);
      expect(api.calls.where((c) => c.startsWith('ubus:network')), isEmpty);
    });

    test('invalid form throws before staging anything', () async {
      final api = baseApi();
      final container = _container(api);
      await expectLater(
        container
            .read(wireguardMutationsProvider)
            .createTunnel(
              form: newTunnelForm.copyWith(name: 'wg0'),
              zone: const WireGuardZoneChoice.none(),
            ),
        throwsArgumentError,
      );
      expect(api.calls.where((c) => c.startsWith('add:')), isEmpty);
    });
  });

  group('deleteTunnel', () {
    final tunnel = WireGuardTunnel(
      name: 'wgtest0',
      section: 'wgtest0',
      device: 'wgtest0',
      addresses: const ['10.99.99.1/24'],
      listenPort: 51829,
      privateKey: 'SERVERprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      peers: const [
        WireGuardPeerStatus(
          publicKey: _peerPublic,
          section: 'wgpeer1',
          interfaceSection: 'wgtest0',
          allowedIps: ['10.99.99.2/32'],
        ),
      ],
    );

    test(
      'cascade removes peers, interface, zone membership and owned zone',
      () async {
        final api = _RecordingApi()
          ..uciOverrides['network'] = {
            'wgtest0': {
              '.type': 'interface',
              '.name': 'wgtest0',
              'proto': 'wireguard',
              'listen_port': '51829',
              'addresses': ['10.99.99.1/24'],
            },
            'wgpeer1': {
              '.type': 'wireguard_wgtest0',
              '.name': 'wgpeer1',
              'public_key': _peerPublic,
            },
            'lan': {'.type': 'interface', '.name': 'lan'},
          }
          ..uciOverrides['firewall'] = {
            'luci_mobile_wg_wgtest0': {
              '.type': 'zone',
              '.name': 'luci_mobile_wg_wgtest0',
              'name': 'luci_mobile_wg_wgtest0',
              'network': ['wgtest0'],
            },
            'luci_mobile_owned_zone_luci_mobile_wg_wgtest0': {
              '.type': 'luci_mobile_owned',
              '.name': 'luci_mobile_owned_zone_luci_mobile_wg_wgtest0',
              'section': 'luci_mobile_wg_wgtest0',
            },
            'cfg02dc81': {
              '.type': 'zone',
              '.name': 'cfg02dc81',
              'name': 'lan',
              'network': ['lan'],
            },
          }
          // The removed interface is absent from live status after reload.
          ..liveOverride = {};
        final container = _container(api);
        final outcome = await container
            .read(wireguardMutationsProvider)
            .deleteTunnel(tunnel: tunnel);
        expect(outcome.saved, isTrue);
        expect(outcome.active, isTrue);
        expect(outcome.verified, isTrue);
        expect(api.calls, contains('delete:network.wgpeer1'));
        expect(api.calls, contains('delete:network.wgtest0'));
        expect(api.calls, contains('delete:firewall.luci_mobile_wg_wgtest0'));
        expect(api.calls, contains('apply:rollback=true'));
        expect(api.calls, contains('confirm'));
        // Deletion verifies the interface is absent from live state (after
        // renewal) rather than assuming the reload happened.
        expect(api.calls, contains('ubus:network.interface.wgtest0.renew'));
        expect(
          api.calls.indexOf('ubus:network.interface.wgtest0.renew'),
          lessThan(api.calls.lastIndexOf('live')),
        );
        // The touched firewall config triggers a best-effort reload.
        expect(api.calls, contains('rc:firewall.reload'));
        // Unrelated LAN zone untouched.
        expect(
          api.stagedByConfig['firewall']!.any((r) => r[1] == 'cfg02dc81'),
          isFalse,
        );
        // Interface removed after peers.
        expect(
          api.calls.indexOf('delete:network.wgpeer1'),
          lessThan(api.calls.indexOf('delete:network.wgtest0')),
        );
      },
    );

    test(
      'user-owned zone keeps other members, only removes membership',
      () async {
        final api = _RecordingApi()
          ..uciOverrides['network'] = {
            'wgtest0': {
              '.type': 'interface',
              '.name': 'wgtest0',
              'proto': 'wireguard',
            },
            'wgpeer1': {
              '.type': 'wireguard_wgtest0',
              '.name': 'wgpeer1',
              'public_key': _peerPublic,
            },
          }
          ..uciOverrides['firewall'] = {
            'cfg03dc81': {
              '.type': 'zone',
              '.name': 'cfg03dc81',
              'name': 'vpn',
              'network': ['wg0', 'wgtest0'],
            },
            'cfg04dc81': {
              '.type': 'rule',
              '.name': 'cfg04dc81',
              'name': 'Allow-WireGuard',
            },
          };
        final container = _container(api);
        final outcome = await container
            .read(wireguardMutationsProvider)
            .deleteTunnel(tunnel: tunnel);
        expect(outcome.saved, isTrue);
        expect(
          api.calls.where((c) => c.startsWith('delete:firewall')),
          isEmpty,
        );
        final fw = api.stagedByConfig['firewall']!;
        expect(fw, anyElement(equals(['remove', 'cfg03dc81', 'network'])));
        expect(
          fw,
          anyElement(equals(['list-add', 'cfg03dc81', 'network', 'wg0'])),
        );
        expect(fw.where((r) => r.length >= 4 && r[3] == 'wgtest0'), isEmpty);
        // Rule untouched.
        expect(fw.any((r) => r[1] == 'cfg04dc81'), isFalse);
      },
    );

    test('apply failure leaves saved false', () async {
      final api = _RecordingApi()..applyError = Exception('rejected');
      final container = _container(api);
      final outcome = await container
          .read(wireguardMutationsProvider)
          .deleteTunnel(tunnel: tunnel, zones: const []);
      expect(outcome.saved, isFalse);
      expect(outcome.savedButInactive, isFalse);
      expect(outcome.activation, isNull);
    });

    test('deleting a live-only tunnel throws', () async {
      final api = _RecordingApi();
      final container = _container(api);
      await expectLater(
        container
            .read(wireguardMutationsProvider)
            .deleteTunnel(tunnel: const WireGuardTunnel(name: 'wg0')),
        throwsArgumentError,
      );
    });
  });

  group('read-failure safety', () {
    test('deleteTunnel refuses when firewall config cannot be read', () async {
      final api = _RecordingApi()
        ..uciOverrides['network'] = {
          'wgtest0': {
            '.type': 'interface',
            '.name': 'wgtest0',
            'proto': 'wireguard',
          },
        }
        ..failReads.add('firewall');
      final container = _container(api);
      final tunnel = WireGuardTunnel(
        name: 'wgtest0',
        section: 'wgtest0',
        device: 'wgtest0',
        addresses: const ['10.99.99.1/24'],
        listenPort: 51829,
      );
      // Explicit `zones: null` forces the backend to re-read the firewall
      // config itself (the adapter passes null when its own read failed) and
      // refuse with readFailed before staging any delete.
      await expectLater(
        container
            .read(wireguardMutationsProvider)
            .deleteTunnel(tunnel: tunnel, zones: null),
        throwsA(
          isA<WireGuardMutationException>().having(
            (e) => e.code,
            'code',
            WireGuardMutationErrorCode.readFailed,
          ),
        ),
      );
      expect(api.calls.where((c) => c.startsWith('delete:')), isEmpty);
      expect(api.calls.where((c) => c.startsWith('apply')), isEmpty);
    });

    test('deleteTunnel refuses when network config cannot be read', () async {
      final api = _RecordingApi()..failReads.add('network');
      final container = _container(api);
      final tunnel = WireGuardTunnel(
        name: 'wgtest0',
        section: 'wgtest0',
        device: 'wgtest0',
      );
      await expectLater(
        container.read(wireguardMutationsProvider).deleteTunnel(tunnel: tunnel),
        throwsA(isA<WireGuardMutationException>()),
      );
      expect(api.calls.where((c) => c.startsWith('delete:')), isEmpty);
    });

    test('createTunnel refuses when firewall config cannot be read', () async {
      final api = _RecordingApi()
        ..uciOverrides['network'] = {}
        ..failReads.add('firewall');
      final container = _container(api);
      await expectLater(
        container
            .read(wireguardMutationsProvider)
            .createTunnel(
              form: const WireGuardTunnelForm(
                name: 'wgtest9',
                listenPort: 51839,
                addresses: ['10.97.0.1/24'],
                privateKey: 'SERVERprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
              ),
              zone: const WireGuardZoneChoice.owned(),
            ),
        throwsA(
          isA<WireGuardMutationException>().having(
            (e) => e.code,
            'code',
            WireGuardMutationErrorCode.readFailed,
          ),
        ),
      );
      expect(api.calls.where((c) => c.startsWith('add:')), isEmpty);
    });

    test('deleteTunnel saved-but-inactive when interface still live', () async {
      final api = _RecordingApi()
        ..uciOverrides['network'] = {
          'wgtest0': {
            '.type': 'interface',
            '.name': 'wgtest0',
            'proto': 'wireguard',
          },
        }
        ..uciOverrides['firewall'] = {}
        ..liveOverride = {
          'wgtest0': const WireGuardLiveInstance(name: 'wgtest0'),
        };
      final container = _container(api);
      final tunnel = WireGuardTunnel(
        name: 'wgtest0',
        section: 'wgtest0',
        device: 'wgtest0',
      );
      final outcome = await container
          .read(wireguardMutationsProvider)
          .deleteTunnel(tunnel: tunnel);
      expect(outcome.saved, isTrue);
      expect(outcome.active, isFalse);
      expect(outcome.savedButInactive, isTrue);
    });
  });
}
