import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/models/firewall_config.dart';
import 'package:luci_mobile/models/router_capabilities.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/services/firewall_planner.dart';
import 'package:luci_mobile/services/interfaces/api_service_interface.dart';
import 'package:luci_mobile/services/mock_api_service.dart';
import 'package:luci_mobile/services/mock_auth_service.dart';
import 'package:luci_mobile/services/router_liveness_probe.dart';
import 'package:luci_mobile/services/uci_changeset_service.dart';
import 'package:luci_mobile/services/wireguard_planner.dart';
import 'package:luci_mobile/state/app_state.dart';
import 'package:luci_mobile/state/app_state_provider.dart';
import 'package:luci_mobile/state/apply_lock.dart';
import 'package:luci_mobile/state/feature_providers.dart';
import 'package:luci_mobile/state/router_session.dart';
import 'package:luci_mobile/state/wireguard_notifier.dart';

const _session = RouterSession(
  routerId: 'r1',
  ipAddress: '192.168.1.1',
  sysauth: 'sid',
  useHttps: false,
  token: 1,
);

const _serverPrivate = 'SERVERprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _serverPrivateClamped = 'SERVERprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAEA=';

WireGuardTunnel _tunnel({
  String name = 'wgtest0',
  String? section = 'wgtest0',
  String? device = 'wgtest0',
  List<WireGuardPeerStatus> peers = const [],
  List<String> addresses = const ['10.99.99.1/24'],
}) => WireGuardTunnel(
  name: name,
  section: section,
  device: device,
  description: 'Test VPN',
  privateKey: _serverPrivate,
  listenPort: 51829,
  addresses: addresses,
  peers: peers,
);

const _ownedZone = FirewallZone(
  section: 'luci_mobile_wg_wgtest0',
  name: 'luci_mobile_wg_wgtest0',
  input: 'ACCEPT',
  output: 'ACCEPT',
  forward: 'ACCEPT',
  masq: true,
  networks: ['wgtest0'],
  ownedByApp: true,
);

const _createForm = WireGuardTunnelForm(
  name: 'wgtest0',
  description: 'Test VPN',
  listenPort: 51829,
  addresses: ['10.99.99.1/24'],
  mtu: 1420,
  fwmark: '0x100',
  privateKey: _serverPrivate,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('mock integration round-trip', () {
    test(
      'create tunnel, verify, then delete through mock API + changeset',
      () async {
        final api = MockApiService();
        final changeset = UciChangesetService(
          api,
          probe: const _AlwaysReachable(),
          delay: (_) async {},
        );
        // Stage a create batch like WireGuardMutations.createTunnel does.
        final networkRaw = await api.uciGetAll(
          'h',
          't',
          false,
          config: 'network',
        );
        final firewallRaw = await api.uciGetAll(
          'h',
          't',
          false,
          config: 'firewall',
        );
        final networkValues = Map<String, dynamic>.from(
          (networkRaw as List)[1]['values'] as Map,
        );
        final firewallValues = Map<String, dynamic>.from(
          (firewallRaw as List)[1]['values'] as Map,
        );
        final config = WireGuardConfig.parse(networkValues);
        final zones = FirewallPlanner.zones(firewallValues);
        expect(zones.any((z) => z.name == 'lan'), isTrue);

        final plan = WireGuardPlanner.planCreateTunnel(
          config: config,
          form: _createForm,
          zone: const WireGuardZoneChoice.owned(),
          zones: zones,
          takenNetworkSections: networkValues.keys.toSet(),
          takenFirewallSections: firewallValues.keys.toSet(),
        );
        final staged = await changeset.stage(_session, plan.operations);
        expect(staged.sections[0], 'wgtest0');
        final outcome = await changeset.apply(
          _session,
          mode: ApplyMode.unchecked,
          ours: {for (final op in plan.operations) op.config},
          baseline: staged.baseline,
          writtenKeys: staged.writtenKeys,
          ownedSections: staged.ownedSections,
        );
        expect(outcome.phase, ApplyPhase.confirmed);

        // Config reflects the new tunnel and zone.
        final afterNet = Map<String, dynamic>.from(
          ((await api.uciGetAll('h', 't', false, config: 'network'))
                  as List)[1]['values']
              as Map,
        );
        expect(afterNet['wgtest0'], isNotNull);
        expect(afterNet['wgtest0']['.type'], 'interface');
        expect(afterNet['wgtest0']['proto'], 'wireguard');
        expect(afterNet['wgtest0']['private_key'], _serverPrivateClamped);
        expect(afterNet['wgtest0']['addresses'], ['10.99.99.1/24']);
        final afterFw = Map<String, dynamic>.from(
          ((await api.uciGetAll('h', 't', false, config: 'firewall'))
                  as List)[1]['values']
              as Map,
        );
        expect(afterFw['luci_mobile_wg_wgtest0'], isNotNull);
        expect(afterFw['luci_mobile_wg_wgtest0']['.type'], 'zone');
        expect(afterFw['luci_mobile_wg_wgtest0']['network'], ['wgtest0']);
        // Existing zones untouched.
        expect(
          FirewallPlanner.zones(afterFw)
              .firstWhere((z) => z.section == 'cfg02dc81')
              .networks,
          ['lan'],
        );

        // On 25.12.7 `renew` returns success without applying the new
        // tunnel; the explicit `/sbin/ifup` fallback makes it live.
        final renewBefore = await api.call(
          'h',
          't',
          false,
          object: 'network.interface.wgtest0',
          method: 'renew',
        );
        expect(renewBefore[0], 0);
        final stale = await api.fetchWireGuardInstances(
          ipAddress: 'h',
          sysauth: 't',
          useHttps: false,
        );
        expect(stale.containsKey('wgtest0'), isFalse);
        await api.systemExec(
          'h',
          't',
          false,
          command: '/sbin/ifup',
          params: const ['wgtest0'],
        );
        final live = await api.fetchWireGuardInstances(
          ipAddress: 'h',
          sysauth: 't',
          useHttps: false,
        );
        expect(live.containsKey('wgtest0'), isTrue);
        expect(live['wgtest0']!.listenPort, 51829);

        // Delete the tunnel through the planner + changeset again.
        final tunnels = WireGuardConfig.parse(afterNet).tunnels;
        final created = tunnels.firstWhere((t) => t.name == 'wgtest0');
        final deletePlan = WireGuardPlanner.planDeleteTunnel(
          tunnel: created,
          networkValues: afterNet,
          zones: FirewallPlanner.zones(afterFw),
        );
        final stagedDelete = await changeset.stage(
          _session,
          deletePlan.operations,
        );
        final deleteOutcome = await changeset.apply(
          _session,
          mode: ApplyMode.unchecked,
          ours: {for (final op in deletePlan.operations) op.config},
          baseline: stagedDelete.baseline,
          writtenKeys: stagedDelete.writtenKeys,
          ownedSections: stagedDelete.ownedSections,
        );
        expect(deleteOutcome.phase, ApplyPhase.confirmed);

        final finalNet = Map<String, dynamic>.from(
          ((await api.uciGetAll('h', 't', false, config: 'network'))
                  as List)[1]['values']
              as Map,
        );
        expect(finalNet.containsKey('wgtest0'), isFalse);
        final finalFw = Map<String, dynamic>.from(
          ((await api.uciGetAll('h', 't', false, config: 'firewall'))
                  as List)[1]['values']
              as Map,
        );
        expect(finalFw.containsKey('luci_mobile_wg_wgtest0'), isFalse);
        expect(
          FirewallPlanner.zones(finalFw)
              .firstWhere((z) => z.section == 'cfg02dc81')
              .networks,
          ['lan'],
        );
      },
    );

    test(
      'existing-zone create adds membership and delete restores original list',
      () async {
        final api = MockApiService();
        final firewallRaw = await api.uciGetAll(
          'h',
          't',
          false,
          config: 'firewall',
        );
        final firewallValues = Map<String, dynamic>.from(
          (firewallRaw as List)[1]['values'] as Map,
        );
        final zones = FirewallPlanner.zones(firewallValues);
        final lan = zones.firstWhere((z) => z.name == 'lan');
        final originalNetworks = List<String>.from(lan.networks);

        final plan = WireGuardPlanner.planCreateTunnel(
          config: WireGuardConfig.empty,
          form: _createForm,
          zone: WireGuardZoneChoice.existingConfirmed(lan.section),
          zones: zones,
          takenFirewallSections: firewallValues.keys.toSet(),
        );
        final changeset = UciChangesetService(
          api,
          probe: const _AlwaysReachable(),
          delay: (_) async {},
        );
        final staged = await changeset.stage(_session, plan.operations);
        await changeset.apply(
          _session,
          mode: ApplyMode.unchecked,
          ours: {'network', 'firewall'},
          baseline: staged.baseline,
          writtenKeys: staged.writtenKeys,
          ownedSections: staged.ownedSections,
        );
        final afterFw = Map<String, dynamic>.from(
          ((await api.uciGetAll('h', 't', false, config: 'firewall'))
                  as List)[1]['values']
              as Map,
        );
        final lanAfter = FirewallPlanner.zones(afterFw)
            .firstWhere((z) => z.name == 'lan');
        expect(lanAfter.networks, [...originalNetworks, 'wgtest0']);

        final deletePlan = WireGuardPlanner.planDeleteTunnel(
          tunnel: _tunnel(),
          zones: FirewallPlanner.zones(afterFw),
        );
        final stagedDel = await changeset.stage(
          _session,
          deletePlan.operations,
        );
        await changeset.apply(
          _session,
          mode: ApplyMode.unchecked,
          ours: {'network', 'firewall'},
          baseline: stagedDel.baseline,
          writtenKeys: stagedDel.writtenKeys,
          ownedSections: stagedDel.ownedSections,
        );
        final finalFw = Map<String, dynamic>.from(
          ((await api.uciGetAll('h', 't', false, config: 'firewall'))
                  as List)[1]['values']
              as Map,
        );
        final lanFinal = FirewallPlanner.zones(finalFw)
            .firstWhere((z) => z.name == 'lan');
        expect(lanFinal.networks, originalNetworks);
      },
    );

    test('mock activation surfaces created tunnel in live status', () async {
      final api = MockApiService();
      // Seed the overlay, then apply a create batch.
      await api.uciGetAll('h', 't', false, config: 'network');
      final plan = WireGuardPlanner.planCreateTunnel(
        config: WireGuardConfig.empty,
        form: _createForm,
        zone: const WireGuardZoneChoice.none(),
      );
      final changeset = UciChangesetService(
        api,
        probe: const _AlwaysReachable(),
        delay: (_) async {},
      );
      final staged = await changeset.stage(_session, plan.operations);
      await changeset.apply(
        _session,
        mode: ApplyMode.unchecked,
        ours: {'network'},
        baseline: staged.baseline,
        writtenKeys: staged.writtenKeys,
        ownedSections: staged.ownedSections,
      );
      // `renew` succeeds but does not apply the new tunnel on 25.12.7; the
      // explicit ifup fallback (activation service) makes it live.
      final renew = await api.call(
        'h',
        't',
        false,
        object: 'network.interface.wgtest0',
        method: 'renew',
      );
      expect(renew[0], 0);
      final stale = await api.fetchWireGuardInstances(
        ipAddress: 'h',
        sysauth: 't',
        useHttps: false,
      );
      expect(stale.containsKey('wgtest0'), isFalse);
      await api.systemExec(
        'h',
        't',
        false,
        command: '/sbin/ifup',
        params: const ['wgtest0'],
      );
      final live = await api.fetchWireGuardInstances(
        ipAddress: 'h',
        sysauth: 't',
        useHttps: false,
      );
      expect(live['wgtest0']?.listenPort, 51829);
      // Existing wg0 fixture remains live too.
      expect(live.containsKey('wg0'), isTrue);
    });
  });

  group('cross-config foreign-change refusal', () {
    test(
      'foreign pending network change blocks a network+firewall batch',
      () async {
        final api = _RecordingChangesetApi();
        final changeset = UciChangesetService(
          api,
          probe: const _AlwaysReachable(),
          delay: (_) async {},
        );
        api.changes = {
          'network': [
            ['set', 'lan', 'ipaddr', '192.168.99.1'],
          ],
        };
        final plan = WireGuardPlanner.planCreateTunnel(
          config: WireGuardConfig.empty,
          form: _createForm,
          zone: const WireGuardZoneChoice.owned(),
        );
        final staged = await changeset.stage(_session, plan.operations);
        final outcome = await changeset.apply(
          _session,
          mode: ApplyMode.unchecked,
          ours: {for (final op in plan.operations) op.config},
          baseline: staged.baseline,
          writtenKeys: staged.writtenKeys,
          ownedSections: staged.ownedSections,
        );
        expect(outcome.phase, ApplyPhase.failed);
        expect(outcome.reason, RollbackReason.foreignChanges);
        expect(outcome.foreign.configs, {'network'});
        // Our firewall staging was backed out; the foreign network change is left.
        expect(api.calls.any((c) => c.startsWith('revert firewall')), isTrue);
        expect(api.calls.any((c) => c.startsWith('revert network')), isFalse);
        expect(api.calls.any((c) => c.startsWith('apply')), isFalse);
      },
    );

    test(
      'foreign pending firewall change blocks a network+firewall batch',
      () async {
        final api = _RecordingChangesetApi();
        final changeset = UciChangesetService(
          api,
          probe: const _AlwaysReachable(),
          delay: (_) async {},
        );
        api.changes = {
          'firewall': [
            ['set', 'cfg02dc81', 'enabled', '0'],
          ],
        };
        final plan = WireGuardPlanner.planCreateTunnel(
          config: WireGuardConfig.empty,
          form: _createForm,
          zone: const WireGuardZoneChoice.owned(),
        );
        final staged = await changeset.stage(_session, plan.operations);
        final outcome = await changeset.apply(
          _session,
          mode: ApplyMode.unchecked,
          ours: {for (final op in plan.operations) op.config},
          baseline: staged.baseline,
          writtenKeys: staged.writtenKeys,
          ownedSections: staged.ownedSections,
        );
        expect(outcome.phase, ApplyPhase.failed);
        expect(outcome.reason, RollbackReason.foreignChanges);
        expect(outcome.foreign.configs, {'firewall'});
        expect(api.calls.any((c) => c.startsWith('revert network')), isTrue);
        expect(api.calls.any((c) => c.startsWith('revert firewall')), isFalse);
      },
    );

    test('a foreign config not in the batch (dhcp) still blocks cross-config apply', () async {
      final api = _RecordingChangesetApi();
      final changeset = UciChangesetService(
        api,
        probe: const _AlwaysReachable(),
        delay: (_) async {},
      );
      api.changes = {
        'dhcp': [
          ['set', 'lan', 'start', '100'],
        ],
      };
      final plan = WireGuardPlanner.planCreateTunnel(
        config: WireGuardConfig.empty,
        form: _createForm,
        zone: const WireGuardZoneChoice.owned(),
      );
      final staged = await changeset.stage(_session, plan.operations);
      final outcome = await changeset.apply(
        _session,
        mode: ApplyMode.unchecked,
        ours: {for (final op in plan.operations) op.config},
        baseline: staged.baseline,
        writtenKeys: staged.writtenKeys,
        ownedSections: staged.ownedSections,
      );
      expect(outcome.phase, ApplyPhase.failed);
      expect(outcome.reason, RollbackReason.foreignChanges);
      expect(outcome.foreign.configs, {'dhcp'});
    });

    test(
      'delete batch is also refused over foreign pending network rows',
      () async {
        final api = _RecordingChangesetApi();
        final changeset = UciChangesetService(
          api,
          probe: const _AlwaysReachable(),
          delay: (_) async {},
        );
        api.changes = {
          'network': [
            ['set', 'wg0', 'listen_port', '51821'],
          ],
        };
        final plan = WireGuardPlanner.planDeleteTunnel(
          tunnel: _tunnel(),
          zones: const [_ownedZone],
        );
        final staged = await changeset.stage(_session, plan.operations);
        final outcome = await changeset.apply(
          _session,
          mode: ApplyMode.unchecked,
          ours: {for (final op in plan.operations) op.config},
          baseline: staged.baseline,
          writtenKeys: staged.writtenKeys,
          ownedSections: staged.ownedSections,
        );
        expect(outcome.phase, ApplyPhase.failed);
        expect(outcome.reason, RollbackReason.foreignChanges);
        expect(outcome.foreign.configs, {'network'});
      },
    );
  });

  group('notifier flow against mock backend', () {
    test(
      'createTunnel + deleteTunnel round trip through WireGuardMutations',
      () async {
        final api = MockApiService();
        final container = ProviderContainer(
          overrides: [
            appStateProvider.overrideWith((ref) => _TestAppState(api)),
            sessionProvider.overrideWithValue(_session),
            capabilitiesProvider.overrideWith(_CapsNotifier.new),
            uciChangesetServiceProvider.overrideWithValue(
              UciChangesetService(
                api,
                probe: const _AlwaysReachable(),
                delay: (_) async {},
              ),
            ),
            applyLockProvider.overrideWithValue(ApplyLock()),
          ],
        );
        addTearDown(container.dispose);
        final mutations = container.read(wireguardMutationsProvider);
        final outcome = await mutations.createTunnel(
          form: _createForm,
          zone: const WireGuardZoneChoice.owned(),
          verifyActivation: false,
        );
        expect(outcome.saved, isTrue);
        expect(outcome.active, isTrue);
        expect(outcome.tunnelPlan!.zoneSection, 'luci_mobile_wg_wgtest0');

        // Reload config from the mock overlay to confirm the tunnel exists.
        final networkRaw = await api.uciGetAll(
          'h',
          't',
          false,
          config: 'network',
        );
        final networkValues = Map<String, dynamic>.from(
          (networkRaw as List)[1]['values'] as Map,
        );
        final parsed = WireGuardConfig.parse(networkValues);
        final created = parsed.tunnels.firstWhere((t) => t.name == 'wgtest0');
        expect(created.addresses, ['10.99.99.1/24']);
        expect(created.listenPort, 51829);

        final deleteOutcome = await mutations.deleteTunnel(tunnel: created);
        expect(deleteOutcome.saved, isTrue);
        expect(deleteOutcome.active, isTrue);
        final afterNet = Map<String, dynamic>.from(
          ((await api.uciGetAll('h', 't', false, config: 'network'))
                  as List)[1]['values']
              as Map,
        );
        expect(
          WireGuardConfig.parse(afterNet).tunnels
              .where((t) => t.name == 'wgtest0'),
          isEmpty,
        );
        final afterFw = Map<String, dynamic>.from(
          ((await api.uciGetAll('h', 't', false, config: 'firewall'))
                  as List)[1]['values']
              as Map,
        );
        expect(afterFw.containsKey('luci_mobile_wg_wgtest0'), isFalse);
        // User zones still there.
        expect(afterFw.containsKey('cfg02dc81'), isTrue);
        expect(afterFw.containsKey('cfg03dc81'), isTrue);
      },
    );
  });
}

class _AlwaysReachable implements IRouterLivenessProbe {
  const _AlwaysReachable();
  @override
  Future<bool> isReachable(String hostWithPort, bool useHttps) async => true;
}

class _RecordingChangesetApi extends MockApiService {
  final List<String> calls = [];
  Map<String, List<List<String>>> changes = {};

  @override
  Future<Map<String, List<List<String>>>> uciChanges(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    String? config,
    BuildContext? context,
  }) async {
    calls.add('changes');
    if (config != null) {
      final rows = changes[config];
      if (rows == null || rows.isEmpty) return {};
      return {
        config: [for (final r in rows) List<String>.from(r)],
      };
    }
    return changes;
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
    calls.add('set $config.$section ${values.keys.join(',')}');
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
    calls.add('add $config $type');
    return [
      0,
      {'section': name ?? 'cfg0a1b2c'},
    ];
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
    calls.add('delete $config.$section${option == null ? '' : '.$option'}');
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
    calls.add('revert $config');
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
    calls.add('apply rollback=$rollback timeout=$timeoutSeconds');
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
    return [0, 'success'];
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
