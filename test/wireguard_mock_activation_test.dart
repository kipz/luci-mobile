import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/services/mock_api_service.dart';
import 'package:luci_mobile/services/router_liveness_probe.dart';
import 'package:luci_mobile/services/uci_changeset_service.dart';
import 'package:luci_mobile/services/wireguard_activation.dart';
import 'package:luci_mobile/state/router_session.dart';

const _session = RouterSession(
  routerId: 'r1',
  ipAddress: '192.168.1.1',
  sysauth: 'sid',
  useHttps: false,
  token: 1,
);

class _Reachable implements IRouterLivenessProbe {
  @override
  Future<bool> isReachable(String hostWithPort, bool useHttps) async => true;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('mock renew succeeds and ifup exec succeeds', () async {
    final api = MockApiService();
    final renew = await api.call(
      '127.0.0.1',
      'sid',
      false,
      object: 'network.interface.wg0',
      method: 'renew',
      params: const {},
    );
    expect(renew, [0, {}]);

    final ifup = await api.systemExec(
      '127.0.0.1',
      'sid',
      false,
      command: '/sbin/ifup',
      params: const ['wg0'],
    );
    expect(ifup[0], 0);
    expect(ifup[1]['code'], 0);
  });

  test('activation against mock router works end to end', () async {
    final api = MockApiService();
    final result = await WireGuardActivation(
      api,
      delay: (_) async {},
    ).activate(_session, ['wg0']);
    expect(result.interfaces.single.stage, WireGuardActivationStage.activated);
    expect(result.interfaces.single.method, WireGuardActivationMethod.renew);
  });

  test('mock renew leaves live state stale (OpenWrt 25.12.7 quirk); explicit '
      'ifdown/ifup fallback applies a peer disable and verifies', () async {
    final api = MockApiService();
    const peerKey = MockApiService.mockClient1PublicKey;
    final network = await api.uciGetAll('h', 't', false, config: 'network');
    final values = Map<String, dynamic>.from(
      (network as List)[1]['values'] as Map,
    );
    final peerSection = values.entries
        .where(
          (e) =>
              e.value is Map &&
              (e.value as Map)['.type'] == 'wireguard_wg0' &&
              (e.value as Map)['public_key'] == peerKey,
        )
        .map((e) => e.key)
        .first;

    final changeset = UciChangesetService(
      api,
      probe: _Reachable(),
      delay: (_) async {},
    );
    final staged = await changeset.stage(_session, [
      UciSet('network', section: peerSection, values: {'disabled': '1'}),
    ]);
    final applied = await changeset.apply(
      _session,
      mode: ApplyMode.unchecked,
      ours: {'network'},
      baseline: staged.baseline,
      writtenKeys: staged.writtenKeys,
      ownedSections: staged.ownedSections,
    );
    expect(applied.phase, ApplyPhase.confirmed);

    final activation =
        await WireGuardActivation(
          api,
          delay: (_) async {},
          verifyAttempts: 1,
        ).activate(
          _session,
          ['wg0'],
          expectations: const {
            'wg0': WireGuardActivationExpectation(
              expectedPeers: {MockApiService.mockClient2PublicKey},
              removedPeers: {peerKey},
            ),
          },
        );
    final one = activation.interfaces.single;
    expect(one.stage, WireGuardActivationStage.activated);
    expect(one.verified, isTrue);
    expect(one.restartedAfterRenew, isTrue);
    expect(one.method, WireGuardActivationMethod.ifdownIfup);
    final live = await api.fetchWireGuardInstances(
      ipAddress: 'h',
      sysauth: 't',
      useHttps: false,
    );
    expect(live['wg0']!.peers.where((p) => p.publicKey == peerKey), isEmpty);
  });
}
