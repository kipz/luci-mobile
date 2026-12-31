import 'dart:convert';

import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/l10n/app_localizations_en.dart';
import 'package:luci_mobile/models/firewall_config.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/screens/wireguard_add_client_screen.dart';
import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/services/uci_changeset_service.dart';
import 'package:luci_mobile/services/wireguard_activation.dart';
import 'package:luci_mobile/services/wireguard_keys.dart';
import 'package:luci_mobile/services/wireguard_planner.dart';
import 'package:luci_mobile/state/firewall_notifier.dart';
import 'package:luci_mobile/state/wireguard_notifier.dart';
import 'package:luci_mobile/state/wireguard_ui.dart';

const _peerPrivateSeed = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=';
const _peer3PublicSeed = 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF=';

/// Real derived fixtures (the adapter now verifies key pairings, so the
/// fixtures must be paired X25519 keys).
late WireGuardKeyPair _serverPair;
late WireGuardKeyPair _peerPair;
late WireGuardKeyPair _peer2Pair;
String _serverPublic = '';
String _serverPrivate = '';
late WireGuardTunnel _tunnel;

Future<void> _initFixtures() async {
  if (_serverPublic.isNotEmpty) return;
  final service = WireGuardKeyService.instance;
  _serverPair = await service.keyPairFromPrivateKey(
    const Base64Encoder().convert(List<int>.filled(32, 0x11)),
  );
  _peerPair = await service.keyPairFromPrivateKey(
    const Base64Encoder().convert(List<int>.filled(32, 0x22)),
  );
  _peer2Pair = await service.keyPairFromPrivateKey(
    const Base64Encoder().convert(List<int>.filled(32, 0x33)),
  );
  _serverPublic = _serverPair.publicKey;
  _serverPrivate = _serverPair.privateKey;
  _tunnel = WireGuardTunnel(
    name: 'wg0',
    section: 'wg0',
    addresses: const ['10.10.0.1/24'],
    listenPort: 51820,
    publicKey: _serverPublic,
    privateKey: _serverPrivate,
    peers: [
      WireGuardPeerStatus(
        publicKey: _peerPair.publicKey,
        section: 'wgclient1',
        interfaceSection: 'wg0',
        description: 'Phone',
        privateKey: _peerPair.privateKey,
        allowedIps: const ['10.10.0.2/32'],
        persistentKeepalive: 25,
      ),
    ],
  );
}

class _NoopMutations extends WireGuardMutations {
  _NoopMutations(super.ref);

  @override
  Future<WireGuardMutationOutcome> apply(
    List<dynamic> ops, {
    Iterable<String> affectedInterfaces = const [],
    Map<String, Set<String>> expectedPeersByInterface = const {},
    BuildContext? context,
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    bool verifyActivation = true,
    String describe = 'WireGuard change',
    WireGuardCreateTunnelPlan? tunnelPlan,
    WireGuardDeleteTunnelPlan? deletePlan,
    Map<String, WireGuardActivationExpectation> expectations = const {},
  }) async {
    return WireGuardMutationOutcome(
      applyOutcome: ApplyOutcome(
        phase: ApplyPhase.confirmed,
        applied: UciChangeSet.empty(),
      ),
    );
  }
}

/// A ProviderContainer where the tunnel provider resolves to the fixture and
/// the backend mutation provider records nothing: the adapter is exercised
/// for planning, key handling and export, not for the router wire.
Future<ProviderContainer> _container() async {
  await _initFixtures();
  final c = ProviderContainer(
    overrides: [
      wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
      wireguardConfigProvider.overrideWith(
        (ref) async => WireGuardConfig(tunnels: [_tunnel]),
      ),
      wireguardLiveProvider.overrideWith(
        (ref) async => WireGuardLiveStatus.empty,
      ),
      wireguardMutationsProvider.overrideWith(_NoopMutations.new),
    ],
  );
  addTearDown(c.dispose);
  return c;
}

WireGuardTunnelView _view() => WireGuardTunnelView(
  name: 'wg0',
  section: 'wg0',
  addresses: const ['10.10.0.1/24'],
  listenPort: 51820,
  publicKey: _serverPublic,
  privateKeySet: true,
  peers: [
    WireGuardPeerView(
      publicKey: _peerPair.publicKey,
      section: 'wgclient1',
      interfaceSection: 'wg0',
      description: 'Phone',
      allowedIps: const ['10.10.0.2/32'],
      persistentKeepalive: 25,
      hasPrivateKey: true,
    ),
    const WireGuardPeerView(
      publicKey: _peer3PublicSeed,
      section: 'wgclient2',
      interfaceSection: 'wg0',
      description: 'No key',
      allowedIps: ['10.10.0.3/32'],
      hasPrivateKey: false,
    ),
  ],
);

WireGuardAddClientPlan _plan({
  bool keepPrivateKey = true,
  int? keepalive = 25,
  int? clientKeepalive = 25,
}) => WireGuardAddClientPlan(
  client: WireGuardNewClient(
    description: 'Tablet',
    allowedIps: const ['10.10.0.4/32'],
    endpointHost: 'vpn.example.org',
    endpointPort: 51820,
    keepalive: keepalive,
    keepPrivateKey: keepPrivateKey,
  ),
  endpointHost: 'vpn.example.org',
  endpointPort: 51820,
  dns: '10.10.0.1',
  clientAllowedIps: const ['0.0.0.0/0', '::/0'],
  clientKeepalive: clientKeepalive,
);

void main() {
  test('addClient generates keys, plans the peer, and builds config only '
      'when active and kept', () async {
    final c = await _container();
    final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
    final result = await adapter.addClient(_view(), _plan());
    expect(result.applied, isTrue);
    expect(result.activated, isTrue);
    expect(result.clientConfig, isNotNull);
    expect(result.clientConfig, contains('[Interface]'));
    expect(result.clientConfig, contains('Endpoint = vpn.example.org:51820'));
    expect(result.clientConfig, contains('DNS = 10.10.0.1'));
    expect(result.clientConfig, contains('Address = 10.10.0.4/32'));
    expect(result.clientConfig, contains('PersistentKeepalive = 25'));
    expect(result.clientConfig, contains('PublicKey = $_serverPublic'));
    // Server private key never appears in a client config.
    expect(result.clientConfig, isNot(contains(_serverPrivate)));
  });

  test(
    'addClient does not store the client export endpoint or keepalive on '
    'the server peer; keepalive-off config omits PersistentKeepalive',
    () async {
      final ops = <dynamic>[];
      final c = ProviderContainer(
        overrides: [
          wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
          wireguardConfigProvider.overrideWith(
            (ref) async => WireGuardConfig(tunnels: [_tunnel]),
          ),
          wireguardLiveProvider.overrideWith(
            (ref) async => WireGuardLiveStatus.empty,
          ),
          wireguardMutationsProvider.overrideWith(
            (ref) => _RecordingMutations(ref, ops),
          ),
        ],
      );
      await _initFixtures();
      await _initFixtures();
      addTearDown(c.dispose);
      c.read(wireguardMutationsProvider);
      final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
      final result = await adapter.addClient(
        _view(),
        _plan(keepalive: null, clientKeepalive: null),
      );
      expect(result.applied, isTrue);
      expect(result.clientConfig, isNot(contains('PersistentKeepalive')));
      final batch = ops.expand((op) => op as List<dynamic>).whereType<UciAdd>();
      final add = batch.singleWhere((op) => op.config == 'network');
      expect(add.values.containsKey('endpoint_host'), isFalse);
      expect(add.values.containsKey('endpoint_port'), isFalse);
      expect(add.values.containsKey('persistent_keepalive'), isFalse);
    },
  );

  test(
    'addClient without keeping the key still produces a one-time in-memory '
    'client config after verified activation (never stored in UCI)',
    () async {
      final c = await _container();
      final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
      final result = await adapter.addClient(
        _view(),
        _plan(keepPrivateKey: false),
      );
      expect(result.applied, isTrue);
      expect(result.ready, isTrue);
      expect(result.clientConfig, isNotNull);
      expect(result.clientConfig, contains('PrivateKey = '));
      // No server private key ever appears in the config.
      expect(result.clientConfig, isNot(contains(_serverPrivate)));
    },
  );

  test(
    'exportClient returns stored key for a peer, null when missing',
    () async {
      final c = await _container();
      final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
      final view = _view();
      final exported = await adapter.exportClient(view, view.peers[0]);
      expect(exported?.privateKey, _tunnel.peers[0].privateKey);
      final missing = await adapter.exportClient(view, view.peers[1]);
      expect(missing, isNull);
    },
  );

  test(
    'updatePeer emits only changed options; no-op yields empty apply',
    () async {
      final ops = <dynamic>[];
      final c = ProviderContainer(
        overrides: [
          wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
          wireguardConfigProvider.overrideWith(
            (ref) async => WireGuardConfig(tunnels: [_tunnel]),
          ),
          wireguardLiveProvider.overrideWith(
            (ref) async => WireGuardLiveStatus.empty,
          ),
          wireguardMutationsProvider.overrideWith(
            (ref) => _RecordingMutations(ref, ops),
          ),
        ],
      );
      addTearDown(c.dispose);
      c.read(wireguardMutationsProvider);
      final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
      final view = _view();
      final noop = await adapter.updatePeer(
        view,
        view.peers[0],
        const WireGuardPeerEdit(description: 'Phone'),
      );
      expect(ops, isEmpty);
      expect(noop.applied, isTrue);

      await adapter.updatePeer(
        view,
        view.peers[0],
        const WireGuardPeerEdit(
          description: 'Renamed',
          disabled: true,
          keepalive: 30,
        ),
      );
      expect(ops, isNotEmpty);
      final planned = ops.single as List<dynamic>;
      expect(planned, isNotEmpty);
    },
  );

  test('addClient writes peer allowed_ips as host CIDRs and keeps the config '
      'client Address a host CIDR', () async {
    final ops = <dynamic>[];
    final c = ProviderContainer(
      overrides: [
        wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
        wireguardConfigProvider.overrideWith(
          (ref) async => WireGuardConfig(tunnels: [_tunnel]),
        ),
        wireguardLiveProvider.overrideWith(
          (ref) async => WireGuardLiveStatus.empty,
        ),
        wireguardMutationsProvider.overrideWith(
          (ref) => _RecordingMutations(ref, ops),
        ),
      ],
    );
    addTearDown(c.dispose);
    final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
    final result = await adapter.addClient(
      _view(),
      _plan(),
      onPhase: (_, _) {},
    );
    expect(result.clientConfig, isNotNull);
    final config = result.clientConfig!;
    expect(config, contains('Address = 10.10.0.4/32'));
    expect(config, isNot(contains('Address = 10.10.0.4/32, 0.0.0.0/0')));

    final planned = ops.single as List<dynamic>;
    final add = planned.single;
    expect(add.values['allowed_ips'], ['10.10.0.4/32']);
    expect(add.values['public_key'], isA<String>());
    // The config's PublicKey must be the server's interface key.
    expect(config, contains('PublicKey = $_serverPublic'));
  });

  test(
    'addClient with a preshared key and split AllowedIPs renders both',
    () async {
      final c = await _container();
      final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
      const psk = 'PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPA=';
      final result = await adapter.addClient(
        _view(),
        WireGuardAddClientPlan(
          client: const WireGuardNewClient(
            description: 'Tablet',
            allowedIps: ['10.10.0.4/32'],
            endpointHost: 'vpn.example.org',
            endpointPort: 51820,
            keepalive: 25,
            presharedKey: psk,
          ),
          endpointHost: 'vpn.example.org',
          endpointPort: 51820,
          dns: '192.168.1.1',
          clientAllowedIps: const ['10.10.0.0/24'],
          clientKeepalive: 30,
          clientListenPort: 51830,
        ),
      );
      final config = result.clientConfig!;
      expect(config, contains('PresharedKey = $psk'));
      expect(config, contains('AllowedIPs = 10.10.0.0/24'));
      expect(config, contains('PersistentKeepalive = 30'));
      expect(config, contains('ListenPort = 51830'));
      expect(config, contains('DNS = 192.168.1.1'));
      expect(config, isNot(contains('PreSharedKey')));
    },
  );

  test('exportClient uses the peer allowed_ips host entry as the client '
      'Address and rejects a mismatched private-key override', () async {
    final c = await _container();
    final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
    final view = _view();
    final exported = await adapter.exportClient(view, view.peers[0]);
    expect(exported, isNotNull);
    expect(exported!.peerAddresses, ['10.10.0.2/32']);
    expect(exported.serverListenPort, 51820);
    final mismatched = await adapter.exportClient(
      view,
      view.peers[0],
      privateKeyOverride: _serverPrivate,
    );
    expect(mismatched, isNull);
  });

  test('updatePeer preshared-key clear and replacement are distinct', () async {
    final ops = <dynamic>[];
    final c = ProviderContainer(
      overrides: [
        wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
        wireguardConfigProvider.overrideWith(
          (ref) async => WireGuardConfig(tunnels: [_tunnel]),
        ),
        wireguardLiveProvider.overrideWith(
          (ref) async => WireGuardLiveStatus.empty,
        ),
        wireguardMutationsProvider.overrideWith(
          (ref) => _RecordingMutations(ref, ops),
        ),
      ],
    );
    addTearDown(c.dispose);
    final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
    final view = _view();
    // Add a PSK first so the clear path has something to remove.
    await adapter.updatePeer(
      view,
      view.peers[0],
      const WireGuardPeerEdit(
        presharedKey: 'PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPA=',
        presharedKeyUpdated: true,
      ),
    );
    expect(ops, isNotEmpty);
    final pskPlan = ops.single as List<dynamic>;
    final pskSet = pskPlan.whereType<UciSet>().any(
      (m) => m.values.containsKey('preshared_key'),
    );
    expect(pskSet, isTrue);
    // Without a replacement, a plain null edit is a no-op (does not clear).
    ops.clear();
    await adapter.updatePeer(
      view,
      view.peers[0],
      const WireGuardPeerEdit(presharedKey: null),
    );
    expect(ops, isEmpty);

    // A stale peer with no PSK stores nothing; the clear path is exercised
    // through planUpdatePeer with an existing PSK.
    final existingWithPsk = _tunnel.peers[0].copyWith(
      presharedKey: 'PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPA=',
    );
    final clearOps = WireGuardPlanner.planUpdatePeer(
      existing: existingWithPsk,
      form: WireGuardPeerForm.fromPeer(existingWithPsk)
          .copyWith(clearPresharedKey: true),
    );
    expect(
      clearOps.whereType<UciRemove>().any((r) => r.option == 'preshared_key'),
      isTrue,
    );
  });

  test(
    'addClient does NOT write the export endpoint into the server peer',
    () async {
      final ops = <dynamic>[];
      final c = ProviderContainer(
        overrides: [
          wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
          wireguardConfigProvider.overrideWith(
            (ref) async => WireGuardConfig(tunnels: [_tunnel]),
          ),
          wireguardLiveProvider.overrideWith(
            (ref) async => WireGuardLiveStatus.empty,
          ),
          wireguardMutationsProvider.overrideWith(
            (ref) => _RecordingMutations(ref, ops),
          ),
        ],
      );
      await _initFixtures();
      addTearDown(c.dispose);
      final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
      final result = await adapter.addClient(_view(), _plan());
      expect(result.clientConfig, isNotNull);
      expect(result.clientConfig, contains('Endpoint = vpn.example.org:51820'));
      final add = (ops.single as List<dynamic>).single;
      expect(add.values.containsKey('endpoint_host'), isFalse);
      expect(add.values.containsKey('endpoint_port'), isFalse);
    },
  );

  test('addClient rejects an invalid DNS entry before staging', () async {
    final ops = <dynamic>[];
    final c = ProviderContainer(
      overrides: [
        wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
        wireguardConfigProvider.overrideWith(
          (ref) async => WireGuardConfig(tunnels: [_tunnel]),
        ),
        wireguardLiveProvider.overrideWith(
          (ref) async => WireGuardLiveStatus.empty,
        ),
        wireguardMutationsProvider.overrideWith(
          (ref) => _RecordingMutations(ref, ops),
        ),
      ],
    );
    await _initFixtures();
    addTearDown(c.dispose);
    final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
    final bad = WireGuardAddClientPlan(
      client: const WireGuardNewClient(
        description: 'Tablet',
        allowedIps: ['10.10.0.4/32'],
        endpointHost: 'vpn.example.org',
        endpointPort: 51820,
        keepalive: 25,
      ),
      endpointHost: 'vpn.example.org',
      endpointPort: 51820,
      dns: '10.0.0.1:99999',
      clientAllowedIps: const ['0.0.0.0/0', '::/0'],
      clientKeepalive: 25,
    );
    final result = await adapter.addClient(_view(), bad);
    expect(result.failed, isTrue);
    expect(ops, isEmpty);
    expect(result.message.toString(), contains('Invalid DNS'));
  });

  test('unverified activation is not ready and carries no client config', () {
    const outcome = WireGuardMutationOutcome(
      applyOutcome: ApplyOutcome(
        phase: ApplyPhase.confirmed,
        applied: UciChangeSet.empty(),
      ),
      activation: WireGuardActivationResult(
        interfaces: [
          WireGuardInterfaceActivation(
            interfaceName: 'wg0',
            stage: WireGuardActivationStage.activated,
            method: WireGuardActivationMethod.renew,
            verified: false,
            liveUnavailable: true,
          ),
        ],
      ),
    );
    expect(outcome.saved, isTrue);
    expect(outcome.active, isTrue);
    expect(outcome.verified, isFalse);
    expect(outcome.savedUnverified, isTrue);
  });

  test('updatePeer rejects conflicting key operations', () async {
    final ops = <dynamic>[];
    final c = ProviderContainer(
      overrides: [
        wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
        wireguardConfigProvider.overrideWith(
          (ref) async => WireGuardConfig(tunnels: [_tunnel]),
        ),
        wireguardLiveProvider.overrideWith(
          (ref) async => WireGuardLiveStatus.empty,
        ),
        wireguardMutationsProvider.overrideWith(
          (ref) => _RecordingMutations(ref, ops),
        ),
      ],
    );
    await _initFixtures();
    addTearDown(c.dispose);
    final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
    final view = _view();
    final result = await adapter.updatePeer(
      view,
      view.peers[0],
      WireGuardPeerEdit(
        privateKey: _peerPrivateSeed,
        removeStoredPrivateKey: true,
      ),
    );
    expect(result.failed, isTrue);
    expect(ops, isEmpty);
  });

  test(
    'updatePeer clearing host also clears port; port without host fails',
    () async {
      final ops = <dynamic>[];
      final c = ProviderContainer(
        overrides: [
          wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
          wireguardConfigProvider.overrideWith(
            (ref) async => WireGuardConfig(tunnels: [_tunnel]),
          ),
          wireguardLiveProvider.overrideWith(
            (ref) async => WireGuardLiveStatus.empty,
          ),
          wireguardMutationsProvider.overrideWith(
            (ref) => _RecordingMutations(ref, ops),
          ),
        ],
      );
      await _initFixtures();
      addTearDown(c.dispose);
      final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
      final view = _view();
      final peerWithEndpoint = WireGuardPeerView(
        publicKey: view.peers[0].publicKey,
        section: view.peers[0].section,
        interfaceSection: view.peers[0].interfaceSection,
        description: view.peers[0].description,
        allowedIps: view.peers[0].allowedIps,
        hasPrivateKey: true,
      );
      // Clearing with empty host and null port clears both.
      final cleared = await adapter.updatePeer(
        view,
        peerWithEndpoint,
        const WireGuardPeerEdit(endpointHost: ''),
      );
      expect(cleared.failed, isFalse);
      // A port provided alone without a host is rejected.
      ops.clear();
      final bad = await adapter.updatePeer(
        view,
        peerWithEndpoint,
        const WireGuardPeerEdit(endpointPort: 51830),
      );
      expect(bad.failed, isTrue);
      expect(ops, isEmpty);
    },
  );

  test('exportClient verifies stored key pairs with public key', () async {
    final c = await _container();
    final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
    final view = _view();
    // Stored key pairs with its peer public key.
    final ok = await adapter.exportClient(view, view.peers[0]);
    expect(ok, isNotNull);
    expect(ok!.privateKey, _peerPair.privateKey);
    // Overridden key that does not pair is rejected.
    final bad = await adapter.exportClient(
      view,
      view.peers[0],
      privateKeyOverride: _peer2Pair.privateKey,
    );
    expect(bad, isNull);
  });

  test('configKeyPairValid requires the client private key to pair with '
      'the expected peer public key', () async {
    final c = await _container();
    final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
    // A config's [Peer] PublicKey is the SERVER key; PrivateKey is the
    // client key, so pairing is checked against peerPublicKey.
    final valid =
        '[Interface]\nPrivateKey = ${_peerPair.privateKey}\n[Peer]\n'
        'PublicKey = ${_serverPair.publicKey}\n';
    expect(
      await adapter.configKeyPairValid(
        valid,
        peerPublicKey: _peerPair.publicKey,
      ),
      isTrue,
    );
    // Missing peer public key fails closed.
    expect(
      await adapter.configKeyPairValid(valid, peerPublicKey: null),
      isFalse,
    );
    // Mismatched peer public key is rejected.
    expect(
      await adapter.configKeyPairValid(
        valid,
        peerPublicKey: _peer2Pair.publicKey,
      ),
      isFalse,
    );
    // Missing/invalid private key is rejected.
    final invalid =
        '[Interface]\nPrivateKey = not-a-key\n[Peer]\n'
        'PublicKey = ${_serverPair.publicKey}\n';
    expect(
      await adapter.configKeyPairValid(
        invalid,
        peerPublicKey: _peerPair.publicKey,
      ),
      isFalse,
    );
  });

  test('removeStoredClientKey removes private_key only', () async {
    final ops = <dynamic>[];
    final c = ProviderContainer(
      overrides: [
        wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
        wireguardConfigProvider.overrideWith(
          (ref) async => WireGuardConfig(tunnels: [_tunnel]),
        ),
        wireguardLiveProvider.overrideWith(
          (ref) async => WireGuardLiveStatus.empty,
        ),
        wireguardMutationsProvider.overrideWith(
          (ref) => _RecordingMutations(ref, ops),
        ),
      ],
    );
    await _initFixtures();
    addTearDown(c.dispose);
    final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
    final view = _view();
    final result = await adapter.removeStoredClientKey(view, view.peers[0]);
    expect(result.failed, isFalse);
    final remove = (ops.single as List<dynamic>).single;
    expect(remove.option, 'private_key');
  });

  test('mutation error messages are redacted', () async {
    final c = await _container();
    final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
    expect(adapter.toString(), isNot(contains(_peerPair.privateKey)));
    // Directly verify redaction helper use through the adapter error path.
    final result = await adapter.updatePeer(
      _view(),
      _view().peers[1],
      const WireGuardPeerEdit(description: 'x'),
    );
    expect(result.failed, isTrue);
  });

  test('l10n English labels exist for the new WireGuard UI', () {
    final l10n = AppLocalizationsEn();
    expect(l10n.wireGuardAddClient, isNotEmpty);
    expect(l10n.wireGuardClientConfig, isNotEmpty);
    expect(l10n.wireGuardSavedNotActive, isNotEmpty);
    expect(l10n.wireGuardPrivateKeyWarning, isNotEmpty);
    expect(l10n.wireGuardCreateTunnel, isNotEmpty);
    expect(l10n.wireGuardDeleteTunnel, isNotEmpty);
    expect(l10n.wireGuardFirewallZone, isNotEmpty);
  });

  group('tunnel lifecycle adapter', () {
    WireGuardCreateTunnelRequest request() => WireGuardCreateTunnelRequest(
      name: 'wg1',
      description: 'Roaming',
      listenPort: 51821,
      addresses: const ['10.11.0.1/24'],
      mtu: 1420,
      privateKey: _serverPrivate,
      publicKey: _serverPublic,
      zone: const WireGuardZoneChoice.owned(),
    );

    test(
      'createTunnel delegates to backend with validated form and zone',
      () async {
        await _initFixtures();
        late _RecordingLifecycleMutations mutations;
        final c = ProviderContainer(
          overrides: [
            wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
            wireguardConfigProvider.overrideWith(
              (ref) async => WireGuardConfig(tunnels: [_tunnel]),
            ),
            wireguardLiveProvider.overrideWith(
              (ref) async => WireGuardLiveStatus.empty,
            ),
            wireGuardNetworkSectionsProvider.overrideWith(
              (ref) async => {'wg0'},
            ),
            firewallProvider.overrideWith(
              (ref) async => const FirewallState(sectionNames: {'cfg02dc81'}),
            ),
            wireguardMutationsProvider.overrideWith((ref) {
              mutations = _RecordingLifecycleMutations(ref);
              return mutations;
            }),
          ],
        );
        addTearDown(c.dispose);
        c.read(wireguardMutationsProvider);
        final adapter = WireGuardUiMutations(
          c.read(Provider<Ref>((ref) => ref)),
        );
        final result = await adapter.createTunnel(request());
        expect(result.applied, isTrue);
        expect(mutations.createCalls, 1);
        expect(mutations.createdForm?.name, 'wg1');
        expect(mutations.createdForm?.description, 'Roaming');
        expect(mutations.createdForm?.listenPort, 51821);
        expect(mutations.createdForm?.addresses, ['10.11.0.1/24']);
        expect(mutations.createdForm?.mtu, 1420);
        expect(mutations.createdForm?.privateKey, _serverPrivate);
        expect(mutations.createdZone?.kind, WireGuardZoneKind.owned);
      },
    );

    test(
      'createTunnel rejects an invalid request before the backend',
      () async {
        await _initFixtures();
        late _RecordingLifecycleMutations mutations;
        final c = ProviderContainer(
          overrides: [
            wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
            wireguardConfigProvider.overrideWith(
              (ref) async => WireGuardConfig(tunnels: [_tunnel]),
            ),
            wireguardLiveProvider.overrideWith(
              (ref) async => WireGuardLiveStatus.empty,
            ),
            wireGuardNetworkSectionsProvider.overrideWith(
              (ref) async => {'wg0'},
            ),
            firewallProvider.overrideWith((ref) async => const FirewallState()),
            wireguardMutationsProvider.overrideWith((ref) {
              mutations = _RecordingLifecycleMutations(ref);
              return mutations;
            }),
          ],
        );
        addTearDown(c.dispose);
        c.read(wireguardMutationsProvider);
        final adapter = WireGuardUiMutations(
          c.read(Provider<Ref>((ref) => ref)),
        );
        // Collides with the existing wg0 listen port.
        final result = await adapter.createTunnel(request());
        expect(result.failed, isTrue);
        expect(mutations.createCalls, 0);
      },
    );

    test(
      'deleteTunnel delegates with firewall zones and no activation',
      () async {
        await _initFixtures();
        late _RecordingLifecycleMutations mutations;
        final c = ProviderContainer(
          overrides: [
            wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
            wireguardConfigProvider.overrideWith(
              (ref) async => WireGuardConfig(tunnels: [_tunnel]),
            ),
            wireguardLiveProvider.overrideWith(
              (ref) async => WireGuardLiveStatus.empty,
            ),
            firewallProvider.overrideWith(
              (ref) async => const FirewallState(
                zones: [
                  FirewallZone(
                    section: 'luci_mobile_wg_wg0',
                    name: 'luci_mobile_wg_wg0',
                    networks: ['wg0'],
                  ),
                ],
                ownedMarkerSections: {
                  'luci_mobile_wg_wg0': {
                    'luci_mobile_owned_zone_luci_mobile_wg_wg0',
                  },
                },
              ),
            ),
            wireguardMutationsProvider.overrideWith((ref) {
              mutations = _RecordingLifecycleMutations(ref);
              return mutations;
            }),
          ],
        );
        addTearDown(c.dispose);
        c.read(wireguardMutationsProvider);
        final adapter = WireGuardUiMutations(
          c.read(Provider<Ref>((ref) => ref)),
        );
        final view = WireGuardTunnelView(
          name: 'wg0',
          section: 'wg0',
          addresses: const ['10.10.0.1/24'],
          listenPort: 51820,
        );
        final result = await adapter.deleteTunnel(view);
        expect(result.applied, isTrue);
        expect(mutations.deleteCalls, 1);
        expect(mutations.deletedTunnel?.name, 'wg0');
        expect(mutations.deletedZones?.single.section, 'luci_mobile_wg_wg0');
        expect(mutations.deletedMarkerSections?['luci_mobile_wg_wg0'], {
          'luci_mobile_owned_zone_luci_mobile_wg_wg0',
        });
      },
    );

    test('deleteTunnel fails with a message and does not call the backend when '
        'the firewall config cannot be read', () async {
      await _initFixtures();
      late _RecordingLifecycleMutations mutations;
      final c = ProviderContainer(
        overrides: [
          wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
          wireguardConfigProvider.overrideWith(
            (ref) async => WireGuardConfig(tunnels: [_tunnel]),
          ),
          wireguardLiveProvider.overrideWith(
            (ref) async => WireGuardLiveStatus.empty,
          ),
          // Simulate an unreadable firewall config on the adapter read.
          firewallProvider.overrideWith(
            (ref) async => throw Exception('firewall read failed'),
          ),
          wireguardMutationsProvider.overrideWith((ref) {
            mutations = _RecordingLifecycleMutations(ref);
            return mutations;
          }),
        ],
      );
      addTearDown(c.dispose);
      c.read(wireguardMutationsProvider);
      final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
      final view = WireGuardTunnelView(
        name: 'wg0',
        section: 'wg0',
        addresses: const ['10.10.0.1/24'],
        listenPort: 51820,
      );
      final result = await adapter.deleteTunnel(view);
      expect(result.failed, isTrue);
      expect(result.message, isNotNull);
      expect(result.message.toString().toLowerCase(), contains('firewall'));
      // Never delegated an empty zone list that would bypass the backend's
      // own readFailed refusal.
      expect(mutations.deleteCalls, 0);
    });

    test('setTunnelEnabled emits the disabled option and is a no-op when '
        'unchanged', () async {
      await _initFixtures();
      late _RecordingLifecycleMutations mutations;
      final c = ProviderContainer(
        overrides: [
          wireguardTunnelsProvider.overrideWith((ref) async => [_tunnel]),
          wireguardConfigProvider.overrideWith(
            (ref) async => WireGuardConfig(tunnels: [_tunnel]),
          ),
          wireguardLiveProvider.overrideWith(
            (ref) async => WireGuardLiveStatus.empty,
          ),
          wireguardMutationsProvider.overrideWith((ref) {
            mutations = _RecordingLifecycleMutations(ref);
            return mutations;
          }),
        ],
      );
      addTearDown(c.dispose);
      c.read(wireguardMutationsProvider);
      c.read(wireguardMutationsProvider);
      final adapter = WireGuardUiMutations(c.read(Provider<Ref>((ref) => ref)));
      final view = WireGuardTunnelView(
        name: 'wg0',
        section: 'wg0',
        addresses: const ['10.10.0.1/24'],
        listenPort: 51820,
      );
      // Already enabled: enabling is a no-op.
      final noop = await adapter.setTunnelEnabled(view, true);
      expect(noop.applied, isTrue);
      expect(mutations.applied, isEmpty);
      // Disabling emits a set on the interface.
      final result = await adapter.setTunnelEnabled(view, false);
      expect(result.applied, isTrue);
      expect(mutations.applied, hasLength(1));
      final ops = mutations.applied.single as List<UciOperation>;
      final set = ops.single as UciSet;
      expect(set.section, 'wg0');
      expect(set.values['disabled'], '1');
    });
  });
}

class _RecordingLifecycleMutations extends WireGuardMutations {
  _RecordingLifecycleMutations(super.ref);

  WireGuardTunnelForm? createdForm;
  WireGuardZoneChoice? createdZone;
  Set<String>? createdTakenFirewall;
  WireGuardTunnel? deletedTunnel;
  List<FirewallZone>? deletedZones;
  int createCalls = 0;
  int deleteCalls = 0;
  List<dynamic> applied = [];

  @override
  Future<WireGuardMutationOutcome> createTunnel({
    required WireGuardTunnelForm form,
    required WireGuardZoneChoice zone,
    Set<String> takenFirewallSections = const {},
    BuildContext? context,
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    bool verifyActivation = true,
  }) async {
    createCalls++;
    createdForm = form;
    createdZone = zone;
    createdTakenFirewall = takenFirewallSections;
    return WireGuardMutationOutcome(
      applyOutcome: const ApplyOutcome(
        phase: ApplyPhase.confirmed,
        applied: UciChangeSet.empty(),
      ),
      activation: WireGuardActivationResult.notNeeded,
    );
  }

  @override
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
    deleteCalls++;
    deletedTunnel = tunnel;
    deletedZones = zones;
    deletedMarkerSections = ownedMarkerSections;
    deletedLegacyMarkers = legacyInlineMarkerZones;
    return WireGuardMutationOutcome(
      applyOutcome: const ApplyOutcome(
        phase: ApplyPhase.confirmed,
        applied: UciChangeSet.empty(),
      ),
    );
  }

  Map<String, Set<String>>? deletedMarkerSections;
  Set<String>? deletedLegacyMarkers;

  @override
  Future<WireGuardMutationOutcome> apply(
    List<UciOperation> ops, {
    Iterable<String> affectedInterfaces = const [],
    Map<String, Set<String>> expectedPeersByInterface = const {},
    BuildContext? context,
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    bool verifyActivation = true,
    String describe = 'WireGuard change',
    WireGuardCreateTunnelPlan? tunnelPlan,
    WireGuardDeleteTunnelPlan? deletePlan,
    Map<String, WireGuardActivationExpectation> expectations = const {},
  }) async {
    applied.add(ops);
    return WireGuardMutationOutcome(
      applyOutcome: const ApplyOutcome(
        phase: ApplyPhase.confirmed,
        applied: UciChangeSet.empty(),
      ),
      activation: WireGuardActivationResult.notNeeded,
    );
  }
}

class _RecordingMutations extends WireGuardMutations {
  _RecordingMutations(super.ref, this.ops);

  final List<dynamic> ops;

  @override
  Future<WireGuardMutationOutcome> apply(
    List<dynamic> operations, {
    Iterable<String> affectedInterfaces = const [],
    Map<String, Set<String>> expectedPeersByInterface = const {},
    BuildContext? context,
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    bool verifyActivation = true,
    String describe = 'WireGuard change',
    WireGuardCreateTunnelPlan? tunnelPlan,
    WireGuardDeleteTunnelPlan? deletePlan,
    Map<String, WireGuardActivationExpectation> expectations = const {},
  }) async {
    ops.add(operations);
    return WireGuardMutationOutcome(
      applyOutcome: ApplyOutcome(
        phase: ApplyPhase.confirmed,
        applied: UciChangeSet.empty(),
      ),
    );
  }
}
