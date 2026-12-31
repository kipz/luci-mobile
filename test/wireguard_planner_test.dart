import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/models/firewall_config.dart';
import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/services/firewall_planner.dart';
import 'package:luci_mobile/services/wireguard_planner.dart';

const _serverPrivate = 'SERVERprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
// Clamped (canonical) form of the fake private keys above.
const _serverPrivateClamped = 'SERVERprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAEA=';
const _peerPublic = 'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _peerPrivate = 'PEERprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _peerPrivateClamped = 'OEERprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAAAEA=';
const _peerPsk = 'PEERpresharedkeyAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _peer2Public = 'PEER2publickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _serverPrivate2 = 'NEWserverprivatekeyAAAAAAAAAAAAAAAAAAAAAAAA=';
const _serverPrivate2Clamped = 'MEWserverprivatekeyAAAAAAAAAAAAAAAAAAAAAAEA=';

WireGuardTunnel _tunnel({
  List<String> addresses = const ['10.10.0.1/24'],
  List<String> ip6 = const ['fd10:10::/64'],
  List<WireGuardPeerStatus> peers = const [],
  int listenPort = 51820,
  String? description = 'Road Warrior',
  int? mtu,
  String? fwmark,
  bool disabled = false,
}) => WireGuardTunnel(
  name: 'wg0',
  section: 'wg0',
  device: 'wg0',
  description: description,
  privateKey: _serverPrivate,
  listenPort: listenPort,
  addresses: List.unmodifiable(addresses),
  ip6prefix: ip6,
  mtu: mtu,
  fwmark: fwmark,
  disabled: disabled,
  peers: List.unmodifiable(peers),
);

WireGuardPeerStatus _peer({
  String? section = 'wgclient1',
  String publicKey = _peerPublic,
  String? privateKey = _peerPrivateClamped,
  String? psk = _peerPsk,
  String? description = 'Laptop',
  List<String> allowedIps = const ['10.10.0.2/32'],
  bool routeAllowedIps = true,
  String? endpointHost = '203.0.113.7',
  int? endpointPort = 51821,
  int? keepalive = 25,
  bool disabled = false,
}) => WireGuardPeerStatus(
  publicKey: publicKey,
  section: section,
  interfaceSection: 'wg0',
  description: description,
  privateKey: privateKey,
  presharedKey: psk,
  allowedIps: List.unmodifiable(allowedIps),
  routeAllowedIps: routeAllowedIps,
  endpointHost: endpointHost,
  endpointPort: endpointPort,
  persistentKeepalive: keepalive,
  disabled: disabled,
);

// Helpers for the create/delete wireguard-planner groups moved from the
// lifecycle test file.
WireGuardTunnel _lifecycleTunnel({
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

WireGuardPeerStatus _lifecyclePeer({
  String section = 'wgpeer1',
  String publicKey = _peerPublic,
  String interfaceSection = 'wgtest0',
}) => WireGuardPeerStatus(
  publicKey: publicKey,
  section: section,
  interfaceSection: interfaceSection,
  allowedIps: const ['10.99.99.2/32'],
  routeAllowedIps: true,
);

const _lanZone = FirewallZone(
  section: 'cfg02dc81',
  name: 'lan',
  input: 'ACCEPT',
  output: 'ACCEPT',
  forward: 'ACCEPT',
  networks: ['lan', 'guest'],
);

const _wanZone = FirewallZone(
  section: 'cfg03dc81',
  name: 'wan',
  masq: true,
  networks: ['wan', 'wan6'],
);

const _vpnZone = FirewallZone(
  section: 'cfgw',
  name: 'wg',
  input: 'ACCEPT',
  output: 'ACCEPT',
  forward: 'ACCEPT',
  masq: true,
  networks: ['wg0'],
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
  group('validation', () {
    test('keys must be 44-character Base64', () {
      expect(WireGuardPlanner.isValidWireGuardKey(_peerPublic), isTrue);
      expect(WireGuardPlanner.isValidWireGuardKey(_peerPublic), isTrue);
      expect(WireGuardPlanner.isValidWireGuardKey('short'), isFalse);
      expect(
        WireGuardPlanner.isValidWireGuardKey(
          '${_peerPublic.substring(0, 43)}=A',
        ),
        isFalse,
      );
      expect(
        WireGuardPlanner.isValidWireGuardKey(
          '${_peerPublic.substring(0, 43)}+Μ',
        ),
        isFalse,
      );
    });

    test('interface names: 1..15 alnum/_- starting alnum', () {
      expect(WireGuardPlanner.isValidInterfaceName('wg0'), isTrue);
      expect(WireGuardPlanner.isValidInterfaceName('wg-test_1'), isTrue);
      expect(WireGuardPlanner.isValidInterfaceName('123456789012345'), isTrue);
      expect(
        WireGuardPlanner.isValidInterfaceName('1234567890123456'),
        isFalse,
      );
      expect(WireGuardPlanner.isValidInterfaceName(''), isFalse);
      expect(WireGuardPlanner.isValidInterfaceName('-wg0'), isFalse);
      expect(WireGuardPlanner.isValidInterfaceName('wg 0'), isFalse);
    });

    test('description accepts printable 1..64 characters', () {
      expect(WireGuardPlanner.isValidDescription('Laptop'), isTrue);
      expect(WireGuardPlanner.isValidDescription('   '), isFalse);
      expect(WireGuardPlanner.isValidDescription('a' * 65), isFalse);
      expect(WireGuardPlanner.isValidDescription('bad\nname'), isFalse);
    });

    test('ports, mtu, fwmark, keepalive', () {
      expect(WireGuardPlanner.isValidListenPort(1), isTrue);
      expect(WireGuardPlanner.isValidListenPort(65535), isTrue);
      expect(WireGuardPlanner.isValidListenPort(0), isFalse);
      expect(WireGuardPlanner.isValidListenPort(65536), isFalse);
      expect(WireGuardPlanner.isValidMtu(null), isTrue);
      expect(WireGuardPlanner.isValidMtu(1420), isTrue);
      expect(WireGuardPlanner.isValidMtu(67), isFalse);
      expect(WireGuardPlanner.isValidFwmark(null), isTrue);
      expect(WireGuardPlanner.isValidFwmark('0x100'), isTrue);
      expect(WireGuardPlanner.isValidFwmark('off'), isTrue);
      expect(WireGuardPlanner.isValidFwmark('0xzz'), isFalse);
      expect(WireGuardPlanner.isValidFwmark('0x100000000'), isFalse);
      expect(WireGuardPlanner.isValidPersistentKeepalive(null), isTrue);
      expect(WireGuardPlanner.isValidPersistentKeepalive(0), isTrue);
      expect(WireGuardPlanner.isValidPersistentKeepalive(65535), isTrue);
      expect(WireGuardPlanner.isValidPersistentKeepalive(65536), isFalse);
    });

    test('allowed IPs and interface addresses', () {
      expect(WireGuardPlanner.isValidAllowedIp('0.0.0.0/0'), isTrue);
      expect(WireGuardPlanner.isValidAllowedIp('10.10.0.2/32'), isTrue);
      expect(WireGuardPlanner.isValidAllowedIp('10.10.0.2'), isTrue);
      expect(WireGuardPlanner.isValidAllowedIp('2001:db8::1/128'), isTrue);
      expect(WireGuardPlanner.isValidAllowedIp('::/0'), isTrue);
      expect(WireGuardPlanner.isValidAllowedIp('10.10.0.2/33'), isFalse);
      expect(WireGuardPlanner.isValidAllowedIp('2001:db8::1/129'), isFalse);
      expect(WireGuardPlanner.isValidAllowedIp('not-an-ip/24'), isFalse);
      expect(WireGuardPlanner.isValidAllowedIp('10.10.0.2 /32'), isFalse);
      expect(WireGuardPlanner.isValidInterfaceAddress('10.10.0.1/24'), isTrue);
      expect(WireGuardPlanner.isValidInterfaceAddress('fd10::1/64'), isTrue);
      expect(WireGuardPlanner.isValidInterfaceAddress('10.10.0.1'), isFalse);
    });

    test('endpoint hosts', () {
      expect(WireGuardPlanner.isValidEndpointHost('vpn.example.com'), isTrue);
      expect(WireGuardPlanner.isValidEndpointHost('203.0.113.7'), isTrue);
      expect(WireGuardPlanner.isValidEndpointHost('2001:db8::1'), isTrue);
      expect(WireGuardPlanner.isValidEndpointHost('[2001:db8::1]'), isFalse);
      expect(WireGuardPlanner.isValidEndpointHost('bad host'), isFalse);
      expect(WireGuardPlanner.isValidEndpointHost('http://x'), isFalse);
      expect(WireGuardPlanner.isValidEndpointHost('-bad.example'), isFalse);
    });

    test('peer validation catches malformed keys, endpoint pairing, dupes', () {
      final tunnel = _tunnel(peers: [_peer()]);
      final config = WireGuardConfig(tunnels: [tunnel]);
      final valid = WireGuardPeerForm(
        publicKey: _peer2Public,
        privateKey: 'CLIENT2privatekeyAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        presharedKey: _peerPsk,
        description: 'Phone',
        allowedIps: const ['10.10.0.3/32'],
        routeAllowedIps: true,
        endpointHost: '203.0.113.8',
        endpointPort: 51822,
        persistentKeepalive: 25,
      );
      expect(
        WireGuardPlanner.validatePeer(
          valid,
          interfaceSection: 'wg0',
          config: config,
        ).isValid,
        isTrue,
      );

      final badKey = WireGuardPeerForm(publicKey: 'nope');
      expect(WireGuardPlanner.validatePeer(badKey).isValid, isFalse);

      final hostOnly = valid.copyWith(
        endpointHost: '203.0.113.8',
        clearEndpointPort: true,
      );
      expect(
        WireGuardPlanner.validatePeer(hostOnly).errors,
        contains(contains('Endpoint port')),
      );
      final portOnly = valid.copyWith(clearEndpointHost: true);
      expect(
        WireGuardPlanner.validatePeer(portOnly).errors,
        contains(contains('Endpoint host')),
      );

      final duplicateKey = valid.copyWith(publicKey: _peerPublic);
      expect(
        WireGuardPlanner.validatePeer(
          duplicateKey,
          interfaceSection: 'wg0',
          config: config,
        ).errors,
        contains(contains('already exists')),
      );

      final duplicateIp = valid.copyWith(allowedIps: const ['10.10.0.2/32']);
      expect(
        WireGuardPlanner.validatePeer(
          duplicateIp,
          interfaceSection: 'wg0',
          config: config,
        ).errors,
        contains(contains('already used')),
      );

      // Updating the same peer does not collide with itself.
      final existing = tunnel.peers.single;
      expect(
        WireGuardPlanner.validatePeer(
          WireGuardPeerForm.fromPeer(existing),
          config: config,
          interfaceSection: 'wg0',
          existing: existing,
        ).isValid,
        isTrue,
      );

      // A public key equal to the clamped private key is rejected.
      final clampedPeer2 = WireGuardPlanner.normalizeWireGuardPrivateKey(
        _peer2Public,
      );
      final sameClamped = valid.copyWith(
        publicKey: clampedPeer2,
        privateKey: _peer2Public,
      );
      expect(
        WireGuardPlanner.validatePeer(sameClamped).errors,
        contains(contains('must not equal')),
      );
      final sameKey = valid.copyWith(
        publicKey: _peer2Public,
        privateKey: _peerPublic,
      );
      expect(sameKey.publicKey, isNot(equals(sameKey.privateKey)));
    });

    test('tunnel validation catches malformed fields and port collisions', () {
      final config = WireGuardConfig(tunnels: [_tunnel(listenPort: 51820)]);
      final form = WireGuardTunnelForm(
        name: 'wg0',
        description: 'Renamed',
        listenPort: 51820,
        addresses: const ['10.10.0.1/24'],
      );
      expect(
        WireGuardPlanner.validateTunnel(
          form,
          config: config,
          existing: config.tunnels.single,
        ).isValid,
        isTrue,
      );
      expect(
        WireGuardPlanner.validateTunnel(
          form,
          config: config,
          existing: null,
        ).errors,
        contains(contains('already used')),
      );
      expect(
        WireGuardPlanner.validateTunnel(
          const WireGuardTunnelForm(
            name: 'wg0',
            listenPort: 70000,
            addresses: ['bad'],
            mtu: 10,
            fwmark: 'nope',
          ),
        ).errors,
        hasLength(4),
      );
    });
  });

  group('peer planning', () {
    final createForm = WireGuardPeerForm(
      publicKey: _peerPublic,
      privateKey: _peerPrivate,
      presharedKey: _peerPsk,
      description: 'Phone',
      allowedIps: const ['10.10.0.2/32'],
      routeAllowedIps: true,
      endpointHost: '203.0.113.7',
      endpointPort: 51821,
      persistentKeepalive: 25,
    );

    test('create peer: anonymous UciAdd with identity and dynamic type', () {
      final ops = WireGuardPlanner.planCreatePeer(
        interfaceSection: 'wg0',
        form: createForm,
      );
      expect(ops, hasLength(1));
      final add = ops.single as UciAdd;
      expect(add.config, 'network');
      expect(add.name, isNull);
      expect(add.type, 'wireguard_wg0');
      expect(add.identity, ['public_key']);
      expect(add.values['public_key'], _peerPublic);
      expect(add.values['private_key'], _peerPrivateClamped);
      expect(add.values['preshared_key'], _peerPsk);
      expect(add.values['allowed_ips'], ['10.10.0.2/32']);
      expect(add.values['route_allowed_ips'], '1');
      expect(add.values['endpoint_host'], '203.0.113.7');
      expect(add.values['endpoint_port'], '51821');
      expect(add.values['persistent_keepalive'], '25');
      expect(add.values['description'], 'Phone');
      expect(add.values.containsKey('disabled'), isFalse);
    });

    test('create peer omits empty optional values', () {
      final ops = WireGuardPlanner.planCreatePeer(
        interfaceSection: 'vpn',
        form: const WireGuardPeerForm(
          publicKey: _peerPublic,
          allowedIps: [''],
          endpointHost: '  ',
          description: '',
        ),
      );
      final add = ops.single as UciAdd;
      expect(add.type, 'wireguard_vpn');
      expect(add.values, {'public_key': _peerPublic});
    });

    test('create peer without keep-on-router omits private_key', () {
      final ops = WireGuardPlanner.planCreatePeer(
        interfaceSection: 'wg0',
        form: createForm,
        keepPrivateKey: false,
      );
      final add = ops.single as UciAdd;
      expect(add.values['private_key'], isNull);
      expect(add.values['public_key'], _peerPublic);
    });

    test('update peer unchanged returns no ops', () {
      final existing = _peer();
      final ops = WireGuardPlanner.planUpdatePeer(
        existing: existing,
        form: WireGuardPeerForm.fromPeer(existing),
      );
      expect(ops, isEmpty);
    });

    test('update peer emits only changed options', () {
      final existing = _peer();
      final ops = WireGuardPlanner.planUpdatePeer(
        existing: existing,
        form: WireGuardPeerForm.fromPeer(existing)
            .copyWith(description: 'New name', endpointPort: 51830),
      );
      expect(ops, hasLength(1));
      final set = ops.single as UciSet;
      expect(set.config, 'network');
      expect(set.section, 'wgclient1');
      expect(set.values, {'description': 'New name', 'endpoint_port': '51830'});
    });

    test('update peer replaces non-empty allowed_ips with UciSetList', () {
      final existing = _peer();
      final ops = WireGuardPlanner.planUpdatePeer(
        existing: existing,
        form: WireGuardPeerForm.fromPeer(existing)
            .copyWith(allowedIps: const ['10.10.0.5/32', 'fd10::5/128']),
      );
      final listOp = ops.whereType<UciSetList>().single;
      expect(listOp.section, 'wgclient1');
      expect(listOp.option, 'allowed_ips');
      expect(listOp.values, ['10.10.0.5/32', 'fd10::5/128']);
    });

    test('update peer clears with UciRemove for scalars and empty lists', () {
      final existing = _peer();
      final ops = WireGuardPlanner.planUpdatePeer(
        existing: existing,
        form: WireGuardPeerForm.fromPeer(existing).copyWith(
          allowedIps: const [],
          clearPrivateKey: true,
          clearPresharedKey: true,
          clearDescription: true,
          clearEndpointHost: true,
          clearEndpointPort: true,
          clearPersistentKeepalive: true,
          routeAllowedIps: false,
        ),
      );
      expect(ops.whereType<UciSetList>(), isEmpty);
      final removes = {
        for (final op in ops.whereType<UciRemove>()) op.option: op.section,
      };
      expect(
        removes.keys,
        containsAll([
          'private_key',
          'preshared_key',
          'description',
          'allowed_ips',
          'endpoint_host',
          'endpoint_port',
          'persistent_keepalive',
        ]),
      );
      expect(
        ops.whereType<UciRemove>().every((r) => r.section == 'wgclient1'),
        isTrue,
      );
      final set = ops.whereType<UciSet>().single;
      expect(set.values, {'route_allowed_ips': '0'});
    });

    test('delete / enable / disable peer', () {
      final existing = _peer();
      final del = WireGuardPlanner.planDeletePeer(existing);
      expect(del, hasLength(1));
      expect((del.single as UciRemove).section, 'wgclient1');
      expect((del.single as UciRemove).option, isNull);

      final disable = WireGuardPlanner.planSetPeerEnabled(
        peer: existing,
        enabled: false,
      );
      expect((disable.single as UciSet).values, {'disabled': '1'});
      expect(
        WireGuardPlanner.planSetPeerEnabled(peer: existing, enabled: true),
        isEmpty,
      );

      final disabled = _peer(disabled: true);
      final enable = WireGuardPlanner.planSetPeerEnabled(
        peer: disabled,
        enabled: true,
      );
      expect((enable.single as UciSet).values, {'disabled': '0'});
    });

    test('remove stored peer key', () {
      final existing = _peer();
      final ops = WireGuardPlanner.planRemoveStoredPeerKey(existing);
      expect((ops.single as UciRemove).option, 'private_key');
      expect(
        WireGuardPlanner.planRemoveStoredPeerKey(_peer(privateKey: null)),
        isEmpty,
      );
    });
  });

  group('tunnel planning', () {
    test('tunnel edit unchanged returns no ops', () {
      final existing = _tunnel(mtu: 1420, fwmark: '0x100');
      final ops = WireGuardPlanner.planUpdateTunnel(
        existing: existing,
        form: WireGuardTunnelForm.fromTunnel(existing),
      );
      expect(ops, isEmpty);
    });

    test('tunnel edit emits only changed options and clears with remove', () {
      final existing = _tunnel(mtu: 1420, fwmark: '0x100', description: 'A');
      final ops = WireGuardPlanner.planUpdateTunnel(
        existing: existing,
        form: WireGuardTunnelForm.fromTunnel(existing).copyWith(
          description: 'B',
          listenPort: 51821,
          addresses: ['10.20.0.1/24'],
          disabled: true,
        ),
      );
      final set = ops.whereType<UciSet>().single;
      expect(set.values, {
        'listen_port': '51821',
        'description': 'B',
        'disabled': '1',
      });
      final list = ops.whereType<UciSetList>().single;
      expect(list.option, 'addresses');
      expect(list.values, ['10.20.0.1/24']);
    });

    test('tunnel edit removes cleared mtu, fwmark and empty addresses', () {
      final existing = _tunnel(mtu: 1420, fwmark: '0x100', description: null);
      final ops = WireGuardPlanner.planUpdateTunnel(
        existing: existing,
        form: WireGuardTunnelForm(
          name: 'wg0',
          listenPort: 51820,
          addresses: const [],
          mtu: null,
          fwmark: null,
        ),
      );
      final removes = ops.whereType<UciRemove>().map((r) => r.option).toSet();
      expect(removes, {'addresses', 'mtu', 'fwmark'});
      expect(ops.whereType<UciSetList>(), isEmpty);
      expect(ops.whereType<UciSet>(), isEmpty);
    });

    test('regenerate server key writes only private_key and validates', () {
      final existing = _tunnel();
      final ops = WireGuardPlanner.planRegenerateServerKey(
        existing: existing,
        privateKey: _serverPrivate2,
        publicKey: 'NEWserverpublickeyAAAAAAAAAAAAAAAAAAAAAAAAA=',
      );
      final set = ops.single as UciSet;
      expect(set.values, {'private_key': _serverPrivate2Clamped});

      expect(
        WireGuardPlanner.planRegenerateServerKey(
          existing: existing,
          privateKey: _serverPrivate,
        ),
        isEmpty,
      );
      // A supplied private key is clamped to canonical form before compare.
      final clampedExisting = _tunnel().copyWith(
        privateKey: _serverPrivateClamped,
      );
      expect(clampedExisting.privateKey, _serverPrivateClamped);
      expect(
        WireGuardPlanner.planRegenerateServerKey(
          existing: clampedExisting,
          privateKey: _serverPrivate,
        ),
        isEmpty,
        reason: 'the supplied key clamps to the stored one',
      );
      expect(
        () => WireGuardPlanner.planRegenerateServerKey(
          existing: existing,
          privateKey: 'bad',
        ),
        throwsArgumentError,
      );
    });

    test('set tunnel enabled', () {
      final existing = _tunnel();
      final disable = WireGuardPlanner.planSetTunnelEnabled(
        tunnel: existing,
        enabled: false,
      );
      expect((disable.single as UciSet).values, {'disabled': '1'});
      expect(
        WireGuardPlanner.planSetTunnelEnabled(tunnel: existing, enabled: true),
        isEmpty,
      );
    });
  });

  group('tunnel create/delete forms', () {
    test('create form keeps privateKey out of toString', () {
      const form = WireGuardTunnelForm(name: 'wg1', privateKey: _serverPrivate);
      expect(form.toString(), isNot(contains(_serverPrivate)));
      expect(form.toString(), contains('<redacted'));
      final copy = form
          .copyWith(description: 'x')
          .copyWith(clearPrivateKey: true);
      expect(copy.privateKey, isNull);
      expect(form.copyWith(description: 'x').privateKey, _serverPrivate);
    });

    test('validation errors transition to valid plan for create', () {
      const form = WireGuardTunnelForm(
        name: 'wg1',
        privateKey: _serverPrivate,
        listenPort: 51830,
        addresses: ['10.77.0.1/24'],
      );
      final config = WireGuardConfig(tunnels: [_tunnel()]);
      expect(
        WireGuardPlanner.validateCreateTunnel(form, config: config).isValid,
        isTrue,
      );
      final plan = WireGuardPlanner.planCreateTunnel(
        config: config,
        form: form,
        zone: const WireGuardZoneChoice.none(),
      );
      expect(plan.operations.whereType<UciAdd>().single.name, 'wg1');
    });
  });

  group('next address allocation', () {
    test('IPv4 starts at .2, skips server and existing peers', () {
      final tunnel = _tunnel(
        peers: [
          _peer(),
          _peer(
            section: 'wgclient2',
            publicKey: _peer2Public,
            allowedIps: const ['10.10.0.3/32'],
          ),
        ],
      );
      final next = WireGuardPlanner.nextAddresses(tunnel);
      expect(next.ipv4, '10.10.0.4/32');
      expect(next.ipv4TunnelAddress, '10.10.0.4/24');
    });

    test('IPv4 skips network, broadcast and gaps', () {
      final tunnel = _tunnel(
        addresses: const ['10.0.0.1/29'],
        peers: [
          _peer(allowedIps: const ['10.0.0.3/32']),
          _peer(
            section: 'wgclient2',
            publicKey: _peer2Public,
            allowedIps: const ['10.0.0.2/32', '10.0.0.4/32'],
          ),
        ],
      );
      final next = WireGuardPlanner.nextAddresses(tunnel);
      // .1 server, .2 and .3 and .4 used, .5 is next.
      expect(next.ipv4, '10.0.0.5/32');
    });

    test('IPv4 /30 exhausted returns null', () {
      final tunnel = _tunnel(
        addresses: const ['10.0.0.1/30'],
        peers: [
          _peer(allowedIps: const ['10.0.0.2/32']),
        ],
      );
      expect(WireGuardPlanner.nextAddresses(tunnel).ipv4, isNull);
    });

    test('IPv6 allocation from tunnel subnet with compression', () {
      final tunnel = _tunnel(
        addresses: const ['10.10.0.1/24', 'fd10:10::1/64'],
        peers: [
          _peer(allowedIps: const ['10.10.0.2/32', 'fd10:10::2/128']),
        ],
      );
      final next = WireGuardPlanner.nextAddresses(tunnel);
      expect(next.ipv6, 'fd10:10::3/128');
      expect(next.ipv6TunnelAddress, 'fd10:10::3/64');
    });

    test('IPv6 /126 and /127 boundaries', () {
      final tunnel = _tunnel(
        addresses: const ['fd10::1/126'],
        ip6: const [],
        peers: [
          _peer(allowedIps: const ['fd10::2/128', 'fd10::3/128']),
        ],
      );
      expect(WireGuardPlanner.nextAddresses(tunnel).ipv6, isNull);

      final pairTunnel = _tunnel(
        addresses: const ['fd10::/127'],
        ip6: const [],
      );
      expect(WireGuardPlanner.nextAddresses(pairTunnel).ipv6, 'fd10::1/128');
    });
  });

  group('correctness fixes', () {
    test('AllowedIPs collision detects broader CIDR overlap', () {
      final tunnel = _tunnel(
        peers: [
          _peer(section: 'wgclient1', allowedIps: const ['10.10.0.0/24']),
        ],
      );
      final config = WireGuardConfig(tunnels: [tunnel]);
      final form = WireGuardPeerForm(
        publicKey: _peer2Public,
        allowedIps: const ['10.10.0.5/32'],
      );
      final result = WireGuardPlanner.validatePeer(
        form,
        config: config,
        interfaceSection: 'wg0',
      );
      expect(result.errors, contains(contains('already used')));
    });

    test('broad subnets allocate from a bounded first host', () {
      final tunnel = WireGuardTunnel(
        name: 'wg0',
        section: 'wg0',
        device: 'wg0',
        addresses: const ['10.0.0.1/8', 'fd00::1/48'],
      );
      final next = WireGuardPlanner.nextAddresses(tunnel);
      expect(next.ipv4, '10.0.0.2/32');
      expect(next.ipv6, 'fd00::2/128');
    });

    test('rename in tunnel edit is rejected cleanly', () {
      final existing = _tunnel();
      final result = WireGuardPlanner.validateTunnel(
        WireGuardTunnelForm(
          name: 'wg1',
          listenPort: existing.listenPort,
          addresses: existing.addresses,
        ),
        existing: existing,
      );
      expect(result.isValid, isFalse);
      expect(result.errors, contains(contains('cannot be changed')));
    });

    test('planUpdateTunnel compares configured listen port (absent stays '
        'no-op)', () {
      final existing = WireGuardTunnel(
        name: 'wg0',
        section: 'wg0',
        device: 'wg0',
        addresses: const ['10.10.0.1/24'],
      );
      final ops = WireGuardPlanner.planUpdateTunnel(
        existing: existing,
        form: WireGuardTunnelForm.fromTunnel(existing),
      );
      expect(ops, isEmpty);
    });

    test('mutually exclusive key operations rejected', () {
      final form = WireGuardPeerForm(
        publicKey: _peerPublic,
        privateKey: _peerPrivate,
        removeStoredPrivateKey: true,
      );
      expect(form.hasConflictingKeyOps, isTrue);
      expect(
        WireGuardPlanner.validatePeer(form).errors,
        contains(contains('only one key operation')),
      );
    });

    test('removeStoredPrivateKey clears stored key on update', () {
      final existing = _peer();
      final ops = WireGuardPlanner.planUpdatePeer(
        existing: existing,
        form: WireGuardPeerForm.fromPeer(existing)
            .copyWith(removeStoredPrivateKey: true, clearPrivateKey: true),
      );
      expect(
        ops.whereType<UciRemove>().any((r) => r.option == 'private_key'),
        isTrue,
      );
    });

    test('prefix-only luci_mobile zone is not deleted on tunnel delete', () {
      final tunnel = WireGuardTunnel(
        name: 'wgtest0',
        section: 'wgtest0',
        device: 'wgtest0',
        addresses: const ['10.99.99.1/24'],
        peers: const [],
      );
      const prefixOnly = FirewallZone(
        section: 'luci_mobile_wg_wgtest0',
        name: 'luci_mobile_wg_wgtest0',
        networks: ['wgtest0'],
      );
      final plan = WireGuardPlanner.planDeleteTunnel(
        tunnel: tunnel,
        zones: const [prefixOnly],
      );
      expect(plan.removedOwnedZoneSections, isEmpty);
      expect(plan.updatedZoneSections, ['luci_mobile_wg_wgtest0']);
      // Removes membership option only, never the zone section itself.
      final fwRemoves = plan.operations
          .whereType<UciRemove>()
          .where((op) => op.config == 'firewall')
          .toList();
      expect(fwRemoves, hasLength(1));
      expect(fwRemoves.single.section, 'luci_mobile_wg_wgtest0');
      expect(fwRemoves.single.option, 'network');
    });

    test('planCreateTunnel exposes UDP allow rule warning when absent', () {
      final plan = WireGuardPlanner.planCreateTunnel(
        config: WireGuardConfig.empty,
        form: const WireGuardTunnelForm(
          name: 'wgtest0',
          listenPort: 51829,
          addresses: ['10.99.99.1/24'],
          privateKey: _serverPrivate,
        ),
        zone: const WireGuardZoneChoice.existingConfirmed('cfgw'),
        zones: const [
          FirewallZone(
            section: 'cfgw',
            name: 'wg',
            input: 'ACCEPT',
            output: 'ACCEPT',
            forward: 'ACCEPT',
            networks: ['wg0'],
          ),
        ],
        firewallValues: {
          'cfgw': {
            '.type': 'zone',
            '.name': 'cfgw',
            'name': 'wg',
            'network': ['wg0'],
          },
        },
      );
      expect(plan.udpAllowRuleNeeded, isTrue);
      expect(plan.warnings.single, contains('UDP port 51829'));
    });
  });
  group('validateCreateTunnel', () {
    test('accepts a well-formed new tunnel', () {
      final result = WireGuardPlanner.validateCreateTunnel(
        _createForm,
        config: WireGuardConfig(
          tunnels: [
            _lifecycleTunnel(
              name: 'wg0',
              section: 'wg0',
              device: 'wg0',
            ).copyWith(listenPort: 51820),
          ],
        ),
        takenSections: {'lan', 'wg0'},
      );
      expect(result.isValid, isTrue, reason: '${result.errors}');
    });

    test('rejects name collisions with existing network sections', () {
      final config = WireGuardConfig(
        tunnels: [_lifecycleTunnel(name: 'wg0', section: 'wg0', device: 'wg0')],
      );
      expect(
        WireGuardPlanner.validateCreateTunnel(
          _createForm.copyWith(name: 'wg0'),
          config: config,
          takenSections: {'wg0'},
        ).errors,
        contains(contains('exists')),
      );
      expect(
        WireGuardPlanner.validateCreateTunnel(
          _createForm.copyWith(name: 'wgclient1'),
          config: config,
          takenSections: {'wgclient1'},
        ).errors,
        contains(contains('exists')),
      );
      // A WireGuard tunnel matched by kernel device name also collides.
      final renamed = WireGuardConfig(
        tunnels: [_lifecycleTunnel(name: 'vpn', section: 'vpn', device: 'wg0')],
      );
      expect(
        WireGuardPlanner.validateCreateTunnel(
          _createForm.copyWith(name: 'wg0'),
          config: renamed,
        ).errors,
        anyElement(contains('already exists')),
      );
    });

    test(
      'rejects invalid names, missing/invalid key, port, addresses, mtu',
      () {
        final badName = WireGuardPlanner.validateCreateTunnel(
          _createForm.copyWith(name: 'bad name!'),
        );
        expect(badName.errors, anyElement(contains('Interface name')));

        final missingKey = WireGuardPlanner.validateCreateTunnel(
          _createForm.copyWith(clearPrivateKey: true),
        );
        expect(
          missingKey.errors,
          anyElement(contains('private key is required')),
        );

        final badKey = WireGuardPlanner.validateCreateTunnel(
          _createForm.copyWith(privateKey: 'not-a-key'),
        );
        expect(badKey.errors, anyElement(contains('Private key')));

        final noPort = WireGuardPlanner.validateCreateTunnel(
          const WireGuardTunnelForm(name: 'wg1', privateKey: _serverPrivate),
        );
        expect(noPort.errors, anyElement(contains('Listen port is required')));

        final badPort = WireGuardPlanner.validateCreateTunnel(
          _createForm.copyWith(listenPort: 70000),
        );
        expect(badPort.errors, anyElement(contains('Listen port must be')));

        final noAddresses = WireGuardPlanner.validateCreateTunnel(
          _createForm.copyWith(addresses: const []),
        );
        expect(noAddresses.errors, anyElement(contains('At least one')));

        final badAddress = WireGuardPlanner.validateCreateTunnel(
          _createForm.copyWith(addresses: const ['10.99.99.1', 'nope']),
        );
        expect(
          badAddress.errors,
          anyElement(contains('Invalid interface address')),
        );
        expect(badAddress.errors, hasLength(2));

        final dupAddress = WireGuardPlanner.validateCreateTunnel(
          _createForm.copyWith(
            addresses: const ['10.99.99.1/24', '10.99.99.1/24'],
          ),
        );
        expect(dupAddress.errors, anyElement(contains('Duplicate')));

        final badMtu = WireGuardPlanner.validateCreateTunnel(
          _createForm.copyWith(mtu: 10),
        );
        expect(badMtu.errors, anyElement(contains('MTU')));

        final badFwmark = WireGuardPlanner.validateCreateTunnel(
          _createForm.copyWith(fwmark: '0xzz'),
        );
        expect(badFwmark.errors, anyElement(contains('Fwmark')));
      },
    );

    test('rejects listen port collisions with existing tunnels', () {
      final config = WireGuardConfig(
        tunnels: [_lifecycleTunnel(name: 'wg0', section: 'wg0', device: 'wg0')],
      );
      expect(
        WireGuardPlanner.validateCreateTunnel(
          _createForm.copyWith(listenPort: 51829),
          config: config,
        ).errors,
        contains(contains('already used')),
      );
      expect(
        WireGuardPlanner.validateCreateTunnel(
          _createForm.copyWith(listenPort: 51830),
          config: config,
        ).isValid,
        isTrue,
      );
    });
  });

  group('planCreateTunnel', () {
    final emptyConfig = WireGuardConfig.empty;

    test(
      'owned zone: named interface add with list addresses plus owned zone',
      () {
        final plan = WireGuardPlanner.planCreateTunnel(
          config: emptyConfig,
          form: _createForm,
          zone: const WireGuardZoneChoice.owned(),
        );
        expect(plan.networkOperations, hasLength(1));
        final add = plan.operations.whereType<UciAdd>().firstWhere(
          (op) => op.config == 'network',
        );
        expect(add.name, 'wgtest0');
        expect(add.type, 'interface');
        expect(add.values, {
          'proto': 'wireguard',
          'private_key': _serverPrivateClamped,
          'listen_port': '51829',
          'addresses': ['10.99.99.1/24'],
          'mtu': '1420',
          'fwmark': '0x100',
          'description': 'Test VPN',
        });
        expect(add.values.containsKey('public_key'), isFalse);
        expect(add.values.containsKey('disabled'), isFalse);
        expect(plan.peerSectionType, 'wireguard_wgtest0');

        final fwAdds = plan.operations
            .whereType<UciAdd>()
            .where((op) => op.config == 'firewall')
            .toList();
        final zoneAdd = fwAdds.firstWhere((op) => op.type == 'zone');
        expect(zoneAdd.name, 'luci_mobile_wg_wgtest0');
        expect(zoneAdd.values['name'], 'luci_mobile_wg_wgtest0');
        expect(zoneAdd.values['input'], 'ACCEPT');
        expect(zoneAdd.values['output'], 'ACCEPT');
        expect(zoneAdd.values['forward'], 'ACCEPT');
        expect(zoneAdd.values['masq'], '1');
        expect(zoneAdd.values['mtu_fix'], '1');
        // No inline marker option (fw4 warns about unknown zone options);
        // ownership is recorded in a separate sidecar section type fw4
        // ignores.
        expect(zoneAdd.values.containsKey('luci_mobile_owned'), isFalse);
        expect(zoneAdd.values['network'], ['wgtest0']);
        final markerAdd = fwAdds.firstWhere(
          (op) => op.type == FirewallPlanner.ownedMarkerSectionType,
        );
        expect(
          markerAdd.values[FirewallPlanner.ownedMarkerSectionOption],
          'luci_mobile_wg_wgtest0',
        );
        expect(markerAdd.name, isNotNull);
        expect(plan.zoneKind, WireGuardZoneKind.owned);
        expect(plan.zoneSection, 'luci_mobile_wg_wgtest0');
        expect(plan.zoneName, 'luci_mobile_wg_wgtest0');
        // No firewall UDP allow rule was supplied: the plan warns and exposes
        // that a rule is needed (the app never edits user rules).
        expect(plan.warnings, hasLength(1));
        expect(plan.warnings.single, contains('UDP port 51829'));
        expect(plan.udpAllowRuleNeeded, isTrue);
        expect(plan.udpAllowRulePresent, isNull);
        expect(plan.touchesFirewall, isTrue);
      },
    );

    test('owned zone names are unique against sections, zone names and extra taken names', () {
      final plan = WireGuardPlanner.planCreateTunnel(
        config: emptyConfig,
        form: _createForm,
        zone: const WireGuardZoneChoice.owned(),
        zones: const [
          FirewallZone(
            section: 'cfg09',
            name: 'luci_mobile_wg_wgtest0',
            networks: ['wg0'],
          ),
        ],
      );
      final zoneAdd = plan.operations.whereType<UciAdd>().firstWhere(
        (op) => op.config == 'firewall' && op.type == 'zone',
      );
      expect(zoneAdd.name, 'luci_mobile_wg_wgtest0_2');
      expect(zoneAdd.values['name'], 'luci_mobile_wg_wgtest0_2');

      // An existing section name `luci_mobile_wg_wgtest0` pushes to _2 as well.
      final second = WireGuardPlanner.planCreateTunnel(
        config: emptyConfig,
        form: _createForm,
        zone: const WireGuardZoneChoice.owned(),
        takenFirewallSections: const {'luci_mobile_wg_wgtest0'},
      );
      expect(
        second.operations
            .whereType<UciAdd>()
            .firstWhere((op) => op.config == 'firewall' && op.type == 'zone')
            .name,
        'luci_mobile_wg_wgtest0_2',
      );
    });

    test('existing zone: UciSetList adding membership, preserving others and rules', () {
      final plan = WireGuardPlanner.planCreateTunnel(
        config: emptyConfig,
        form: _createForm,
        zone: const WireGuardZoneChoice.existingConfirmed('cfg02dc81'),
        zones: const [_lanZone, _wanZone, _vpnZone],
      );
      expect(plan.zoneKind, WireGuardZoneKind.existing);
      expect(plan.zoneSection, 'cfg02dc81');
      expect(plan.zoneName, 'lan');
      final fwOps = plan.operations
          .where((op) => op.config == 'firewall')
          .toList();
      expect(fwOps, hasLength(1));
      final list = fwOps.single as UciSetList;
      expect(list.section, 'cfg02dc81');
      expect(list.option, 'network');
      expect(list.values, ['lan', 'guest', 'wgtest0']);
      // Only one zone is touched; no adds or deletes of zones/rules.
      expect(
        plan.operations.where(
          (op) => op.config == 'firewall' && op is! UciSetList,
        ),
        isEmpty,
      );
      // Firewall values were not supplied, so the UDP allow rule warning is
      // surfaced (the UI warns about it).
      expect(plan.udpAllowRuleNeeded, isTrue);
    });

    test('existing zone can be addressed by its display name', () {
      final plan = WireGuardPlanner.planCreateTunnel(
        config: emptyConfig,
        form: _createForm,
        zone: const WireGuardZoneChoice.existingConfirmed('wg'),
        zones: const [_vpnZone],
      );
      expect(plan.zoneSection, 'cfgw');
      expect(plan.zoneName, 'wg');
      final list = plan.operations.whereType<UciSetList>().single;
      expect(list.values, ['wg0', 'wgtest0']);
    });

    test(
      'existing zone already listing the network produces no firewall op',
      () {
        const zone = FirewallZone(
          section: 'cfgw',
          name: 'wg',
          networks: ['wgtest0', 'wg0'],
        );
        final plan = WireGuardPlanner.planCreateTunnel(
          config: emptyConfig,
          form: _createForm,
          zone: const WireGuardZoneChoice.existingConfirmed('cfgw'),
          zones: const [zone],
        );
        expect(plan.touchesFirewall, isFalse);
        expect(plan.operations.whereType<UciAdd>(), hasLength(1));
      },
    );

    test('unknown existing zone throws', () {
      expect(
        () => WireGuardPlanner.planCreateTunnel(
          config: emptyConfig,
          form: _createForm,
          zone: const WireGuardZoneChoice.existingConfirmed('does_not_exist'),
          zones: const [_lanZone],
        ),
        throwsArgumentError,
      );
    });

    test('unconfirmed existing zone choice is rejected', () {
      expect(
        () => WireGuardPlanner.planCreateTunnel(
          config: emptyConfig,
          form: _createForm,
          zone: const WireGuardZoneChoice.existing('cfgw'),
          zones: const [_vpnZone],
        ),
        throwsArgumentError,
      );
    });

    test('none zone: no firewall ops, warning explains unreachability', () {
      final plan = WireGuardPlanner.planCreateTunnel(
        config: emptyConfig,
        form: _createForm,
        zone: const WireGuardZoneChoice.none(),
        zones: const [_lanZone],
      );
      expect(plan.touchesFirewall, isFalse);
      expect(plan.zoneSection, isNull);
      // No zone selected plus no UDP allow rule.
      expect(plan.warnings.any((w) => w.contains('firewall zone')), isTrue);
      expect(plan.udpAllowRuleNeeded, isTrue);
      expect(plan.operations.where((op) => op.config == 'firewall'), isEmpty);
    });

    test('invalid form throws ArgumentError before producing ops', () {
      expect(
        () => WireGuardPlanner.planCreateTunnel(
          config: emptyConfig,
          form: _createForm.copyWith(name: 'wg0'),
          zone: const WireGuardZoneChoice.none(),
          takenNetworkSections: const {'wg0'},
        ),
        throwsArgumentError,
      );
      expect(
        () => WireGuardPlanner.planCreateTunnel(
          config: emptyConfig,
          form: _createForm.copyWith(clearPrivateKey: true),
          zone: const WireGuardZoneChoice.none(),
        ),
        throwsArgumentError,
      );
    });

    test(
      'all operations are a cross-config batch suitable for applyUciOperations',
      () {
        final plan = WireGuardPlanner.planCreateTunnel(
          config: emptyConfig,
          form: _createForm,
          zone: const WireGuardZoneChoice.owned(),
        );
        final configs = {for (final op in plan.operations) op.config};
        expect(configs, {'network', 'firewall'});
        // Network ops first, then firewall; address list is carried as an array
        // in the add values (rpcd creates list entries).
        expect(plan.operations.first.config, 'network');
        expect(plan.operations.last.config, 'firewall');
      },
    );
  });

  group('planDeleteTunnel', () {
    test('cascade: peers, interface, membership and app-owned zone', () {
      final tunnel = _lifecycleTunnel(
        peers: [
          _lifecyclePeer(section: 'wgpeer1'),
          _lifecyclePeer(section: 'wgpeer2', publicKey: _peer2Public),
        ],
      );
      final plan = WireGuardPlanner.planDeleteTunnel(
        tunnel: tunnel,
        zones: const [_ownedZone, _lanZone, _wanZone],
      );
      final removes = plan.operations.whereType<UciRemove>().toList();
      final networkRemoves = removes
          .where((r) => r.config == 'network')
          .toList();
      expect(networkRemoves.map((r) => r.section), [
        'wgpeer1',
        'wgpeer2',
        'wgtest0',
      ]);
      expect(networkRemoves.every((r) => r.option == null), isTrue);

      final firewallRemoves = removes
          .where((r) => r.config == 'firewall')
          .toList();
      expect(firewallRemoves.map((r) => r.section), ['luci_mobile_wg_wgtest0']);
      expect(firewallRemoves.single.option, isNull);
      // Without marker data the zone removal is still just the section
      // delete; sidecar cleanup is covered below with markerSectionsByZone.
      expect(plan.removedPeerSections, ['wgpeer1', 'wgpeer2']);
      expect(plan.removedOwnedZoneSections, ['luci_mobile_wg_wgtest0']);
      expect(plan.updatedZoneSections, isEmpty);
      expect(plan.touchesFirewall, isTrue);
      // The LAN and WAN zones are never touched.
      expect(
        plan.operations.any(
          (op) =>
              op.config == 'firewall' &&
              op is UciRemove &&
              op.section == _lanZone.section,
        ),
        isFalse,
      );
    });

    test('discovers peer sections from network values as well as model', () {
      final tunnel = _lifecycleTunnel(peers: const []);
      final plan = WireGuardPlanner.planDeleteTunnel(
        tunnel: tunnel,
        networkValues: {
          'wgtest0': {'.type': 'interface', '.name': 'wgtest0'},
          'orphanPeer': {'.type': 'wireguard_wgtest0', '.name': 'orphanPeer'},
          'otherPeer': {'.type': 'wireguard_wg0', '.name': 'otherPeer'},
          'lan': {'.type': 'interface', '.name': 'lan'},
        },
      );
      expect(plan.removedPeerSections, ['orphanPeer']);
      final sections = plan.operations
          .whereType<UciRemove>()
          .map((r) => r.section)
          .toList();
      expect(sections, ['orphanPeer', 'wgtest0']);
      // wireguard_wg0 peer belongs to another interface and is preserved.
      expect(sections, isNot(contains('otherPeer')));
      expect(sections, isNot(contains('lan')));
    });

    test('explicit peerSections override is honored', () {
      final plan = WireGuardPlanner.planDeleteTunnel(
        tunnel: _lifecycleTunnel(),
        peerSections: const ['customPeer'],
      );
      expect(plan.removedPeerSections, ['customPeer']);
      expect(plan.operations.first, isA<UciRemove>());
      expect((plan.operations.first as UciRemove).section, 'customPeer');
    });

    test(
      'removes membership of user-owned zone, preserving other networks',
      () {
        const vpn = FirewallZone(
          section: 'cfgw',
          name: 'wg',
          input: 'ACCEPT',
          output: 'ACCEPT',
          forward: 'ACCEPT',
          masq: true,
          networks: ['wg0', 'wgtest0'],
        );
        final plan = WireGuardPlanner.planDeleteTunnel(
          tunnel: _lifecycleTunnel(),
          zones: const [vpn, _lanZone],
        );
        expect(plan.removedOwnedZoneSections, isEmpty);
        expect(plan.updatedZoneSections, ['cfgw']);
        final list = plan.operations.whereType<UciSetList>().single;
        expect(list.config, 'firewall');
        expect(list.section, 'cfgw');
        expect(list.option, 'network');
        expect(list.values, ['wg0']);
        // No firewall section removals: user-owned zone preserved.
        expect(
          plan.operations.where(
            (op) => op.config == 'firewall' && op is UciRemove,
          ),
          isEmpty,
        );
      },
    );

    test('removing last network from user-owned zone removes the list option, not the zone', () {
      const userZone = FirewallZone(
        section: 'cfgw',
        name: 'wg',
        networks: ['wgtest0'],
      );
      final plan = WireGuardPlanner.planDeleteTunnel(
        tunnel: _lifecycleTunnel(),
        zones: const [userZone],
      );
      expect(plan.updatedZoneSections, ['cfgw']);
      expect(plan.removedOwnedZoneSections, isEmpty);
      final op = plan.operations.singleWhere((op) => op.config == 'firewall');
      expect(op, isA<UciRemove>());
      expect((op as UciRemove).section, 'cfgw');
      expect(op.option, 'network');
    });

    test(
      'owned zone shared with another tunnel keeps the remaining network',
      () {
        const sharedOwned = FirewallZone(
          section: 'luci_mobile_wg_shared',
          name: 'luci_mobile_wg_shared',
          networks: ['wg0', 'wgtest0'],
        );
        final plan = WireGuardPlanner.planDeleteTunnel(
          tunnel: _lifecycleTunnel(),
          zones: const [sharedOwned],
        );
        expect(plan.removedOwnedZoneSections, isEmpty);
        expect(plan.updatedZoneSections, ['luci_mobile_wg_shared']);
        final list = plan.operations.whereType<UciSetList>().single;
        expect(list.values, ['wg0']);
      },
    );

    test('matches tunnel by kernel device name when section differs', () {
      const zone = FirewallZone(section: 'cfgw', name: 'wg', networks: ['wg0']);
      final tunnel = _lifecycleTunnel(
        name: 'vpn',
        section: 'vpn',
        device: 'wg0',
      );
      final plan = WireGuardPlanner.planDeleteTunnel(
        tunnel: tunnel,
        zones: const [zone],
      );
      expect(
        plan.operations.whereType<UciRemove>().map((r) => r.section),
        contains('vpn'),
      );
      // `wg0` was the zone's only network: the option is removed, the
      // user-owned zone section itself stays.
      final op = plan.operations.singleWhere((op) => op.config == 'firewall');
      expect(op, isA<UciRemove>());
      expect((op as UciRemove).section, 'cfgw');
      expect(op.option, 'network');
      expect(plan.updatedZoneSections, ['cfgw']);
    });

    test('live-only tunnel throws', () {
      expect(
        () => WireGuardPlanner.planDeleteTunnel(
          tunnel: const WireGuardTunnel(name: 'wg0'),
        ),
        throwsArgumentError,
      );
    });

    test('no zone membership gives a warning and no firewall ops', () {
      final plan = WireGuardPlanner.planDeleteTunnel(
        tunnel: _lifecycleTunnel(),
        zones: const [_lanZone],
      );
      expect(plan.touchesFirewall, isFalse);
      expect(plan.warnings, isNotEmpty);
    });

    test('owned zone delete removes its ownership sidecar section', () {
      final plan = WireGuardPlanner.planDeleteTunnel(
        tunnel: _lifecycleTunnel(),
        zones: const [_ownedZone],
        markerSectionsByZone: const {
          'luci_mobile_wg_wgtest0': {
            'luci_mobile_owned_zone_luci_mobile_wg_wgtest0',
          },
        },
      );
      final firewallRemoves = plan.operations
          .whereType<UciRemove>()
          .where((r) => r.config == 'firewall')
          .map((r) => r.section)
          .toList();
      expect(firewallRemoves, [
        'luci_mobile_owned_zone_luci_mobile_wg_wgtest0',
        'luci_mobile_wg_wgtest0',
      ]);
      expect(plan.removedOwnedZoneSections, ['luci_mobile_wg_wgtest0']);
    });

    test('legacy inline marker option is removed with the owned zone', () {
      final plan = WireGuardPlanner.planDeleteTunnel(
        tunnel: _lifecycleTunnel(),
        zones: const [_ownedZone],
        legacyInlineMarkerZones: const {'luci_mobile_wg_wgtest0'},
      );
      final firewallOps = plan.operations
          .where((op) => op.config == 'firewall')
          .toList();
      final optionRemove = firewallOps.whereType<UciRemove>().firstWhere(
        (r) => r.option != null,
      );
      expect(optionRemove.section, 'luci_mobile_wg_wgtest0');
      expect(optionRemove.option, FirewallPlanner.legacyOwnedMarkerOption);
      expect(
        firewallOps.whereType<UciRemove>().last.section,
        'luci_mobile_wg_wgtest0',
      );
    });
  });

  group('taken network sections', () {
    test('pending network adds only are free to re-add', () {
      final pending = UciChangeSet.fromWire({
        'network': [
          ['set', 'wgtest0', 'interface'],
          ['set', 'wgtest0', 'proto', 'wireguard'],
        ],
      });
      expect(
        WireGuardPlanner.takenNetworkSections({
          'lan',
          'wgtest0',
          'cfg01',
        }, pending),
        {'lan', 'cfg01'},
      );
      expect(WireGuardPlanner.takenNetworkSections({'lan', 'wgtest0'}, null), {
        'lan',
        'wgtest0',
      });
    });

    test(
      'taken firewall zone names include zone names, excluding pending adds',
      () {
        final pending = UciChangeSet.fromWire({
          'firewall': [
            ['set', 'luci_mobile_wg_wgtest0', 'zone'],
          ],
        });
        final taken = WireGuardPlanner.takenFirewallZoneNames(
          {'cfg02dc81', 'cfg03dc81', 'luci_mobile_wg_wgtest0'},
          const [_lanZone, _wanZone],
          pending,
        );
        expect(taken, containsAll(['cfg02dc81', 'cfg03dc81', 'lan', 'wan']));
        expect(taken, isNot(contains('luci_mobile_wg_wgtest0')));
      },
    );
  });
}
