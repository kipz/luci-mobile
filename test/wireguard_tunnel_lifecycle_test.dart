import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/models/firewall_config.dart';
import 'package:luci_mobile/models/router_capabilities.dart';
import 'package:luci_mobile/models/uci_change.dart';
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
const _peerPublic = 'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _peerPublic2 = 'PEER2publickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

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

WireGuardPeerStatus _peer({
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
  TestWidgetsFlutterBinding.ensureInitialized();

  group('validateCreateTunnel', () {
    test('accepts a well-formed new tunnel', () {
      final result = WireGuardPlanner.validateCreateTunnel(
        _createForm,
        config: WireGuardConfig(
          tunnels: [
            _tunnel(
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
        tunnels: [_tunnel(name: 'wg0', section: 'wg0', device: 'wg0')],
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
        tunnels: [_tunnel(name: 'vpn', section: 'vpn', device: 'wg0')],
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
        tunnels: [_tunnel(name: 'wg0', section: 'wg0', device: 'wg0')],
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
      final tunnel = _tunnel(
        peers: [
          _peer(section: 'wgpeer1'),
          _peer(section: 'wgpeer2', publicKey: _peerPublic2),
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
      final tunnel = _tunnel(peers: const []);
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
        tunnel: _tunnel(),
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
          tunnel: _tunnel(),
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
        tunnel: _tunnel(),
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
          tunnel: _tunnel(),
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
      final tunnel = _tunnel(name: 'vpn', section: 'vpn', device: 'wg0');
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
        tunnel: _tunnel(),
        zones: const [_lanZone],
      );
      expect(plan.touchesFirewall, isFalse);
      expect(plan.warnings, isNotEmpty);
    });

    test('owned zone delete removes its ownership sidecar section', () {
      final plan = WireGuardPlanner.planDeleteTunnel(
        tunnel: _tunnel(),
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
        tunnel: _tunnel(),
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

  group('FirewallPlanner zone helpers', () {
    test('planAddZoneNetwork preserves existing entries and is a no-op when present', () {
      final ops = FirewallPlanner.planAddZoneNetwork(
        zone: _lanZone,
        network: 'wg1',
      );
      final list = ops.single as UciSetList;
      expect(list.config, 'firewall');
      expect(list.section, 'cfg02dc81');
      expect(list.option, 'network');
      expect(list.values, ['lan', 'guest', 'wg1']);

      expect(
        FirewallPlanner.planAddZoneNetwork(zone: _lanZone, network: 'lan'),
        isEmpty,
      );
      expect(
        () => FirewallPlanner.planAddZoneNetwork(zone: _lanZone, network: '  '),
        throwsArgumentError,
      );
    });

    test(
      'planRemoveZoneNetworks edits list or removes option when emptying',
      () {
        final list =
            FirewallPlanner.planRemoveZoneNetworks(
                  zone: _lanZone,
                  networks: const ['guest'],
                ).single
                as UciSetList;
        expect(list.values, ['lan']);

        final remove =
            FirewallPlanner.planRemoveZoneNetworks(
                  zone: const FirewallZone(
                    section: 'cfg1',
                    name: 'x',
                    networks: ['wg0'],
                  ),
                  networks: const ['wg0'],
                ).single
                as UciRemove;
        expect(remove.section, 'cfg1');
        expect(remove.option, 'network');

        expect(
          FirewallPlanner.planRemoveZoneNetworks(
            zone: _lanZone,
            networks: const ['nope'],
          ),
          isEmpty,
        );
        expect(
          FirewallPlanner.planRemoveZoneNetworks(
            zone: _lanZone,
            networks: const [],
          ),
          isEmpty,
        );
      },
    );

    test(
      'planCreateWireGuardZone uses owned prefix, unique names, VPN defaults',
      () {
        final ops = FirewallPlanner.planCreateWireGuardZone(
          tunnelName: 'wgtest0',
          network: 'wgtest0',
          takenSections: const {'luci_mobile_wg_wgtest0'},
        );
        final adds = ops.whereType<UciAdd>().toList();
        expect(adds, hasLength(2));
        final add = adds.firstWhere((op) => op.type == 'zone');
        expect(add.config, 'firewall');
        expect(add.name, 'luci_mobile_wg_wgtest0_2');
        expect(add.values['name'], 'luci_mobile_wg_wgtest0_2');
        expect(add.values['input'], 'ACCEPT');
        expect(add.values['output'], 'ACCEPT');
        expect(add.values['forward'], 'ACCEPT');
        expect(add.values['masq'], '1');
        expect(add.values['network'], ['wgtest0']);
        expect(add.values.containsKey('luci_mobile_owned'), isFalse);
        final marker = adds.firstWhere(
          (op) => op.type == FirewallPlanner.ownedMarkerSectionType,
        );
        expect(marker.config, 'firewall');
        expect(
          marker.values[FirewallPlanner.ownedMarkerSectionOption],
          'luci_mobile_wg_wgtest0_2',
        );
        expect(marker.identity, const [
          FirewallPlanner.ownedMarkerSectionOption,
        ]);
      },
    );

    test('planDeleteOwnedZone refuses user-owned zones', () {
      expect(
        () => FirewallPlanner.planDeleteOwnedZone(_lanZone),
        throwsArgumentError,
      );
      final op =
          FirewallPlanner.planDeleteOwnedZone(_ownedZone).single as UciRemove;
      expect(op.section, 'luci_mobile_wg_wgtest0');
      expect(op.option, isNull);
    });

    test('isOwnedZoneSection uses the app prefix only', () {
      expect(FirewallPlanner.isOwnedZoneSection('luci_mobile_wg_wg0'), isTrue);
      expect(FirewallPlanner.isOwnedZoneSection('cfgw'), isFalse);
      expect(FirewallPlanner.isOwnedZoneSection('wg'), isFalse);
    });
  });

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
