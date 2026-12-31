import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/models/firewall_config.dart';
import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/services/firewall_planner.dart';
import 'package:luci_mobile/services/wireguard_zone_planner.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('WireGuard zone ownership and membership', () {
    const lan = FirewallZone(
      section: 'z_lan',
      name: 'lan',
      input: 'ACCEPT',
      output: 'ACCEPT',
      forward: 'ACCEPT',
      networks: ['lan', 'guest'],
    );
    const userZone = FirewallZone(
      section: 'z_wg',
      name: 'wg',
      networks: ['wg0'],
    );

    test('adding membership preserves existing networks via UciSetList', () {
      final ops = WireGuardZonePlanner.planAddZoneNetwork(
        zone: lan,
        network: 'wg1',
      );
      final op = ops.single as UciSetList;
      expect(op.config, 'firewall');
      expect(op.section, 'z_lan');
      expect(op.option, 'network');
      expect(op.values, ['lan', 'guest', 'wg1']);
    });

    test('adding an existing member is a no-op; empty network rejected', () {
      expect(
        WireGuardZonePlanner.planAddZoneNetwork(zone: lan, network: 'lan'),
        isEmpty,
      );
      expect(
        () => WireGuardZonePlanner.planAddZoneNetwork(zone: lan, network: ''),
        throwsArgumentError,
      );
    });

    test(
      'removing membership preserves remaining; empty list removes option',
      () {
        final edit =
            WireGuardZonePlanner.planRemoveZoneNetworks(
                  zone: lan,
                  networks: const ['guest'],
                ).single
                as UciSetList;
        expect(edit.values, ['lan']);

        final clear =
            WireGuardZonePlanner.planRemoveZoneNetworks(
                  zone: userZone,
                  networks: const ['wg0'],
                ).single
                as UciRemove;
        expect(clear.section, 'z_wg');
        expect(clear.option, 'network');
        // Never removes the zone section, only the option.
        expect(clear.option, isNotNull);
      },
    );

    test('removing a network not in the zone is a no-op', () {
      expect(
        WireGuardZonePlanner.planRemoveZoneNetworks(
          zone: lan,
          networks: const ['wg9'],
        ),
        isEmpty,
      );
      expect(
        WireGuardZonePlanner.planRemoveZoneNetworks(
          zone: lan,
          networks: const [],
        ),
        isEmpty,
      );
    });

    test('owned zone names carry the app prefix and avoid collisions', () {
      expect(
        WireGuardZonePlanner.wireGuardZoneBaseName('wg0'),
        'luci_mobile_wg_wg0',
      );
      expect(WireGuardZonePlanner.uniqueWireGuardZoneName('wg0', const {}), (
        'luci_mobile_wg_wg0',
        'luci_mobile_wg_wg0',
      ));
      expect(
        WireGuardZonePlanner.uniqueWireGuardZoneName('wg0', const {
          'luci_mobile_wg_wg0',
        }),
        ('luci_mobile_wg_wg0_2', 'luci_mobile_wg_wg0_2'),
      );
      expect(
        WireGuardZonePlanner.uniqueWireGuardZoneName('wg0', const {
          'luci_mobile_wg_wg0',
          'luci_mobile_wg_wg0_2',
        }).$1,
        'luci_mobile_wg_wg0_3',
      );
    });

    test('owned zone add uses VPN defaults and only this tunnel', () {
      final ops = WireGuardZonePlanner.planCreateWireGuardZone(
        tunnelName: 'wgtest0',
        network: 'wgtest0',
      );
      final adds = ops.whereType<UciAdd>().toList();
      expect(adds, hasLength(2));
      final add = adds.firstWhere((op) => op.type == 'zone');
      expect(add.config, 'firewall');
      expect(add.name, startsWith(FirewallPlanner.ownedPrefix));
      expect(add.values['name'], add.name);
      expect(add.values['input'], 'ACCEPT');
      expect(add.values['output'], 'ACCEPT');
      expect(add.values['forward'], 'ACCEPT');
      expect(add.values['masq'], '1');
      expect(add.values['mtu_fix'], '1');
      // No inline unknown zone option (fw4 warns about it); ownership lives
      // in a separate sidecar section fw4 never parses.
      expect(add.values.containsKey('luci_mobile_owned'), isFalse);
      expect(add.values['network'], ['wgtest0']);
      // No forwarding/rule sections are fabricated.
      expect(add.type, isNot('forwarding'));

      final marker = adds.firstWhere(
        (op) => op.type == FirewallPlanner.ownedMarkerSectionType,
      );
      expect(marker.config, 'firewall');
      expect(marker.name, isNotNull);
      expect(marker.name, isNot(add.name));
      expect(
        marker.values[FirewallPlanner.ownedMarkerSectionOption],
        'luci_mobile_wg_wgtest0',
      );
      expect(marker.identity, const [FirewallPlanner.ownedMarkerSectionOption]);
    });

    test('owned zone add avoids taken section names', () {
      final ops = WireGuardZonePlanner.planCreateWireGuardZone(
        tunnelName: 'wgtest0',
        network: 'wgtest0',
        takenSections: const {'luci_mobile_wg_wgtest0'},
      );
      final adds = ops.whereType<UciAdd>().toList();
      expect(adds, hasLength(2));
      final add = adds.firstWhere((op) => op.type == 'zone');
      expect(add.name, 'luci_mobile_wg_wgtest0_2');
      expect(add.values['name'], 'luci_mobile_wg_wgtest0_2');
      final marker = adds.firstWhere(
        (op) => op.type == FirewallPlanner.ownedMarkerSectionType,
      );
      expect(
        marker.values[FirewallPlanner.ownedMarkerSectionOption],
        'luci_mobile_wg_wgtest0_2',
      );
    });

    test('user-owned zones can never be deleted by the zone helper', () {
      expect(WireGuardZonePlanner.isOwnedZoneSection('z_wg'), isFalse);
      expect(WireGuardZonePlanner.isAppOwnedZone(userZone), isFalse);
      expect(
        () => WireGuardZonePlanner.planDeleteOwnedZone(userZone),
        throwsArgumentError,
      );
      // A pre-existing user zone that merely starts with the app prefix
      // (no explicit ownership marker) must never be deleted.
      const prefixOnlyUserZone = FirewallZone(
        section: 'luci_mobile_wg_wg0',
        name: 'luci_mobile_wg_wg0',
        networks: ['wg0'],
      );
      expect(
        WireGuardZonePlanner.isOwnedZoneSection('luci_mobile_wg_wg0'),
        isTrue,
      );
      expect(WireGuardZonePlanner.isAppOwnedZone(prefixOnlyUserZone), isFalse);
      expect(
        () => WireGuardZonePlanner.planDeleteOwnedZone(prefixOnlyUserZone),
        throwsArgumentError,
      );
      // Only a marked app-owned zone with the generated prefix is deletable.
      const appOwned = FirewallZone(
        section: 'luci_mobile_wg_wg0',
        name: 'luci_mobile_wg_wg0',
        ownedByApp: true,
      );
      expect(WireGuardZonePlanner.isAppOwnedZone(appOwned), isTrue);
      final removed =
          WireGuardZonePlanner.planDeleteOwnedZone(appOwned).single
              as UciRemove;
      expect(removed.section, 'luci_mobile_wg_wg0');
      expect(removed.option, isNull);
    });

    test(
      'zones() reads ownership from the sidecar marker and legacy option',
      () {
        final zones = FirewallPlanner.zones({
          'z_owned': {
            '.type': 'zone',
            '.name': 'z_owned',
            'name': 'luci_mobile_wg_wg0',
            'network': ['wg0'],
          },
          'z_legacy': {
            '.type': 'zone',
            '.name': 'z_legacy',
            'name': 'luci_mobile_wg_wg2',
            'luci_mobile_owned': '1',
            'network': ['wg2'],
          },
          'z_user': {
            '.type': 'zone',
            '.name': 'z_user',
            'name': 'luci_mobile_wg_wg1',
            'network': ['wg1'],
          },
          'marker_owned': {
            '.type': FirewallPlanner.ownedMarkerSectionType,
            '.name': 'marker_owned',
            'section': 'z_owned',
          },
        });
        expect(zones[0].ownedByApp, isTrue);
        expect(zones[1].ownedByApp, isTrue);
        expect(zones[2].ownedByApp, isFalse);
        expect(
          FirewallPlanner.ownedMarkerSections({
            'marker_owned': {
              '.type': FirewallPlanner.ownedMarkerSectionType,
              'section': 'z_owned',
            },
          }),
          {
            'z_owned': {'marker_owned'},
          },
        );
      },
    );

    test('hasUdpAllowRuleForPort detects existing allow rules', () {
      final values = {
        'r1': {
          '.type': 'rule',
          '.name': 'r1',
          'name': 'Allow-WireGuard',
          'target': 'ACCEPT',
          'proto': 'udp',
          'dest_port': '51820',
        },
      };
      expect(
        WireGuardZonePlanner.hasUdpAllowRuleForPort(values, 51820),
        isTrue,
      );
      expect(
        WireGuardZonePlanner.hasUdpAllowRuleForPort(values, 51821),
        isFalse,
      );
    });
  });
}
