import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/models/firewall_config.dart';
import 'package:luci_mobile/services/firewall_planner.dart';

final _firewall = <String, dynamic>{
  'z_lan': {
    '.type': 'zone',
    'name': 'lan',
    'input': 'ACCEPT',
    'output': 'ACCEPT',
    'forward': 'ACCEPT',
    'network': ['lan'],
  },
  'z_wan': {
    '.type': 'zone',
    'name': 'wan',
    'input': 'REJECT',
    'output': 'ACCEPT',
    'forward': 'REJECT',
    'masq': '1',
    'network': ['wan', 'wan6'],
  },
  'ssh_fwd': {
    '.type': 'redirect',
    'name': 'SSH',
    'target': 'DNAT',
    'src': 'wan',
    'src_dport': '2222',
    'dest': 'lan',
    'dest_ip': '192.168.1.10',
    'dest_port': '22',
    'proto': 'tcp',
  },
  'web_fwd': {
    '.type': 'redirect',
    // target omitted: DNAT is the default for a redirect
    'name': 'Web',
    'src': 'wan',
    'src_dport': '8080',
    'dest_ip': '192.168.1.20',
    'proto': 'tcp udp',
    'enabled': '0',
  },
  'snat_thing': {
    '.type': 'redirect',
    'target': 'SNAT',
    'name': 'Outbound',
    'src': 'lan',
  },
  'luci_mobile_block_aabb': {
    '.type': 'rule',
    'name': 'Block laptop',
    'src': 'lan',
    'src_mac': 'AA:BB:CC:11:22:33',
    'target': 'REJECT',
  },
  'user_rule': {
    '.type': 'rule',
    'name': 'Allow VPN',
    'src': 'wan',
    'proto': 'udp',
    'dest_port': '51820',
    'target': 'ACCEPT',
  },
};

final _network = <String, dynamic>{
  'lan': {'.type': 'interface', 'proto': 'static'},
  'r1': {
    '.type': 'route',
    'interface': 'lan',
    'target': '10.0.0.0',
    'netmask': '255.0.0.0',
    'gateway': '192.168.1.254',
  },
};

void main() {
  _portForwardZoneRegression();
  _portForwardSourceAddress();

  group('reading zones', () {
    test('parses policies and network membership', () {
      final zones = FirewallPlanner.zones(_firewall);
      expect(zones, hasLength(2));
      final wan = zones.firstWhere((z) => z.name == 'wan');
      expect(wan.input, 'REJECT');
      expect(wan.masq, isTrue);
      expect(wan.networks, ['wan', 'wan6']);
    });

    // Port forwards default to arriving on the NATing zone, so the UI needs
    // to know which one that is without asking the user.
    test('identifies the internet-facing zone', () {
      final zones = FirewallPlanner.zones(_firewall);
      expect(zones.firstWhere((z) => z.name == 'wan').looksLikeWan, isTrue);
      expect(zones.firstWhere((z) => z.name == 'lan').looksLikeWan, isFalse);
    });
  });

  group('reading port forwards', () {
    test('reads the fields a forward is made of', () {
      final fwd = FirewallPlanner.portForwards(_firewall)
          .firstWhere((f) => f.name == 'SSH');
      expect(fwd.sourcePort, '2222');
      expect(fwd.destIp, '192.168.1.10');
      expect(fwd.destPort, '22');
      expect(fwd.protocol, 'tcp');
      expect(fwd.enabled, isTrue);
    });

    // A redirect with no explicit target is a DNAT; treating it as "not a
    // port forward" would hide rules the user can see in LuCI.
    test('treats an implicit target as DNAT', () {
      final names = FirewallPlanner.portForwards(_firewall).map((f) => f.name);
      expect(names, contains('Web'));
    });

    // SNAT redirects are a different feature and must not appear in a port
    // forward list.
    test('excludes SNAT redirects', () {
      final names = FirewallPlanner.portForwards(_firewall).map((f) => f.name);
      expect(names, isNot(contains('Outbound')));
    });

    test('a disabled forward is reported as disabled', () {
      final web = FirewallPlanner.portForwards(_firewall)
          .firstWhere((f) => f.name == 'Web');
      expect(web.enabled, isFalse);
      // With no dest_port the external port is reused internally.
      expect(web.effectiveDestPort, '8080');
    });
  });

  group('ownership', () {
    test('only app-created rules are owned', () {
      final rules = FirewallPlanner.trafficRules(_firewall);
      expect(
        rules
            .firstWhere((r) => r.section.startsWith('luci_mobile_'))
            .ownedByApp,
        isTrue,
      );
      expect(
        rules.firstWhere((r) => r.section == 'user_rule').ownedByApp,
        isFalse,
      );
    });

    // Destroying configuration the user wrote by hand is not ours to do.
    test("removing a user's rule disables it instead of deleting", () {
      final rule = FirewallPlanner.trafficRules(_firewall)
          .firstWhere((r) => r.section == 'user_rule');
      final ops = FirewallPlanner.planRemoveRule(rule);
      final set = ops.single as UciSet;
      expect(set.section, 'user_rule');
      expect(set.values['enabled'], '0');
    });

    test('removing our own rule deletes it', () {
      final rule = FirewallPlanner.trafficRules(_firewall)
          .firstWhere((r) => r.ownedByApp);
      expect(FirewallPlanner.planRemoveRule(rule).single, isA<UciRemove>());
    });
  });

  group('port validation', () {
    test('accepts a single port and an ascending range', () {
      expect(FirewallPlanner.isValidPort('80'), isTrue);
      expect(FirewallPlanner.isValidPort('1'), isTrue);
      expect(FirewallPlanner.isValidPort('65535'), isTrue);
      expect(FirewallPlanner.isValidPort('8000-8010'), isTrue);
    });

    test('rejects out-of-range, malformed and descending ranges', () {
      for (final bad in [
        '0',
        '65536',
        '',
        'http',
        '80-',
        '-80',
        '90-80',
        '1-2-3',
      ]) {
        expect(FirewallPlanner.isValidPort(bad), isFalse, reason: bad);
      }
    });

    // fw4 silently applies only one of two forwards claiming the same port,
    // so the second one looks like it worked and does nothing.
    test('detects a port already claimed on an overlapping protocol', () {
      final existing = FirewallPlanner.portForwards(_firewall);
      expect(
        FirewallPlanner.portAlreadyForwarded(existing, '2222', 'tcp'),
        isTrue,
      );
      // tcp udp overlaps tcp
      expect(
        FirewallPlanner.portAlreadyForwarded(existing, '2222', 'tcp udp'),
        isTrue,
      );
      // udp alone does not overlap the tcp-only rule
      expect(
        FirewallPlanner.portAlreadyForwarded(existing, '2222', 'udp'),
        isFalse,
      );
      expect(
        FirewallPlanner.portAlreadyForwarded(existing, '9999', 'tcp'),
        isFalse,
      );
    });

    // fw4 silently applies only one of two forwards whose external ports
    // overlap, so the guard has to compare ranges, not the text of them.
    test('an overlapping range counts as already forwarded', () {
      const existing = [
        PortForward(
          section: 'cfg01',
          sourceZone: 'wan',
          sourcePort: '8000-8100',
          protocol: 'tcp',
          destIp: '192.168.1.10',
        ),
      ];
      expect(
        FirewallPlanner.portAlreadyForwarded(existing, '8080', 'tcp'),
        isTrue,
      );
      expect(
        FirewallPlanner.portAlreadyForwarded(existing, '8050-8200', 'tcp'),
        isTrue,
      );
      expect(
        FirewallPlanner.portAlreadyForwarded(existing, '9000', 'tcp'),
        isFalse,
      );
      // A different protocol is a different claim.
      expect(
        FirewallPlanner.portAlreadyForwarded(existing, '8080', 'udp'),
        isFalse,
      );
    });

    test('a forward being edited does not clash with itself', () {
      final existing = FirewallPlanner.portForwards(_firewall);
      expect(
        FirewallPlanner.portAlreadyForwarded(
          existing,
          '2222',
          'tcp',
          exceptSection: 'ssh_fwd',
        ),
        isFalse,
      );
    });
  });

  group('planning', () {
    test('a new forward is a DNAT redirect with an owned section name', () {
      final add =
          FirewallPlanner.planCreatePortForward(
                name: 'Game Server',
                sourceZone: 'wan',
                sourcePort: '25565',
                destIp: '192.168.1.50',
                destPort: '25565',
                protocol: 'tcp udp',
              ).single
              as UciAdd;
      expect(add.config, 'firewall');
      expect(add.type, 'redirect');
      expect(add.name, 'luci_mobile_game_server');
      expect(add.values['target'], 'DNAT');
      expect(add.values['src'], 'wan');
      expect(add.values['src_dport'], '25565');
      expect(add.values['dest_ip'], '192.168.1.50');
      expect(add.values['proto'], 'tcp udp');
      expect(add.values['enabled'], '1');
    });

    test('an awkward name still yields a legal section id', () {
      final add =
          FirewallPlanner.planCreatePortForward(
                name: '  Plex!! (4K) ',
                sourceZone: 'wan',
                sourcePort: '32400',
                destIp: '192.168.1.60',
                destPort: '32400',
                protocol: 'tcp',
              ).single
              as UciAdd;
      expect(add.name, matches(RegExp(r'^luci_mobile_[a-z0-9_]+$')));
      expect(add.name, isNot(contains('__')));
    });

    // rpcd's `uci.add` with a name that already exists re-sets that section
    // instead of creating one, so a second "Plex" forward silently replaced
    // the first.
    test('a second forward with the same name gets its own section', () {
      List<UciOperation> plan(Set<String> taken) =>
          FirewallPlanner.planCreatePortForward(
            name: 'Plex',
            sourceZone: 'wan',
            sourcePort: '1900',
            destIp: '192.168.1.10',
            destPort: '1900',
            protocol: 'udp',
            takenSections: taken,
          );
      expect((plan(const {}).single as UciAdd).name, 'luci_mobile_plex');
      expect(
        (plan(const {'luci_mobile_plex'}).single as UciAdd).name,
        'luci_mobile_plex_2',
      );
      expect(
        (plan(const {'luci_mobile_plex', 'luci_mobile_plex_2'}).single
                as UciAdd)
            .name,
        'luci_mobile_plex_3',
      );
    });

    // `uci.get` shows this session's uncommitted adds. A forward whose apply
    // failed and could not be reverted must be re-added under its own name,
    // which re-sets it; a `_2` would leave the leftover blocking every apply.
    test('a name that is only an uncommitted add is free to re-add', () {
      const names = {'luci_mobile_plex', 'cfg01'};
      final pending = UciChangeSet.fromWire({
        'firewall': [
          ['add', 'luci_mobile_plex', 'redirect'],
          ['set', 'luci_mobile_plex', 'name', 'Plex'],
        ],
      });
      expect(FirewallPlanner.takenSectionNames(names, pending), {'cfg01'});
      expect(FirewallPlanner.takenSectionNames(names, null), names);
    });

    test('toggling a forward touches only its enabled flag', () {
      final fwd = FirewallPlanner.portForwards(_firewall).first;
      final set =
          FirewallPlanner.planSetForwardEnabled(
                forward: fwd,
                enabled: false,
              ).single
              as UciSet;
      expect(set.values, {'enabled': '0'});
    });

    test('a static route is added to the network config', () {
      final add =
          FirewallPlanner.planCreateRoute(
                interface: 'lan',
                target: '10.0.0.0',
                netmask: '255.0.0.0',
                gateway: '192.168.1.254',
              ).single
              as UciAdd;
      expect(add.config, 'network');
      expect(add.type, 'route');
      expect(add.values['target'], '10.0.0.0');
      expect(add.values['gateway'], '192.168.1.254');
      // An omitted metric must not be written as an empty option.
      expect(add.values.containsKey('metric'), isFalse);
    });

    test('routes are read out of the network config', () {
      final routes = FirewallPlanner.routes(_network);
      expect(routes, hasLength(1));
      expect(routes.single.target, '10.0.0.0');
      expect(routes.single.gateway, '192.168.1.254');
      expect(routes.single.interface, 'lan');
    });
  });
}

void _portForwardZoneRegression() {
  // The edit sheet offers a source-zone dropdown. Leaving `src` out of the
  // update meant changing it reported success and did nothing.
  group('editing a port forward', () {
    // A router whose internal zone is not called `lan` had every forward
    // written against a zone fw4 does not know: applied, confirmed, and
    // silently dropped.
    test('writes the destination zone it was given', () {
      final add =
          FirewallPlanner.planCreatePortForward(
                name: 'Plex',
                sourceZone: 'wan',
                sourcePort: '32400',
                destIp: '192.168.1.10',
                destPort: '32400',
                protocol: 'tcp',
                destZone: 'home',
              ).single
              as UciAdd;
      expect(add.values['dest'], 'home');
    });

    test('writes the source zone', () {
      final ops = FirewallPlanner.planUpdatePortForward(
        existing: const PortForward(
          section: 'cfg05',
          name: 'web',
          sourceZone: 'wan',
          sourcePort: '8080',
          destIp: '192.168.1.10',
          destPort: '80',
          protocol: 'tcp',
        ),
        name: 'web',
        sourceZone: 'guest',
        sourcePort: '8080',
        destIp: '192.168.1.10',
        destPort: '80',
        protocol: 'tcp',
      );
      final values = ops.whereType<UciSet>().first.values;
      expect(values['src'], 'guest');
      expect(values['src_dport'], '8080');
      // Not touched when the caller did not say.
      expect(values.containsKey('dest'), isFalse);
    });
  });
}

/// Restricting a forward to the addresses allowed to use it (#86).
void _portForwardSourceAddress() {
  const restricted = PortForward(
    section: 'cfg07',
    name: 'ssh',
    sourceIp: '203.0.113.0/24',
    sourcePort: '2222',
    destIp: '192.168.1.10',
    destPort: '22',
    protocol: 'tcp',
  );

  List<UciOperation> update(PortForward existing, String? sourceIp) =>
      FirewallPlanner.planUpdatePortForward(
        existing: existing,
        name: 'ssh',
        sourceZone: 'wan',
        sourcePort: '2222',
        destIp: '192.168.1.10',
        destPort: '22',
        protocol: 'tcp',
        sourceIp: sourceIp,
      );

  group('port forward source address', () {
    test('is read from src_ip', () {
      final fwd = FirewallPlanner.portForwards({
        'r': {
          '.type': 'redirect',
          'src': 'wan',
          'src_ip': '198.51.100.7',
          'src_dport': '2222',
        },
      }).single;
      expect(fwd.sourceIp, '198.51.100.7');
      expect(
        FirewallPlanner.portForwards(_firewall).first.sourceIp,
        isNull,
        reason: 'no src_ip means any sender',
      );
    });

    test('accepts an IPv4 address or subnet, optionally negated', () {
      for (final ok in [
        '198.51.100.7',
        '203.0.113.0/24',
        '0.0.0.0/0',
        '10.0.0.1/32',
        '!198.51.100.7',
        ' 203.0.113.0/24 ',
      ]) {
        expect(FirewallPlanner.isValidSourceAddress(ok), isTrue, reason: ok);
      }
      for (final bad in [
        '',
        '!',
        'any',
        '203.0.113.0/33',
        '203.0.113.0/024',
        '203.0.113.0/',
        '203.0.113.0/24/8',
        '203.0.113.0 /24',
        '! 198.51.100.7',
        '198.51.100.7 198.51.100.8',
        '2001:db8::1',
        '203.0.113.0/255.255.255.0',
      ]) {
        expect(FirewallPlanner.isValidSourceAddress(bad), isFalse, reason: bad);
      }
    });

    test('a new forward writes it only when given', () {
      UciAdd create(String? sourceIp) =>
          FirewallPlanner.planCreatePortForward(
                name: 'SSH',
                sourceZone: 'wan',
                sourcePort: '2222',
                destIp: '192.168.1.10',
                destPort: '22',
                protocol: 'tcp',
                sourceIp: sourceIp,
              ).single
              as UciAdd;
      expect(create('203.0.113.0/24').values['src_ip'], '203.0.113.0/24');
      expect(create(null).values.containsKey('src_ip'), isFalse);
    });

    test('editing sets a new one', () {
      final ops = update(restricted, '198.51.100.7');
      expect(ops, hasLength(1));
      expect((ops.single as UciSet).values['src_ip'], '198.51.100.7');
    });

    test('clearing it deletes the option rather than writing it empty', () {
      final ops = update(restricted, '');
      expect(
        ops.whereType<UciSet>().single.values.containsKey('src_ip'),
        false,
      );
      final remove = ops.whereType<UciRemove>().single;
      expect(remove.section, 'cfg07');
      expect(remove.option, 'src_ip');
    });

    // LuCI may store it as a list; writing back the joined text would
    // flatten it into one option.
    test('an unchanged one is not rewritten', () {
      const listed = PortForward(
        section: 'cfg08',
        sourceIp: '198.51.100.7 198.51.100.8',
        sourcePort: '2222',
      );
      for (final ops in [
        update(listed, '198.51.100.7 198.51.100.8'),
        update(listed, null),
        update(const PortForward(section: 'cfg09'), ''),
      ]) {
        expect(ops, hasLength(1));
        expect((ops.single as UciSet).values.containsKey('src_ip'), isFalse);
      }
    });

    group('the duplicate-port check', () {
      final existing = [restricted];

      test('allows the same port from a sender outside it', () {
        expect(
          FirewallPlanner.portAlreadyForwarded(
            existing,
            '2222',
            'tcp',
            sourceIp: '198.51.100.7',
          ),
          isFalse,
        );
      });

      test('refuses a sender inside it', () {
        for (final source in ['203.0.113.9', '203.0.0.0/16', null]) {
          expect(
            FirewallPlanner.portAlreadyForwarded(
              existing,
              '2222',
              'tcp',
              sourceIp: source,
            ),
            isTrue,
            reason: '$source overlaps 203.0.113.0/24',
          );
        }
      });

      // `!` turns the match around; a forward that says it cannot be
      // reasoned about as a subnet, so it is taken to overlap.
      test('assumes a negated source overlaps', () {
        expect(
          FirewallPlanner.portAlreadyForwarded(
            existing,
            '2222',
            'tcp',
            sourceIp: '!198.51.100.7',
          ),
          isTrue,
        );
      });
    });
  });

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
      final ops = FirewallPlanner.planAddZoneNetwork(zone: lan, network: 'wg1');
      final op = ops.single as UciSetList;
      expect(op.config, 'firewall');
      expect(op.section, 'z_lan');
      expect(op.option, 'network');
      expect(op.values, ['lan', 'guest', 'wg1']);
    });

    test('adding an existing member is a no-op; empty network rejected', () {
      expect(
        FirewallPlanner.planAddZoneNetwork(zone: lan, network: 'lan'),
        isEmpty,
      );
      expect(
        () => FirewallPlanner.planAddZoneNetwork(zone: lan, network: ''),
        throwsArgumentError,
      );
    });

    test(
      'removing membership preserves remaining; empty list removes option',
      () {
        final edit =
            FirewallPlanner.planRemoveZoneNetworks(
                  zone: lan,
                  networks: const ['guest'],
                ).single
                as UciSetList;
        expect(edit.values, ['lan']);

        final clear =
            FirewallPlanner.planRemoveZoneNetworks(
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
        FirewallPlanner.planRemoveZoneNetworks(
          zone: lan,
          networks: const ['wg9'],
        ),
        isEmpty,
      );
      expect(
        FirewallPlanner.planRemoveZoneNetworks(zone: lan, networks: const []),
        isEmpty,
      );
    });

    test('owned zone names carry the app prefix and avoid collisions', () {
      expect(
        FirewallPlanner.wireGuardZoneBaseName('wg0'),
        'luci_mobile_wg_wg0',
      );
      expect(FirewallPlanner.uniqueWireGuardZoneName('wg0', const {}), (
        'luci_mobile_wg_wg0',
        'luci_mobile_wg_wg0',
      ));
      expect(
        FirewallPlanner.uniqueWireGuardZoneName('wg0', const {
          'luci_mobile_wg_wg0',
        }),
        ('luci_mobile_wg_wg0_2', 'luci_mobile_wg_wg0_2'),
      );
      expect(
        FirewallPlanner.uniqueWireGuardZoneName('wg0', const {
          'luci_mobile_wg_wg0',
          'luci_mobile_wg_wg0_2',
        }).$1,
        'luci_mobile_wg_wg0_3',
      );
    });

    test('owned zone add uses VPN defaults and only this tunnel', () {
      final ops = FirewallPlanner.planCreateWireGuardZone(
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
    });

    test('user-owned zones can never be deleted by the zone helper', () {
      expect(FirewallPlanner.isOwnedZoneSection('z_wg'), isFalse);
      expect(FirewallPlanner.isAppOwnedZone(userZone), isFalse);
      expect(
        () => FirewallPlanner.planDeleteOwnedZone(userZone),
        throwsArgumentError,
      );
      // A pre-existing user zone that merely starts with the app prefix
      // (no explicit ownership marker) must never be deleted.
      const prefixOnlyUserZone = FirewallZone(
        section: 'luci_mobile_wg_wg0',
        name: 'luci_mobile_wg_wg0',
        networks: ['wg0'],
      );
      expect(FirewallPlanner.isOwnedZoneSection('luci_mobile_wg_wg0'), isTrue);
      expect(FirewallPlanner.isAppOwnedZone(prefixOnlyUserZone), isFalse);
      expect(
        () => FirewallPlanner.planDeleteOwnedZone(prefixOnlyUserZone),
        throwsArgumentError,
      );
      // Only a marked app-owned zone with the generated prefix is deletable.
      const appOwned = FirewallZone(
        section: 'luci_mobile_wg_wg0',
        name: 'luci_mobile_wg_wg0',
        ownedByApp: true,
      );
      expect(FirewallPlanner.isAppOwnedZone(appOwned), isTrue);
      final removed =
          FirewallPlanner.planDeleteOwnedZone(appOwned).single as UciRemove;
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
      expect(FirewallPlanner.hasUdpAllowRuleForPort(values, 51820), isTrue);
      expect(FirewallPlanner.hasUdpAllowRuleForPort(values, 51821), isFalse);
    });
  });
}
