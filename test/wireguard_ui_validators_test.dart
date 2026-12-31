import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/services/wireguard_validators.dart';

void main() {
  test('validates WireGuard keys', () {
    expect(isValidWireGuardKey('A' * 43 + '='), isTrue);
    expect(isValidWireGuardKey('A' * 42 + '='), isFalse);
    expect(isValidWireGuardKey('A' * 43), isFalse);
    expect(isValidWireGuardKey(null), isFalse);
  });

  test('validates endpoint hosts', () {
    expect(isValidEndpointHost('vpn.example.com'), isTrue);
    expect(isValidEndpointHost('198.51.100.2'), isTrue);
    expect(isValidEndpointHost('2001:db8::1'), isTrue);
    expect(isValidEndpointHost('[2001:db8::1]'), isTrue);
    expect(isValidEndpointHost('edge.lan'), isTrue);
    expect(isValidEndpointHost('not a host'), isFalse);
    expect(isValidEndpointHost(''), isFalse);
  });

  test('validates ports, CIDRs, keepalive, MTU and fwmark', () {
    expect(isValidPort('51820'), isTrue);
    expect(isValidPort('0'), isFalse);
    expect(isValidPort('65536'), isFalse);
    expect(isValidCidr('10.10.0.2/32'), isTrue);
    expect(isValidCidr('fd00::2/128'), isTrue);
    expect(isValidCidr('0.0.0.0/0'), isTrue);
    expect(isValidCidr('10.10.0.2/33'), isFalse);
    expect(invalidCidrIn('10.10.0.0/24, nope'), 'nope');
    expect(isValidKeepalive('25'), isTrue);
    expect(isValidKeepalive('off'), isTrue);
    expect(isValidKeepalive(''), isTrue);
    expect(isValidKeepalive('70000'), isFalse);
    expect(isValidMtu('1420'), isTrue);
    expect(isValidMtu('100'), isFalse);
    expect(isValidFwmark('0x1'), isTrue);
    expect(isValidFwmark('off'), isTrue);
    expect(isValidFwmark('zzz'), isFalse);
  });

  test('suggests next free client address from tunnel subnet', () {
    expect(
      suggestNextClientAddress(
        tunnelAddresses: const ['10.10.0.1/24'],
        existingPeerAllowedIps: const [
          ['10.10.0.2/32'],
        ],
      ),
      '10.10.0.3/32',
    );
    expect(
      suggestNextClientAddress(
        tunnelAddresses: const ['10.10.0.1/30'],
        existingPeerAllowedIps: const [
          ['10.10.0.2/32'],
          ['10.10.0.3/32'],
        ],
      ),
      isNull,
    );
    expect(
      suggestNextClientAddress(
        tunnelAddresses: const ['fd00::1/64'],
        existingPeerAllowedIps: const [],
      ),
      isNull,
    );
  });

  test('suggests DNS and collects endpoint hints in priority order', () {
    final network = {
      'lan': {'.type': 'interface', 'ipaddr': '192.168.1.1'},
      'wan': {'.type': 'interface', 'ipaddr': '198.51.100.2'},
      'wan6': {
        '.type': 'interface',
        'ipaddr': ['2001:db8::10/64'],
      },
    };
    expect(
      suggestClientDns(networkConfig: network, tunnelAddresses: const []),
      '192.168.1.1',
    );
    expect(
      collectEndpointHints(
        ddnsConfig: {
          'svc': {
            '.type': 'service',
            'enabled': '1',
            'lookup_host': 'vpn.example.org',
          },
        },
        systemConfig: {
          'system': {'.type': 'system', 'hostname': 'edge.example.org'},
        },
        networkConfig: network,
      ),
      [
        (source: 'ddns', host: 'vpn.example.org'),
        (source: 'hostname', host: 'edge.example.org'),
        (source: 'wan', host: '198.51.100.2'),
        (source: 'wan6', host: '2001:db8::10'),
      ],
    );
    expect(
      collectEndpointHints(
        ddnsConfig: {
          'svc': {
            '.type': 'service',
            'enabled': '0',
            'lookup_host': 'vpn.example.org',
          },
        },
        systemConfig: {
          'system': {'.type': 'system', 'hostname': 'edge'},
        },
        networkConfig: network,
      ).map((e) => e.host).toList(),
      ['198.51.100.2', '2001:db8::10'],
    );
  });

  test('extracts client host addresses and formats endpoints', () {
    expect(
      clientAddressesFromAllowedIps([
        '10.10.0.2/32',
        '10.10.0.0/24',
        'fd00::2/128',
      ]),
      ['10.10.0.2/32', 'fd00::2/128'],
    );
    expect(formatEndpoint('2001:db8::1', 51820), '[2001:db8::1]:51820');
    expect(formatEndpoint('vpn.example.org', 51820), 'vpn.example.org:51820');
  });
}
