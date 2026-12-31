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

  test('extracts client host addresses', () {
    expect(
      clientAddressesFromAllowedIps([
        '10.10.0.2/32',
        '10.10.0.0/24',
        'fd00::2/128',
      ]),
      ['10.10.0.2/32', 'fd00::2/128'],
    );
  });
}
