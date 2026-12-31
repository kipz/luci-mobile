import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/services/wireguard_client_config.dart';

const _serverPublic = 'SERVERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _serverPrivate = 'SERVERprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _clientPrivate = 'CLIENTprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _clientPublic = 'CLIENTpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _clientPsk = 'CLIENTpresharedkeyAAAAAAAAAAAAAAAAAAAAAAAAA=';

void main() {
  group('endpoint formatting', () {
    test('IPv4 and hostnames have no brackets', () {
      expect(
        formatWireGuardEndpoint('203.0.113.7', 51820),
        '203.0.113.7:51820',
      );
      expect(
        formatWireGuardEndpoint('vpn.example.com', 51820),
        'vpn.example.com:51820',
      );
    });

    test('IPv6 is bracketed once', () {
      expect(
        formatWireGuardEndpoint('2001:db8::1', 51820),
        '[2001:db8::1]:51820',
      );
      expect(
        formatWireGuardEndpoint('[2001:db8::1]', 51820),
        '[2001:db8::1]:51820',
      );
    });
  });

  group('client addresses from allowed_ips', () {
    test('keeps only /32 IPv4 and /128 IPv6 host entries', () {
      expect(
        WireGuardClientConfig.clientAddressesFromAllowedIps([
          '10.10.0.2/32',
          '10.10.0.0/24',
          'fd10:10::5/128',
          'fd10:10::/64',
          '0.0.0.0/0',
          '::/0',
          '10.10.0.3',
        ]),
        ['10.10.0.2/32', 'fd10:10::5/128'],
      );
    });
  });

  group('DNS entries', () {
    test('validates host, host:port and bracketed IPv6 forms', () {
      expect(isValidWireGuardDnsEntry('192.168.1.1'), isTrue);
      expect(isValidWireGuardDnsEntry('dns.example.com'), isTrue);
      expect(isValidWireGuardDnsEntry('192.168.1.1:5353'), isTrue);
      expect(isValidWireGuardDnsEntry('dns.example.com:53'), isTrue);
      expect(isValidWireGuardDnsEntry('[2001:db8::1]:53'), isTrue);
      expect(isValidWireGuardDnsEntry('2001:db8::1'), isTrue);
      expect(isValidWireGuardDnsEntry('192.168.1.1:0'), isFalse);
      expect(isValidWireGuardDnsEntry('192.168.1.1:70000'), isFalse);
      expect(isValidWireGuardDnsEntry('bad host'), isFalse);
      expect(isValidWireGuardDnsEntry('a:b:c'), isFalse);
    });

    test('parse keeps host:port intact and rejects in validate', () {
      expect(parseWireGuardDnsList('10.0.0.1:5353, 10.0.0.2'), [
        '10.0.0.1:5353',
        '10.0.0.2',
      ]);
      expect(
        WireGuardClientConfig.validate(
          const WireGuardClientConfigOptions(
            serverPublicKey: _serverPublic,
            endpointHost: 'vpn.example.com',
            clientPrivateKey: _clientPrivate,
            dns: ['10.0.0.1:99999'],
          ),
        ),
        contains(contains('Invalid DNS entry')),
      );
    });
  });

  group('render', () {
    test('full wg-quick config is ordered and omits undefined fields', () {
      final config = WireGuardClientConfig.build(
        const WireGuardClientConfigOptions(
          serverPublicKey: _serverPublic,
          endpointHost: '203.0.113.7',
          endpointPort: 51820,
          clientPrivateKey: _clientPrivate,
          clientAddresses: ['10.10.0.2/32'],
          dns: ['192.168.1.1'],
          clientKeepalive: 25,
        ),
      );
      expect(config, '''
[Interface]
PrivateKey = $_clientPrivate
Address = 10.10.0.2/32
DNS = 192.168.1.1
[Peer]
PublicKey = $_serverPublic
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 203.0.113.7:51820
PersistentKeepalive = 25
''');
      expect(config.contains(_serverPrivate), isFalse);
      expect(config.contains('#'), isFalse);
    });

    test('IPv6 endpoint is bracketed and peer endpoint_port is ListenPort', () {
      final config = WireGuardClientConfig.build(
        const WireGuardClientConfigOptions(
          serverPublicKey: _serverPublic,
          endpointHost: '2001:db8::1',
          endpointPort: 51821,
          clientPrivateKey: _clientPrivate,
          clientAddresses: ['10.10.0.2/32'],
          dns: [],
          presharedKey: _clientPsk,
          listenPort: 51830,
          clientKeepalive: null,
        ),
      );
      expect(config, contains('ListenPort = 51830'));
      expect(config, contains('PresharedKey = $_clientPsk'));
      expect(config, contains('Endpoint = [2001:db8::1]:51821'));
      expect(config.contains('PersistentKeepalive'), isFalse);
      expect(config.contains('DNS'), isFalse);
    });

    test('defaults endpoint port to 51820 and keepalive to 25', () {
      final options = WireGuardClientConfigOptions(
        serverPublicKey: _serverPublic,
        endpointHost: 'vpn.example.com',
        clientPrivateKey: _clientPrivate,
      );
      expect(options.endpointPort, 51820);
      expect(options.clientKeepalive, 25);
      final config = WireGuardClientConfig.build(options);
      expect(config, contains('Endpoint = vpn.example.com:51820'));
      expect(config, contains('PersistentKeepalive = 25'));
      expect(config, contains('AllowedIPs = 0.0.0.0/0, ::/0'));
    });

    test('split-tunnel mode uses tunnel subnet and peer host only', () {
      final tunnel = WireGuardTunnel(
        name: 'wg0',
        section: 'wg0',
        addresses: const ['10.10.0.1/24'],
        listenPort: 51820,
        publicKey: _serverPublic,
      );
      final peer = WireGuardPeerStatus(
        publicKey: _clientPublic,
        privateKey: _clientPrivate,
        allowedIps: const ['10.10.0.2/32'],
        presharedKey: _clientPsk,
      );
      final options = WireGuardClientConfig.optionsForPeer(
        tunnel: tunnel,
        peer: peer,
        hints: const WireGuardEndpointHints(
          ddnsHostnames: ['vpn.example.com'],
          lanIpv4: '192.168.1.1',
        ),
        mode: WireGuardTunnelMode.split,
        endpointHost: 'vpn.example.com',
      );
      expect(options.clientAddresses, ['10.10.0.2/32']);
      expect(options.clientAllowedIps, ['10.10.0.0/24']);
      expect(options.dns, ['192.168.1.1']);
      expect(options.presharedKey, _clientPsk);
      expect(options.listenPort, isNull);
      final config = WireGuardClientConfig.build(options);
      expect(config, contains('AllowedIPs = 10.10.0.0/24'));
      expect(config, contains('DNS = 192.168.1.1'));
      expect(config, contains('Endpoint = vpn.example.com:51820'));
    });

    test('validation rejects missing/invalid fields', () {
      expect(
        WireGuardClientConfig.validate(
          const WireGuardClientConfigOptions(
            serverPublicKey: 'bad',
            endpointHost: '',
            clientPrivateKey: null,
          ),
        ),
        hasLength(greaterThanOrEqualTo(3)),
      );
      expect(
        WireGuardClientConfig.validate(
          const WireGuardClientConfigOptions(
            serverPublicKey: _serverPublic,
            endpointHost: 'vpn.example.com',
            clientPrivateKey: _clientPrivate,
          ),
        ),
        isEmpty,
      );
      expect(
        () => WireGuardClientConfig.build(
          const WireGuardClientConfigOptions(
            serverPublicKey: _serverPublic,
            endpointHost: 'vpn.example.com',
          ),
        ),
        throwsArgumentError,
      );
    });
  });

  test('keepalive off omits PersistentKeepalive from rendered config', () {
    final config = WireGuardClientConfig.build(
      const WireGuardClientConfigOptions(
        serverPublicKey: _serverPublic,
        endpointHost: 'vpn.example.com',
        endpointPort: 51820,
        clientPrivateKey: _clientPrivate,
        clientAddresses: ['10.10.0.2/32'],
        clientKeepalive: null,
      ),
    );
    expect(config, isNot(contains('PersistentKeepalive')));
    expect(config, contains('Endpoint = vpn.example.com:51820'));
  });

  group('endpoint hints', () {
    test('orders ddns, FQDN hostname, WAN IPv4, WAN6 IPv6, LAN IPv4', () {
      final hints = WireGuardEndpointHints.fromConfigs(
        ddnsValues: {
          'svc': {
            '.type': 'service',
            'enabled': '1',
            'lookup_host': 'ddns.example.com',
          },
          'disabled': {
            '.type': 'service',
            'enabled': '0',
            'lookup_host': 'disabled.example.com',
          },
        },
        systemValues: {
          'system': {'.type': 'system', 'hostname': 'router.lan'},
        },
        networkValues: {
          'lan': {'.type': 'interface', 'ipaddr': '192.168.1.1'},
          'wan': {'.type': 'interface', 'ipaddr': '203.0.113.7'},
          'wan6': {'.type': 'interface'},
        },
        interfaceDump: [
          {
            'interface': 'wan6',
            'up': true,
            'ipv6-address': [
              {'address': '2001:db8::10', 'mask': 64},
            ],
          },
        ],
      );
      expect(hints.all, [
        'ddns.example.com',
        'router.lan',
        '203.0.113.7',
        '2001:db8::10',
        '192.168.1.1',
      ]);
      expect(hints.primary, 'ddns.example.com');
      expect(hints.defaultDns, ['192.168.1.1']);
    });

    test('accepts ubus network.interface dump shape and static addresses', () {
      final hints = WireGuardEndpointHints.fromConfigs(
        networkValues: {
          'lan': {
            '.type': 'interface',
            'addresses': ['192.168.50.1/24'],
          },
          'wan': {'.type': 'interface', 'proto': 'static'},
          'wan6': {'.type': 'interface', 'proto': 'static'},
        },
        interfaceDump: {
          'interface': [
            {
              'interface': 'wan',
              'up': true,
              'ipv4-address': [
                {'address': '203.0.113.9', 'mask': 24},
              ],
            },
            {
              'interface': 'wan6',
              'up': true,
              'ipv6-address': [
                {'address': '2001:db8::20', 'mask': 64},
              ],
            },
          ],
        },
      );
      expect(hints.wanIpv4, '203.0.113.9');
      expect(hints.wanIpv6, ['2001:db8::20']);
      expect(hints.lanIpv4, '192.168.50.1');
      expect(hints.defaultDns, ['192.168.50.1']);

      final staticHints = WireGuardEndpointHints.fromConfigs(
        networkValues: {
          'wan': {
            '.type': 'interface',
            'proto': 'static',
            'addresses': ['198.51.100.5/24'],
          },
          'wan6': {
            '.type': 'interface',
            'proto': 'static',
            'addresses': ['2001:db8::30/64'],
          },
        },
      );
      expect(staticHints.wanIpv4, '198.51.100.5');
      expect(staticHints.wanIpv6, ['2001:db8::30']);
    });

    test('non-FQDN hostname is skipped and LAN DNS falls back', () {
      final hints = WireGuardEndpointHints.fromConfigs(
        systemValues: {
          'system': {'.type': 'system', 'hostname': 'router'},
        },
        networkValues: {
          'wan': {'.type': 'interface', 'ipaddr': '198.51.100.2'},
        },
      );
      expect(hints.all, ['198.51.100.2']);
      expect(hints.systemHostname, isNull);
      // No hardcoded public resolver: default DNS is empty so the line is
      // omitted rather than pointing at 1.1.1.1.
      expect(defaultWireGuardClientDns, isEmpty);
      expect(hints.defaultDns, isEmpty);
    });

    test('Lan-only router derives DNS from LAN IPv4', () {
      final hints = WireGuardEndpointHints.fromConfigs(
        networkValues: {
          'lan': {
            '.type': 'interface',
            'addresses': ['192.168.50.1/24'],
          },
        },
      );
      expect(hints.lanIpv4, '192.168.50.1');
      expect(hints.defaultDns, ['192.168.50.1']);
    });
  });
}
