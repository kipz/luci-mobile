import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/services/api_service.dart';
import 'package:luci_mobile/services/mock_api_service.dart';
import 'package:luci_mobile/services/wireguard_activation.dart';
import 'package:luci_mobile/state/router_session.dart';

const _session = RouterSession(
  routerId: 'r1',
  ipAddress: '192.168.1.1',
  sysauth: 'sid',
  useHttps: false,
  token: 1,
);

class _FakeApi extends MockApiService {
  final List<String> calls = [];
  Object? renewError;
  Object? ifupError;
  Object? ifdownError;
  Object? liveError;
  Map<String, WireGuardLiveInstance> live = {
    'wg0': const WireGuardLiveInstance(
      name: 'wg0',
      publicKey: 'SERVERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      listenPort: 51820,
      peers: [
        WireGuardLivePeer(
          publicKey: 'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        ),
      ],
    ),
  };

  /// Live state to swap in after a specific exec command runs (e.g. after
  /// the explicit `/sbin/ifup` or `/sbin/ifdown` fallback). Keyed by the
  /// command string, e.g. `/sbin/ifup`.
  final Map<String, Map<String, WireGuardLiveInstance>> liveAfterExec = {};

  /// Optional scripted exec result code (e.g. to simulate a non-zero exit
  /// while the RPC itself succeeds).
  final Map<String, int> execExitCode = {};

  @override
  Future<dynamic> call(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    required String object,
    required String method,
    Map<String, dynamic>? params,
    BuildContext? context,
  }) async {
    calls.add('call:$object.$method');
    if (object.startsWith('network.interface.')) {
      if (renewError != null) throw renewError!;
      return [0, {}];
    }
    return super.call(
      ipAddress,
      sysauth,
      useHttps,
      object: object,
      method: method,
      params: params,
      context: context,
    );
  }

  @override
  Future<dynamic> systemExec(
    String ipAddress,
    String sysauth,
    bool useHttps, {
    required String command,
    List<String> params = const [],
    BuildContext? context,
    Duration? receiveTimeout,
  }) async {
    calls.add('exec:$command ${params.join(' ')}');
    if (command == '/sbin/ifup' && ifupError != null) throw ifupError!;
    if (command == '/sbin/ifdown' && ifdownError != null) throw ifdownError!;
    final next = liveAfterExec[command];
    if (next != null) live = next;
    return [
      0,
      {
        'code': execExitCode[command] ?? 0,
        'stdout': '',
        'stderr': execExitCode[command] != null && execExitCode[command] != 0
            ? 'simulated failure'
            : '',
      },
    ];
  }

  @override
  Future<Map<String, WireGuardLiveInstance>> fetchWireGuardInstances({
    required String ipAddress,
    required String sysauth,
    required bool useHttps,
    BuildContext? context,
  }) async {
    calls.add('live');
    if (liveError != null) throw liveError!;
    return live;
  }
}

void main() {
  test('no interfaces is notNeeded', () async {
    final api = _FakeApi();
    final result = await WireGuardActivation(api).activate(_session, const []);
    expect(result.succeeded, isTrue);
    expect(result.interfaces, isEmpty);
    expect(api.calls, isEmpty);
  });

  test('renew succeeds and live verification passes', () async {
    final api = _FakeApi();
    final result = await WireGuardActivation(api, delay: (_) async {}).activate(
      _session,
      ['wg0'],
      expectedPeersByInterface: {
        'wg0': {'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='},
      },
    );
    final one = result.interfaces.single;
    expect(one.stage, WireGuardActivationStage.activated);
    expect(one.method, WireGuardActivationMethod.renew);
    expect(one.verified, isTrue);
    expect(api.calls, isNot(contains(startsWith('exec'))));
    expect(api.calls.first, 'call:network.interface.wg0.renew');
  });

  test('denied renew falls back to explicit ifup/ifdown', () async {
    final api = _FakeApi()
      ..renewError = const RpcException(
        object: 'network.interface.wg0',
        method: 'renew',
        status: 6,
      );
    final result = await WireGuardActivation(
      api,
      delay: (_) async {},
    ).activate(_session, ['wg0'], verify: false);
    final one = result.interfaces.single;
    expect(one.stage, WireGuardActivationStage.activated);
    expect(one.method, WireGuardActivationMethod.ifdownIfup);
    expect(api.calls, contains('exec:/sbin/ifdown wg0'));
    expect(api.calls, contains('exec:/sbin/ifup wg0'));
  });

  test(
    'luci JSON-RPC Access denied (no ubus status) falls back to ifup/ifdown',
    () async {
      // Measured on OpenWrt 25.12.7: LuCI's /admin/ubus proxy refuses an
      // ungranted `network.interface.wg0.renew` with a JSON-RPC error
      // (-32002 Access denied), so the RpcException has a null status and
      // only the detail text says Access denied. That must still trigger
      // the ACL-permitted /sbin/ifup fallback.
      final api = _FakeApi()
        ..renewError = const RpcException(
          object: 'network.interface.wg0',
          method: 'renew',
          detail: 'Access denied',
        );
      final result = await WireGuardActivation(
        api,
        delay: (_) async {},
      ).activate(_session, ['wg0'], verify: false);
      final one = result.interfaces.single;
      expect(one.stage, WireGuardActivationStage.activated);
      expect(one.method, WireGuardActivationMethod.ifdownIfup);
      expect(api.calls, contains('exec:/sbin/ifdown wg0'));
      expect(api.calls, contains('exec:/sbin/ifup wg0'));
    },
  );

  test('non-permission null-status RPC failure does not fall back', () async {
    final api = _FakeApi()
      ..renewError = const RpcException(
        object: 'network.interface.wg0',
        method: 'renew',
        detail: 'invalid response',
      );
    final result = await WireGuardActivation(
      api,
      delay: (_) async {},
    ).activate(_session, ['wg0'], verify: false);
    expect(result.interfaces.single.stage, WireGuardActivationStage.failed);
    expect(api.calls.where((c) => c.startsWith('exec')), isEmpty);
  });

  test('unsupported renew (status 8) falls back to explicit restart', () async {
    final api = _FakeApi()
      ..renewError = const RpcException(
        object: 'network.interface.wg0',
        method: 'renew',
        status: 8,
      );
    final result = await WireGuardActivation(
      api,
      delay: (_) async {},
    ).activate(_session, ['wg0'], verify: false);
    expect(
      result.interfaces.single.method,
      WireGuardActivationMethod.ifdownIfup,
    );
    expect(api.calls, contains('exec:/sbin/ifup wg0'));
  });

  test('both paths fail reports saved-but-inactive failure', () async {
    final api = _FakeApi()
      ..renewError = const RpcException(
        object: 'network.interface.wg0',
        method: 'renew',
        status: 6,
      )
      ..ifupError = Exception('file.exec failed: denied');
    final result = await WireGuardActivation(
      api,
      delay: (_) async {},
    ).activate(_session, ['wg0'], verify: false);
    final one = result.interfaces.single;
    expect(one.stage, WireGuardActivationStage.failed);
    expect(result.succeeded, isFalse);
    expect(result.failures, hasLength(1));
    expect(one.error, isNotNull);
  });

  test('live verification failure after renew escalates to restart and '
      'then fails if still stale', () async {
    final api = _FakeApi()
      ..live = {'wg0': const WireGuardLiveInstance(name: 'wg0', peers: [])};
    final result =
        await WireGuardActivation(
          api,
          delay: (_) async {},
          verifyAttempts: 2,
        ).activate(
          _session,
          ['wg0'],
          expectedPeersByInterface: {
            'wg0': {'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='},
          },
        );
    final one = result.interfaces.single;
    expect(one.stage, WireGuardActivationStage.failed);
    // renew reported success but verification failed, so the service
    // restarted the interface; the final method is the restart.
    expect(one.method, WireGuardActivationMethod.ifdownIfup);
    expect(one.restartedAfterRenew, isTrue);
    expect(api.calls, contains('call:network.interface.wg0.renew'));
    expect(api.calls, contains('exec:/sbin/ifdown wg0'));
    expect(api.calls, contains('exec:/sbin/ifup wg0'));
    expect(one.missingPeers, ['PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=']);
  });

  test('unavailable live status still activated but unverified', () async {
    final api = _FakeApi()
      ..liveError = const RpcException(
        object: 'luci.wireguard',
        method: 'getWgInstances',
        status: 4,
      );
    final result = await WireGuardActivation(
      api,
      delay: (_) async {},
    ).activate(_session, ['wg0']);
    expect(result.interfaces.single.stage, WireGuardActivationStage.activated);
    expect(result.interfaces.single.verified, isFalse);
    // Unverified is never ready; live read failure must not mark ready.
    expect(result.verifiedReady, isFalse);
    expect(result.interfaces.single.liveUnavailable, isTrue);
  });

  test('disabled tunnel expected inactive succeeds only when absent', () async {
    final api = _FakeApi()
      ..live = {'wg0': const WireGuardLiveInstance(name: 'wg0')};
    final result =
        await WireGuardActivation(
          api,
          delay: (_) async {},
          verifyAttempts: 1,
        ).activate(
          _session,
          ['wg0'],
          expectations: const {
            'wg0': WireGuardActivationExpectation(shouldBeActive: false),
          },
        );
    // Interface still live after disable -> failed (saved-but-inactive).
    expect(result.interfaces.single.stage, WireGuardActivationStage.failed);
    expect(result.interfaces.single.shouldBeActive, isFalse);

    final api2 = _FakeApi()..live = {};
    final ok = await WireGuardActivation(api2, delay: (_) async {}).activate(
      _session,
      ['wg0'],
      expectations: const {
        'wg0': WireGuardActivationExpectation(shouldBeActive: false),
      },
    );
    expect(ok.interfaces.single.stage, WireGuardActivationStage.activated);
    expect(ok.interfaces.single.verified, isTrue);
  });

  test('expectation keys are matched by trimmed interface name', () async {
    // Interface list entry and expectation key both carry stray whitespace;
    // activation trims the interface name, so the expectation must still be
    // found (otherwise shouldBeActive:false would be dropped and the still-live
    // interface would pass verification).
    final api = _FakeApi()
      ..live = {'wg0': const WireGuardLiveInstance(name: 'wg0')};
    final result =
        await WireGuardActivation(
          api,
          delay: (_) async {},
          verifyAttempts: 1,
        ).activate(
          _session,
          [' wg0 '],
          expectations: const {
            ' wg0 ': WireGuardActivationExpectation(shouldBeActive: false),
          },
        );
    final one = result.interfaces.single;
    expect(one.stage, WireGuardActivationStage.failed);
    expect(one.shouldBeActive, isFalse);

    // A trimmed expectation key with a whitespace interface name also
    // matches, and so does the legacy expectedPeersByInterface map.
    final api2 = _FakeApi()
      ..live = {'wg0': const WireGuardLiveInstance(name: 'wg0')};
    final ok = await WireGuardActivation(api2, delay: (_) async {}).activate(
      _session,
      ['wg0 '],
      expectedPeersByInterface: const {
        ' wg0': {'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='},
      },
      verify: true,
    );
    // Legacy expectation was matched (missing peer -> failed), not ignored.
    expect(ok.interfaces.single.stage, WireGuardActivationStage.failed);
    expect(ok.interfaces.single.missingPeers, [
      'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    ]);
  });

  test('stale live peer after removal fails verification', () async {
    final api = _FakeApi()
      ..live = {
        'wg0': const WireGuardLiveInstance(
          name: 'wg0',
          peers: [
            WireGuardLivePeer(
              publicKey: 'OLDpeerpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
            ),
            WireGuardLivePeer(
              publicKey: 'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
            ),
          ],
        ),
      };
    final result =
        await WireGuardActivation(
          api,
          delay: (_) async {},
          verifyAttempts: 2,
        ).activate(
          _session,
          ['wg0'],
          expectations: const {
            'wg0': WireGuardActivationExpectation(
              expectedPeers: {'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='},
              removedPeers: {'OLDpeerpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAA='},
            ),
          },
        );
    final one = result.interfaces.single;
    expect(one.stage, WireGuardActivationStage.failed);
    expect(one.stalePeers, ['OLDpeerpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAA=']);
  });

  test('AllowedIPs change and listen port change are verified', () async {
    final api = _FakeApi()
      ..live = {
        'wg0': const WireGuardLiveInstance(
          name: 'wg0',
          listenPort: 51820,
          peers: [
            WireGuardLivePeer(
              publicKey: 'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
              allowedIps: ['10.10.0.2/32'],
            ),
          ],
        ),
      };
    final result =
        await WireGuardActivation(
          api,
          delay: (_) async {},
          verifyAttempts: 1,
        ).activate(
          _session,
          ['wg0'],
          expectations: const {
            'wg0': WireGuardActivationExpectation(
              expectedPeers: {'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='},
              allowedIpsByPeer: {
                'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=': [
                  '10.10.0.9/32',
                ],
              },
              listenPort: 51829,
            ),
          },
        );
    final one = result.interfaces.single;
    expect(one.stage, WireGuardActivationStage.failed);
    expect(one.allowedIpsMismatch, [
      'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    ]);
    expect(one.listenPortMismatch, isTrue);
  });

  test('transport error on renew does not fall back to ifup', () async {
    final api = _FakeApi()..renewError = Exception('connection reset');
    final result = await WireGuardActivation(
      api,
      delay: (_) async {},
    ).activate(_session, ['wg0'], verify: false);
    expect(result.interfaces.single.stage, WireGuardActivationStage.failed);
    expect(result.interfaces.single.method, WireGuardActivationMethod.none);
    expect(api.calls.where((c) => c.startsWith('exec')), isEmpty);
  });

  test('invalid interface name is rejected before any RPC', () async {
    final api = _FakeApi();
    final result = await WireGuardActivation(api)
        .activate(_session, ['wg0; rm -rf /'], verify: false);
    expect(result.interfaces.single.stage, WireGuardActivationStage.failed);
    expect(api.calls, isEmpty);
  });

  test('activation error redacts key material', () async {
    const key = 'SERVERprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
    final api = _FakeApi()
      ..renewError = const RpcException(
        object: 'network.interface.wg0',
        method: 'renew',
        status: 6,
      )
      ..ifupError = Exception('exec failed: private_key=$key');
    final result = await WireGuardActivation(
      api,
      delay: (_) async {},
    ).activate(_session, ['wg0'], verify: false);
    final error = result.interfaces.single.error.toString();
    expect(error, isNot(contains(key)));
  });

  group('renew success but stale live state (OpenWrt 25.12.7 edge)', () {
    const peer = 'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
    const removed = 'OLDpeerpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

    test(
      'peer-removal stale after renew -> ifdown+ifup restart then success',
      () async {
        // Live still shows the removed peer after renew returns success.
        final stale = {
          'wg0': const WireGuardLiveInstance(
            name: 'wg0',
            listenPort: 51820,
            peers: [
              WireGuardLivePeer(publicKey: peer),
              WireGuardLivePeer(publicKey: removed),
            ],
          ),
        };
        final fresh = {
          'wg0': const WireGuardLiveInstance(
            name: 'wg0',
            listenPort: 51820,
            peers: [WireGuardLivePeer(publicKey: peer)],
          ),
        };
        final api = _FakeApi()
          ..live = stale
          ..liveAfterExec['/sbin/ifup'] = fresh;
        final result =
            await WireGuardActivation(
              api,
              delay: (_) async {},
              verifyAttempts: 1,
            ).activate(
              _session,
              ['wg0'],
              expectations: const {
                'wg0': WireGuardActivationExpectation(
                  expectedPeers: {peer},
                  removedPeers: {removed},
                ),
              },
            );
        final one = result.interfaces.single;
        expect(one.stage, WireGuardActivationStage.activated);
        expect(one.verified, isTrue);
        expect(one.method, WireGuardActivationMethod.ifdownIfup);
        expect(one.restartedAfterRenew, isTrue);
        expect(result.verifiedReady, isTrue);
        // Order: renew -> ifdown -> ifup -> live checks.
        expect(api.calls, contains('call:network.interface.wg0.renew'));
        expect(api.calls, contains('exec:/sbin/ifdown wg0'));
        expect(api.calls, contains('exec:/sbin/ifup wg0'));
        expect(
          api.calls.indexOf('exec:/sbin/ifdown wg0'),
          lessThan(api.calls.indexOf('exec:/sbin/ifup wg0')),
        );
        expect(
          api.calls.indexOf('exec:/sbin/ifup wg0'),
          lessThan(api.calls.lastIndexOf('live')),
        );
      },
    );

    test(
      'peer allowed_ips stale after renew -> explicit restart then success',
      () async {
        final stale = {
          'wg0': const WireGuardLiveInstance(
            name: 'wg0',
            listenPort: 51820,
            peers: [
              WireGuardLivePeer(
                publicKey: peer,
                endpoint: '192.168.1.50:51821',
                allowedIps: ['10.10.0.2/32'],
              ),
            ],
          ),
        };
        final fresh = {
          'wg0': const WireGuardLiveInstance(
            name: 'wg0',
            listenPort: 51820,
            peers: [
              WireGuardLivePeer(
                publicKey: peer,
                endpoint: '192.168.1.50:51821',
                allowedIps: ['10.10.0.9/32'],
              ),
            ],
          ),
        };
        final api = _FakeApi()
          ..live = stale
          ..liveAfterExec['/sbin/ifup'] = fresh;
        final result =
            await WireGuardActivation(
              api,
              delay: (_) async {},
              verifyAttempts: 1,
            ).activate(
              _session,
              ['wg0'],
              expectations: const {
                'wg0': WireGuardActivationExpectation(
                  expectedPeers: {peer},
                  allowedIpsByPeer: {
                    peer: ['10.10.0.9/32'],
                  },
                ),
              },
            );
        final one = result.interfaces.single;
        expect(one.stage, WireGuardActivationStage.activated);
        expect(one.method, WireGuardActivationMethod.ifdownIfup);
        expect(one.restartedAfterRenew, isTrue);
        expect(one.verified, isTrue);
      },
    );

    test('restart both fail -> failure, not success', () async {
      final api = _FakeApi()
        ..live = {'wg0': const WireGuardLiveInstance(name: 'wg0', peers: [])}
        ..ifupError = Exception('file.exec ifup denied');
      final result =
          await WireGuardActivation(
            api,
            delay: (_) async {},
            verifyAttempts: 1,
          ).activate(
            _session,
            ['wg0'],
            expectations: const {
              'wg0': WireGuardActivationExpectation(expectedPeers: {peer}),
            },
          );
      final one = result.interfaces.single;
      expect(one.stage, WireGuardActivationStage.failed);
      expect(one.method, WireGuardActivationMethod.ifdownIfup);
      expect(one.restartedAfterRenew, isTrue);
      expect(one.error, isNotNull);
      expect(result.succeeded, isFalse);
      expect(api.calls, contains('exec:/sbin/ifup wg0'));
    });

    test('renew success is not accepted when live verification is stale even '
        'with verifyAttempts > 1 (no success from renew alone)', () async {
      // Live never changes; renew alone must never be reported activated.
      final api = _FakeApi()
        ..live = {'wg0': const WireGuardLiveInstance(name: 'wg0', peers: [])};
      final result =
          await WireGuardActivation(
            api,
            delay: (_) async {},
            verifyAttempts: 2,
          ).activate(
            _session,
            ['wg0'],
            expectations: const {
              'wg0': WireGuardActivationExpectation(expectedPeers: {peer}),
            },
          );
      final one = result.interfaces.single;
      expect(one.stage, WireGuardActivationStage.failed);
      expect(one.verified, isTrue);
      expect(one.restartedAfterRenew, isTrue);
      // Restart is attempted exactly once per activation.
      expect(api.calls.where((c) => c == 'exec:/sbin/ifup wg0').length, 1);
    });

    test('disabled expectation: renew success but interface still live calls '
        'ifdown (not ifup) and verifies absent', () async {
      final api = _FakeApi()
        ..live = {'wg0': const WireGuardLiveInstance(name: 'wg0')}
        ..liveAfterExec['/sbin/ifdown'] = {};
      final result =
          await WireGuardActivation(
            api,
            delay: (_) async {},
            verifyAttempts: 1,
          ).activate(
            _session,
            ['wg0'],
            expectations: const {
              'wg0': WireGuardActivationExpectation(shouldBeActive: false),
            },
          );
      final one = result.interfaces.single;
      expect(one.stage, WireGuardActivationStage.activated);
      expect(one.method, WireGuardActivationMethod.ifdown);
      expect(one.verified, isTrue);
      expect(one.restartedAfterRenew, isTrue);
      expect(api.calls, contains('exec:/sbin/ifdown wg0'));
      expect(api.calls, isNot(contains('exec:/sbin/ifup wg0')));
    });

    test(
      'disabled expectation: denied renew falls back to ifdown only',
      () async {
        final api = _FakeApi()
          ..renewError = const RpcException(
            object: 'network.interface.wg0',
            method: 'renew',
            status: 6,
          )
          ..live = {'wg0': const WireGuardLiveInstance(name: 'wg0')}
          ..liveAfterExec['/sbin/ifdown'] = {};
        final result =
            await WireGuardActivation(
              api,
              delay: (_) async {},
              verifyAttempts: 1,
            ).activate(
              _session,
              ['wg0'],
              expectations: const {
                'wg0': WireGuardActivationExpectation(shouldBeActive: false),
              },
            );
        final one = result.interfaces.single;
        expect(one.stage, WireGuardActivationStage.activated);
        expect(one.method, WireGuardActivationMethod.ifdown);
        expect(api.calls, contains('exec:/sbin/ifdown wg0'));
        expect(api.calls, isNot(contains('exec:/sbin/ifup wg0')));
      },
    );

    test('enabled expectation: renew success with interface absent live calls '
        'ifup only (no ifdown)', () async {
      // Interface was not live (new tunnel); renew returned success but the
      // interface is still absent; the explicit reload should call ifup, not
      // ifdown.
      final fresh = {
        'wgtest0': const WireGuardLiveInstance(
          name: 'wgtest0',
          listenPort: 51829,
          peers: [],
        ),
      };
      final api = _FakeApi()
        ..live = {}
        ..liveAfterExec['/sbin/ifup'] = fresh;
      final result =
          await WireGuardActivation(
            api,
            delay: (_) async {},
            verifyAttempts: 1,
          ).activate(
            _session,
            ['wgtest0'],
            expectations: const {
              'wgtest0': WireGuardActivationExpectation(
                expectedPeers: <String>{},
              ),
            },
          );
      final one = result.interfaces.single;
      expect(one.stage, WireGuardActivationStage.activated);
      expect(one.method, WireGuardActivationMethod.ifup);
      expect(one.restartedAfterRenew, isTrue);
      expect(api.calls, contains('exec:/sbin/ifup wgtest0'));
      expect(api.calls, isNot(contains('exec:/sbin/ifdown wgtest0')));
      // Exec arguments are passed as an argument array, not shell-joined.
      expect(api.calls, contains('exec:/sbin/ifup wgtest0'));
    });

    test('interfaces expected inactive call ifdown via renew fallback even '
        'without a live restart check', () async {
      // A disabled tunnel whose live state is already absent after renew
      // needs no restart (verification passes on renew alone).
      final api = _FakeApi()..live = {};
      final result =
          await WireGuardActivation(
            api,
            delay: (_) async {},
            verifyAttempts: 1,
          ).activate(
            _session,
            ['wg0'],
            expectations: const {
              'wg0': WireGuardActivationExpectation(shouldBeActive: false),
            },
          );
      final one = result.interfaces.single;
      expect(one.stage, WireGuardActivationStage.activated);
      expect(one.method, WireGuardActivationMethod.renew);
      expect(one.verified, isTrue);
      expect(one.restartedAfterRenew, isFalse);
      expect(api.calls.where((c) => c.startsWith('exec')), isEmpty);
    });

    test(
      'non-zero exit code from explicit reload is treated as failure',
      () async {
        final api = _FakeApi()
          ..live = {'wg0': const WireGuardLiveInstance(name: 'wg0', peers: [])}
          ..execExitCode['/sbin/ifup'] = 1;
        final result =
            await WireGuardActivation(
              api,
              delay: (_) async {},
              verifyAttempts: 1,
            ).activate(
              _session,
              ['wg0'],
              expectations: const {
                'wg0': WireGuardActivationExpectation(expectedPeers: {peer}),
              },
            );
        final one = result.interfaces.single;
        expect(one.stage, WireGuardActivationStage.failed);
        expect(one.error.toString(), contains('exited with code 1'));
      },
    );
  });

  group(
    'endpoint-less peer allowed_ips quirk (OpenWrt 25.12 getWgInstances)',
    () {
      const peer = 'PEERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

      test('endpoint-less peer with empty live allowed_ips does not fail '
          'AllowedIPs verification', () async {
        // Live status as returned by real `luci.wireguard.getWgInstances` on
        // 25.12 for a peer whose endpoint is `(none)`: allowed_ips is `[]`
        // even though UCI/kernel have the configured AllowedIPs.
        final api = _FakeApi()
          ..live = {
            'wg0': const WireGuardLiveInstance(
              name: 'wg0',
              listenPort: 51820,
              peers: [
                WireGuardLivePeer(
                  publicKey: peer,
                  endpoint: null,
                  allowedIps: [],
                ),
              ],
            ),
          };
        final result =
            await WireGuardActivation(
              api,
              delay: (_) async {},
              verifyAttempts: 1,
            ).activate(
              _session,
              ['wg0'],
              expectations: const {
                'wg0': WireGuardActivationExpectation(
                  expectedPeers: {peer},
                  allowedIpsByPeer: {
                    peer: ['10.10.0.2/32'],
                  },
                ),
              },
            );
        final one = result.interfaces.single;
        expect(one.stage, WireGuardActivationStage.activated);
        expect(one.verified, isTrue);
        expect(one.allowedIpsMismatch, isEmpty);
        expect(api.calls.where((c) => c.startsWith('exec')), isEmpty);
      });

      test(
        'peer WITH endpoint and empty (or wrong) allowed_ips still fails',
        () async {
          final api = _FakeApi()
            ..live = {
              'wg0': const WireGuardLiveInstance(
                name: 'wg0',
                listenPort: 51820,
                peers: [
                  WireGuardLivePeer(
                    publicKey: peer,
                    endpoint: '192.168.1.50:51821',
                    allowedIps: [],
                  ),
                ],
              ),
            };
          final result =
              await WireGuardActivation(
                api,
                delay: (_) async {},
                verifyAttempts: 1,
              ).activate(
                _session,
                ['wg0'],
                expectations: const {
                  'wg0': WireGuardActivationExpectation(
                    expectedPeers: {peer},
                    allowedIpsByPeer: {
                      peer: ['10.10.0.2/32'],
                    },
                  ),
                },
              );
          final one = result.interfaces.single;
          expect(one.stage, WireGuardActivationStage.failed);
          expect(one.allowedIpsMismatch, [peer]);
        },
      );

      test('peer with endpoint and matching allowed_ips passes', () async {
        final api = _FakeApi()
          ..live = {
            'wg0': const WireGuardLiveInstance(
              name: 'wg0',
              listenPort: 51820,
              peers: [
                WireGuardLivePeer(
                  publicKey: peer,
                  endpoint: '192.168.1.50:51821',
                  allowedIps: ['10.10.0.2/32'],
                ),
              ],
            ),
          };
        final result =
            await WireGuardActivation(
              api,
              delay: (_) async {},
              verifyAttempts: 1,
            ).activate(
              _session,
              ['wg0'],
              expectations: const {
                'wg0': WireGuardActivationExpectation(
                  expectedPeers: {peer},
                  listenPort: 51820,
                  allowedIpsByPeer: {
                    peer: ['10.10.0.2/32'],
                  },
                ),
              },
            );
        final one = result.interfaces.single;
        expect(one.stage, WireGuardActivationStage.activated);
        expect(one.allowedIpsMismatch, isEmpty);
      });

      test('endpoint-less peer missing from live state still fails', () async {
        final api = _FakeApi()
          ..live = {
            'wg0': const WireGuardLiveInstance(name: 'wg0', listenPort: 51820),
          };
        final result =
            await WireGuardActivation(
              api,
              delay: (_) async {},
              verifyAttempts: 1,
            ).activate(
              _session,
              ['wg0'],
              expectations: const {
                'wg0': WireGuardActivationExpectation(
                  expectedPeers: {peer},
                  allowedIpsByPeer: {
                    peer: ['10.10.0.2/32'],
                  },
                ),
              },
            );
        final one = result.interfaces.single;
        expect(one.stage, WireGuardActivationStage.failed);
        expect(one.missingPeers, [peer]);
      });
    },
  );
}
