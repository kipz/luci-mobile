import 'package:cupertino_ui/cupertino_ui.dart'
    show CupertinoDialogAction, CupertinoAlertDialog;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/models/router_capabilities.dart';
import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/screens/wireguard_screen.dart';
import 'package:luci_mobile/screens/wireguard_tunnel_screen.dart';
import 'package:luci_mobile/services/uci_changeset_service.dart';
import 'package:luci_mobile/state/feature_providers.dart';
import 'package:luci_mobile/state/firewall_notifier.dart';
import 'package:luci_mobile/state/wireguard_notifier.dart';
import 'package:luci_mobile/state/wireguard_ui.dart';
import 'package:luci_mobile/widgets/luci_app_bar.dart';
import 'package:luci_mobile/widgets/platform_ui/platform_ui.dart';
import 'package:luci_mobile/widgets/wireguard_widgets.dart';
import 'package:material_ui/material_ui.dart';

const _serverPublic = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _peerKey = 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=';

final _wg0 = WireGuardTunnel(
  name: 'wg0',
  section: 'wg0',
  addresses: const ['10.10.0.1/24'],
  listenPort: 51820,
  publicKey: _serverPublic,
  privateKey: 'EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=',
  peers: const [
    WireGuardPeerStatus(
      publicKey: _peerKey,
      section: 'wgclient1',
      interfaceSection: 'wg0',
      description: 'Phone',
      allowedIps: ['10.10.0.2/32'],
    ),
  ],
);

final _wg0Disabled = _wg0.copyWith(disabled: true);

WireGuardMutationResult _confirmed({bool activated = true, Object? error}) =>
    WireGuardMutationResult(
      outcome: const ApplyOutcome(
        phase: ApplyPhase.confirmed,
        applied: UciChangeSet.empty(),
      ),
      activated: activated,
      activationError: error,
    );

class _FakeMutations extends WireGuardUiMutations {
  _FakeMutations(
    super.ref, {
    WireGuardMutationResult? deleteResult,
    WireGuardMutationResult? toggleResult,
  }) : deleteResult = deleteResult ?? _confirmed(),
       toggleResult = toggleResult ?? _confirmed();

  WireGuardMutationResult deleteResult;
  WireGuardMutationResult toggleResult;
  int deleteCalls = 0;
  int toggleCalls = 0;
  int retryCalls = 0;
  WireGuardTunnelView? lastDeleted;
  WireGuardTunnelView? lastToggledTunnel;
  bool? lastToggleEnabled;

  @override
  Future<WireGuardMutationResult> deleteTunnel(
    WireGuardTunnelView tunnel, {
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    BuildContext? context,
  }) async {
    deleteCalls++;
    lastDeleted = tunnel;
    return deleteResult;
  }

  @override
  Future<WireGuardMutationResult> setTunnelEnabled(
    WireGuardTunnelView tunnel,
    bool enabled, {
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    BuildContext? context,
  }) async {
    toggleCalls++;
    lastToggledTunnel = tunnel;
    lastToggleEnabled = enabled;
    final result = toggleResult;
    return result;
  }

  @override
  Future<WireGuardMutationResult> retryActivation(
    WireGuardTunnelView tunnel, {
    BuildContext? context,
  }) async {
    retryCalls++;
    return _confirmed();
  }
}

Future<_FakeMutations> _pumpDetailHost(
  WidgetTester tester, {
  WireGuardTunnel? tunnel,
  TargetPlatform platform = TargetPlatform.android,
  FeatureAvailability manage = const FeatureAvailability.available(),
  WireGuardMutationResult? deleteResult,
  WireGuardMutationResult? toggleResult,
}) async {
  PlatformUiCapabilities.debugPlatformOverride = platform;
  if (platform == TargetPlatform.iOS &&
      PlatformUiCapabilities.debugIOSMajorVersionOverride == null) {
    PlatformUiCapabilities.debugIOSMajorVersionOverride = 25;
  }
  tester.view
    ..physicalSize = const Size(1800, 5200)
    ..devicePixelRatio = 3;
  addTearDown(tester.view.reset);
  late _FakeMutations mutations;
  await tester.pumpWidget(
    ProviderScope(
      overrides: [
        featureProvider(RouterFeature.wireguardInspect)
            .overrideWithValue(const FeatureAvailability.available()),
        featureProvider(RouterFeature.wireguardManage)
            .overrideWithValue(manage),
        wireguardConfigProvider.overrideWith(
          (ref) async => WireGuardConfig(tunnels: [tunnel ?? _wg0]),
        ),
        wireguardLiveProvider.overrideWith(
          (ref) async => WireGuardLiveStatus.empty,
        ),
        firewallProvider.overrideWith(
          (ref) async => const FirewallState(sectionNames: {'lan', 'wan'}),
        ),
        wireGuardMutationsProvider.overrideWith((ref) {
          mutations = _FakeMutations(
            ref,
            deleteResult: deleteResult,
            toggleResult: toggleResult,
          );
          return mutations;
        }),
      ],
      child: MaterialApp(
        home: Builder(
          builder: (context) => Scaffold(
            body: Center(
              child: TextButton(
                onPressed: () => pushAdaptivePage<void>(
                  context,
                  (_) => const WireGuardTunnelScreen(tunnelName: 'wg0'),
                ),
                child: const Text('open'),
              ),
            ),
          ),
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
  await tester.tap(find.text('open'));
  await tester.pumpAndSettle();
  final container = ProviderScope.containerOf(
    tester.element(find.byType(WireGuardTunnelScreen)),
  );
  final resolved = container.read(wireGuardMutationsProvider);
  if (resolved is _FakeMutations) mutations = resolved;
  return mutations;
}

Future<void> _finishSnackBars(WidgetTester tester) async {
  await tester.pumpWidget(const SizedBox());
  await tester.pump(const Duration(seconds: 10));
}

Finder _appBarAction(String tooltip) => find.byWidgetPredicate(
  (w) => w is AdaptiveButton && w.semanticLabel == tooltip,
);

Future<void> _tapDeleteAndConfirm(WidgetTester tester) async {
  if (PlatformUiCapabilities.isIOS) {
    await tester.tap(find.text('Delete tunnel'));
    await tester.pumpAndSettle();
    expect(find.byType(CupertinoAlertDialog), findsOneWidget);
    await tester.tap(find.widgetWithText(CupertinoDialogAction, 'Delete'));
  } else {
    await tester.tap(find.text('Delete tunnel'));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsOneWidget);
    await tester.tap(find.widgetWithText(TextButton, 'Delete'));
  }
  await tester.pumpAndSettle();
  await tester.pump(const Duration(seconds: 2));
  await tester.pumpAndSettle();
}

void main() {
  tearDown(PlatformUiCapabilities.resetDebugOverrides);

  testWidgets('Android: delete asks a destructive confirmation explaining '
      'peers and firewall cleanup, then pops the tunnel', (tester) async {
    final mutations = await _pumpDetailHost(tester);
    expect(find.text('Delete tunnel'), findsOneWidget);
    expect(find.byTooltip('Delete tunnel'), findsOneWidget);

    // Open confirmation and cancel: nothing deleted.
    await tester.tap(find.text('Delete tunnel'));
    await tester.pumpAndSettle();
    expect(find.text('Delete tunnel wg0?'), findsOneWidget);
    expect(find.textContaining('all of its clients (peers)'), findsOneWidget);
    expect(find.textContaining('firewall zone'), findsOneWidget);
    expect(
      find.textContaining('user-defined zones and rules are kept'),
      findsOneWidget,
    );
    await tester.tap(find.widgetWithText(TextButton, 'Cancel'));
    await tester.pumpAndSettle();
    expect(mutations.deleteCalls, 0);
    expect(find.byType(WireGuardTunnelScreen), findsOneWidget);

    // Confirm: mutation called, screen pops, success snackbar shown.
    await _tapDeleteAndConfirm(tester);
    expect(mutations.deleteCalls, 1);
    expect(mutations.lastDeleted?.name, 'wg0');
    expect(find.byType(WireGuardTunnelScreen), findsNothing);
    expect(find.text('open'), findsOneWidget);
    expect(find.text('Tunnel deleted'), findsOneWidget);
    await _finishSnackBars(tester);
  });

  testWidgets('Android: delete failure keeps the screen open and reports the '
      'error', (tester) async {
    final mutations = await _pumpDetailHost(
      tester,
      deleteResult: const WireGuardMutationResult(
        outcome: ApplyOutcome(
          phase: ApplyPhase.failed,
          applied: UciChangeSet.empty(),
        ),
        message: 'Router rejected the change',
      ),
    );
    await _tapDeleteAndConfirm(tester);
    expect(mutations.deleteCalls, 1);
    expect(find.byType(WireGuardTunnelScreen), findsOneWidget);
    expect(find.textContaining('Router rejected the change'), findsOneWidget);
    await _finishSnackBars(tester);
  });

  testWidgets('iOS: destructive delete row confirms via alert and pops', (
    tester,
  ) async {
    final mutations = await _pumpDetailHost(
      tester,
      platform: TargetPlatform.iOS,
    );
    expect(find.text('Delete tunnel'), findsOneWidget);
    expect(find.text('Disable tunnel'), findsOneWidget);
    await _tapDeleteAndConfirm(tester);
    expect(mutations.deleteCalls, 1);
    expect(find.byType(WireGuardTunnelScreen), findsNothing);
    expect(find.text('open'), findsOneWidget);
    expect(find.text('Tunnel deleted'), findsOneWidget);
    await _finishSnackBars(tester);
  });

  testWidgets('read-only login hides delete and enable/disable with an '
      'explanation on both platforms', (tester) async {
    for (final platform in [TargetPlatform.android, TargetPlatform.iOS]) {
      // Reset the tree so a previous iteration's pushed route does not linger.
      await tester.pumpWidget(const SizedBox());
      await tester.pumpAndSettle();
      final mutations = await _pumpDetailHost(
        tester,
        platform: platform,
        manage: const FeatureAvailability.unavailable(
          UnavailableReason.noPermission,
        ),
      );
      expect(find.byType(WireGuardReadOnlyBanner), findsOneWidget);
      expect(find.textContaining('Read-only'), findsWidgets);
      expect(find.text('Delete tunnel'), findsNothing, reason: platform.name);
      expect(find.text('Disable tunnel'), findsNothing, reason: platform.name);
      expect(find.text('Enable tunnel'), findsNothing, reason: platform.name);
      expect(_appBarAction('Delete tunnel'), findsNothing);
      expect(mutations.deleteCalls, 0);
      expect(mutations.toggleCalls, 0);
    }
  });

  testWidgets('Android: disable toggles the tunnel off via the mutation and '
      'confirms', (tester) async {
    final mutations = await _pumpDetailHost(tester);
    await tester.tap(find.text('Disable tunnel'));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(mutations.toggleCalls, 1);
    expect(mutations.lastToggleEnabled, isFalse);
    expect(mutations.lastToggledTunnel?.name, 'wg0');
    expect(find.text('Tunnel disabled'), findsOneWidget);
    await _finishSnackBars(tester);
  });

  testWidgets('Android: enabling a disabled tunnel calls the mutation with '
      'true', (tester) async {
    final mutations = await _pumpDetailHost(tester, tunnel: _wg0Disabled);
    expect(find.text('Enable tunnel'), findsOneWidget);
    expect(find.text('Disable tunnel'), findsNothing);
    await tester.tap(find.text('Enable tunnel'));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(mutations.toggleCalls, 1);
    expect(mutations.lastToggleEnabled, isTrue);
    expect(find.text('Tunnel enabled'), findsOneWidget);
    await _finishSnackBars(tester);
  });

  testWidgets('enable/disable saved-but-inactive shows the inactive banner '
      'with retry activation', (tester) async {
    final mutations = await _pumpDetailHost(
      tester,
      toggleResult: _confirmed(activated: false, error: 'ifup failed'),
    );
    await tester.tap(find.text('Disable tunnel'));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(mutations.toggleCalls, 1);
    expect(find.byType(WireGuardInactiveBanner), findsOneWidget);
    expect(find.textContaining('ifup failed'), findsOneWidget);
    await tester.tap(find.text('Retry activation'));
    await tester.pumpAndSettle();
    expect(mutations.retryCalls, 1);
    expect(find.byType(WireGuardInactiveBanner), findsNothing);
    await _finishSnackBars(tester);
  });

  testWidgets('enable/disable unverified activation shows the unverified '
      'banner (not "not active") with retry/verify', (tester) async {
    final mutations = await _pumpDetailHost(
      tester,
      toggleResult: const WireGuardMutationResult(
        outcome: ApplyOutcome(
          phase: ApplyPhase.confirmed,
          applied: UciChangeSet.empty(),
        ),
        activated: true,
        activationUnverified: true,
      ),
    );
    await tester.tap(find.text('Disable tunnel'));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(mutations.toggleCalls, 1);
    expect(find.byType(WireGuardInactiveBanner), findsOneWidget);
    expect(
      find.textContaining('Could not verify that the tunnel picked up'),
      findsWidgets,
    );
    // Not claimed as not-active; not claimed ready either.
    expect(
      find.textContaining('Saved on the router, but the tunnel did not'),
      findsNothing,
    );
    await tester.tap(find.text('Retry activation'));
    await tester.pumpAndSettle();
    expect(mutations.retryCalls, 1);
    expect(find.byType(WireGuardInactiveBanner), findsNothing);
    await _finishSnackBars(tester);
  });

  testWidgets('Android: deleting is also available from the app-bar action', (
    tester,
  ) async {
    final mutations = await _pumpDetailHost(tester);
    expect(_appBarAction('Delete tunnel'), findsOneWidget);
    expect(find.byType(LuciAppBar), findsOneWidget);
    await tester.tap(_appBarAction('Delete tunnel'));
    await tester.pumpAndSettle();
    expect(find.text('Delete tunnel wg0?'), findsOneWidget);
    await tester.tap(find.widgetWithText(TextButton, 'Delete'));
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(mutations.deleteCalls, 1);
    expect(find.byType(WireGuardTunnelScreen), findsNothing);
    await _finishSnackBars(tester);
  });

  testWidgets('Android: delete reflected on the list: runtime-pending notice '
      'when live status still reports the interface', (tester) async {
    PlatformUiCapabilities.debugPlatformOverride = TargetPlatform.android;
    tester.view
      ..physicalSize = const Size(1800, 5200)
      ..devicePixelRatio = 3;
    addTearDown(tester.view.reset);
    late _FakeMutations mutations;
    // The config no longer lists wg0 (deleted), but the kernel still reports
    // it live: the list must say the delete is pending a reload.
    final liveInstances = {
      'wg0': const WireGuardLiveInstance(name: 'wg0', publicKey: _serverPublic),
    };
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          featureProvider(RouterFeature.wireguardInspect)
              .overrideWithValue(const FeatureAvailability.available()),
          featureProvider(RouterFeature.wireguardManage)
              .overrideWithValue(const FeatureAvailability.available()),
          wireguardConfigProvider.overrideWith(
            (ref) async => WireGuardConfig(tunnels: [_wg0]),
          ),
          wireguardLiveProvider.overrideWith(
            (ref) async => WireGuardLiveStatus(instances: liveInstances),
          ),
          firewallProvider.overrideWith(
            (ref) async => const FirewallState(sectionNames: {'lan', 'wan'}),
          ),
          wireGuardMutationsProvider.overrideWith((ref) {
            mutations = _FakeMutations(ref);
            return mutations;
          }),
        ],
        child: const MaterialApp(home: WireGuardScreen()),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('wg0'));
    await tester.pumpAndSettle();
    await _tapDeleteAndConfirm(tester);
    expect(mutations.deleteCalls, 1);
    expect(find.byType(WireGuardTunnelScreen), findsNothing);
    // The pending notice is surfaced on the list since live status still
    // reports the deleted interface.
    expect(
      find.byKey(const ValueKey('wireguard-pending-notice')),
      findsOneWidget,
    );
    expect(find.textContaining('Deleted on the router'), findsOneWidget);
    await _finishSnackBars(tester);
  });
}
