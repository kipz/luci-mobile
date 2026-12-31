import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/models/router_capabilities.dart';
import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/screens/wireguard_add_client_screen.dart';
import 'package:luci_mobile/screens/wireguard_client_config_screen.dart';
import 'package:luci_mobile/screens/wireguard_tunnel_screen.dart';
import 'package:luci_mobile/services/uci_changeset_service.dart';
import 'package:luci_mobile/state/feature_providers.dart';
import 'package:luci_mobile/state/wireguard_notifier.dart';
import 'package:luci_mobile/state/wireguard_ui.dart';
import 'package:luci_mobile/widgets/platform_ui/platform_ui.dart';
import 'package:luci_mobile/widgets/wireguard_qr_code.dart';
import 'package:luci_mobile/widgets/wireguard_widgets.dart';
import 'package:material_ui/material_ui.dart';

const _serverPublic = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

// One-time config with a real paired X25519 key (the config screen verifies
// PrivateKey derives the peer's PublicKey).
const _peerPrivate = '8IRW2+90YXeCxvb6nY+ueeiijNvp7dwl4vUj3jqo924=';
const _peerPublicFromPrivate = 'cmn9ZfBbjP5QMuEIfkmBvgr+wHNH8qrOQ136mc5CDEg=';
const _config =
    '[Interface]\n'
    'PrivateKey = $_peerPrivate\n'
    'Address = 10.10.0.3/32\n'
    'DNS = 10.10.0.1\n'
    '[Peer]\n'
    'PublicKey = $_serverPublic\n'
    'AllowedIPs = 0.0.0.0/0, ::/0\n'
    'Endpoint = vpn.example.org:51820\n'
    'PersistentKeepalive = 25\n';
final _tunnel = WireGuardTunnel(
  name: 'wg0',
  section: 'wg0',
  addresses: const ['10.10.0.1/24'],
  listenPort: 51820,
  publicKey: _serverPublic,
  privateKey: 'EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=',
  peers: const [
    WireGuardPeerStatus(
      publicKey: _peerPublicFromPrivate,
      section: 'wgclient1',
      interfaceSection: 'wg0',
      description: 'Phone',
      allowedIps: ['10.10.0.2/32'],
    ),
  ],
);

class _FakeMutations extends WireGuardUiMutations {
  _FakeMutations(super.ref, this.nextResult);

  WireGuardMutationResult nextResult;
  int addCalls = 0;
  int retryCalls = 0;
  int exportCalls = 0;
  WireGuardAddClientPlan? lastPlan;

  Completer<void>? hintsGate;

  @override
  Future<List<({String source, String host})>> endpointHints({
    required WireGuardTunnelView tunnel,
  }) async {
    final gate = hintsGate;
    if (gate != null) await gate.future;
    return const [(source: 'ddns', host: 'vpn.example.org')];
  }

  @override
  Future<WireGuardMutationResult> addClient(
    WireGuardTunnelView tunnel,
    WireGuardAddClientPlan plan, {
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    BuildContext? context,
  }) async {
    addCalls++;
    lastPlan = plan;
    return nextResult;
  }

  @override
  Future<WireGuardClientExport?> exportClient(
    WireGuardTunnelView tunnel,
    WireGuardPeerView peer, {
    String? privateKeyOverride,
  }) async {
    exportCalls++;
    // Hand back the same key the successful add would have kept.
    return const WireGuardClientExport(
      privateKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
      publicKey: _peerPublicFromPrivate,
    );
  }

  @override
  Future<WireGuardMutationResult> retryActivation(
    WireGuardTunnelView tunnel, {
    BuildContext? context,
  }) async {
    retryCalls++;
    nextResult = const WireGuardMutationResult(
      outcome: ApplyOutcome(
        phase: ApplyPhase.confirmed,
        applied: UciChangeSet.empty(),
      ),
      activated: true,
    );
    return nextResult;
  }
}

Future<_FakeMutations> _pumpDetail(
  WidgetTester tester,
  WireGuardMutationResult addResult, {
  FeatureAvailability manage = const FeatureAvailability.available(),
  TargetPlatform platform = TargetPlatform.android,
}) async {
  PlatformUiCapabilities.debugPlatformOverride = platform;
  tester.view
    ..physicalSize = const Size(1800, 4200)
    ..devicePixelRatio = 3;
  addTearDown(tester.view.reset);
  late _FakeMutations mutations;
  await tester.pumpWidget(
    ProviderScope(
      overrides: [
        featureProvider(RouterFeature.wireguardInspect)
            .overrideWithValue(const FeatureAvailability.available()),
        wireguardConfigProvider.overrideWith(
          (ref) async => WireGuardConfig(tunnels: [_tunnel]),
        ),
        wireguardLiveProvider.overrideWith(
          (ref) async => WireGuardLiveStatus.empty,
        ),
        featureProvider(RouterFeature.wireguardManage)
            .overrideWithValue(manage),
        wireGuardMutationsProvider.overrideWith((ref) {
          mutations = _FakeMutations(ref, addResult);
          return mutations;
        }),
      ],
      child: const MaterialApp(home: WireGuardTunnelScreen(tunnelName: 'wg0')),
    ),
  );
  await tester.pumpAndSettle();
  final element = tester.element(find.byType(WireGuardTunnelScreen));
  final container = ProviderScope.containerOf(element);
  return container.read(wireGuardMutationsProvider) as _FakeMutations;
}

Future<void> _openAddClientAndSubmit(WidgetTester tester) async {
  await tester.tap(find.text('Add client').first);
  await tester.pumpAndSettle();
  await tester.enterText(
    find.widgetWithText(TextField, 'Client name'),
    'Tablet',
  );
  await tester.pump();
  await tester.tap(find.widgetWithText(FilledButton, 'Add client').last);
  await tester.pumpAndSettle();
  // Apply progress dialog may close after work resolves.
  await tester.pump(const Duration(seconds: 2));
  await tester.pumpAndSettle();
}

Future<void> _finishSnackBars(WidgetTester tester) async {
  await tester.pumpWidget(const SizedBox());
  await tester.pump(const Duration(seconds: 10));
}

void main() {
  tearDown(PlatformUiCapabilities.resetDebugOverrides);

  testWidgets('add client shows a busy indicator while endpoint hints load', (
    tester,
  ) async {
    final mutations = await _pumpDetail(
      tester,
      const WireGuardMutationResult(),
    );
    mutations.hintsGate = Completer<void>();
    await tester.tap(find.text('Add client').first);
    await tester.pump();
    expect(find.byType(CircularProgressIndicator), findsWidgets);
    mutations.hintsGate!.complete();
    await tester.pumpAndSettle();
    expect(find.byType(WireGuardAddClientSheet), findsOneWidget);
  });

  testWidgets('add client: apply failure never opens QR/config screen', (
    tester,
  ) async {
    final mutations = await _pumpDetail(
      tester,
      const WireGuardMutationResult(
        outcome: ApplyOutcome(
          phase: ApplyPhase.rolledBack,
          applied: UciChangeSet.empty(),
        ),
      ),
    );
    await _openAddClientAndSubmit(tester);
    expect(mutations.addCalls, 1);
    expect(find.byType(WireGuardClientConfigScreen), findsNothing);
    expect(find.byType(WireGuardQrCode), findsNothing);
    await _finishSnackBars(tester);
  });

  testWidgets('add client: saved-but-inactive does not open QR, shows banner '
      'with retry activation', (tester) async {
    final mutations = await _pumpDetail(
      tester,
      const WireGuardMutationResult(
        outcome: ApplyOutcome(
          phase: ApplyPhase.confirmed,
          applied: UciChangeSet.empty(),
        ),
        activated: false,
        activationError: 'ifup failed',
      ),
    );
    await _openAddClientAndSubmit(tester);
    expect(mutations.addCalls, 1);
    expect(find.byType(WireGuardClientConfigScreen), findsNothing);
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.byType(WireGuardInactiveBanner), findsOneWidget);
    expect(find.textContaining('Saved on the router'), findsWidgets);
    expect(find.textContaining('ifup failed'), findsOneWidget);

    // Retry activation succeeds, clears the banner and gives feedback.
    await tester.tap(find.text('Retry activation'));
    await tester.pumpAndSettle();
    expect(mutations.retryCalls, 1);
    expect(find.byType(WireGuardInactiveBanner), findsNothing);
    expect(find.text('Tunnel activated'), findsOneWidget);
    await _finishSnackBars(tester);
  });

  testWidgets('add client: confirmation without activation still configures '
      'the keys (no activation failure reported)', (tester) async {
    final mutations = await _pumpDetail(
      tester,
      WireGuardMutationResult(
        outcome: const ApplyOutcome(
          phase: ApplyPhase.confirmed,
          applied: UciChangeSet.empty(),
        ),
        activated: true,
        clientConfig: _config,
      ),
    );
    await _openAddClientAndSubmit(tester);
    expect(mutations.lastPlan, isNotNull);
    expect(mutations.lastPlan!.client.keepPrivateKey, isTrue);
    expect(find.byType(WireGuardClientConfigScreen), findsOneWidget);
    await _finishSnackBars(tester);
  });

  testWidgets('add client with keepPrivateKey off: one-time config/QR is '
      'offered from the in-memory key, still behind the reveal gate and '
      'never shown on the tunnel list', (tester) async {
    final mutations = await _pumpDetail(
      tester,
      const WireGuardMutationResult(
        outcome: ApplyOutcome(
          phase: ApplyPhase.confirmed,
          applied: UciChangeSet.empty(),
        ),
        activated: true,
        clientConfig: _config,
        peerSection: 'wgclient2',
        peerPublicKey: _peerPublicFromPrivate,
      ),
    );
    await tester.tap(find.text('Add client').first);
    await tester.pumpAndSettle();
    await tester.enterText(
      find.widgetWithText(TextField, 'Client name'),
      'Tablet',
    );
    await tester.pump();
    // Turn "Keep private key on router" off (the last switch in the sheet).
    await tester.tap(find.byType(SwitchListTile).last);
    await tester.pump();
    await tester.tap(find.widgetWithText(FilledButton, 'Add client').last);
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(mutations.lastPlan!.client.keepPrivateKey, isFalse);
    // The config/QR screen opens with the one-time config from memory.
    expect(find.byType(WireGuardClientConfigScreen), findsOneWidget);
    final screen = tester.widget<WireGuardClientConfigScreen>(
      find.byType(WireGuardClientConfigScreen),
    );
    expect(screen.oneTimeConfig, isTrue);
    expect(screen.initialConfig, _config);
    // Still hidden behind the reveal gate: no QR and no private key rendered.
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.textContaining('PrivateKey ='), findsNothing);
    expect(find.textContaining('The private key was not kept'), findsOneWidget);
    expect(
      find.byKey(const ValueKey('wireguard-reveal-config')),
      findsOneWidget,
    );
    // Pop back to the tunnel list: no private key or config on the list.
    Navigator.of(tester.element(find.byType(WireGuardClientConfigScreen)))
        .pop();
    await tester.pumpAndSettle();
    expect(find.byType(WireGuardClientConfigScreen), findsNothing);
    expect(find.textContaining('PrivateKey ='), findsNothing);
    await _finishSnackBars(tester);
  });

  testWidgets('add client with keepPrivateKey off and no in-memory config '
      'stays on the tunnel screen without opening an empty config screen', (
    tester,
  ) async {
    final mutations = await _pumpDetail(
      tester,
      const WireGuardMutationResult(
        outcome: ApplyOutcome(
          phase: ApplyPhase.confirmed,
          applied: UciChangeSet.empty(),
        ),
        activated: true,
        clientConfig: null,
        peerSection: 'wgclient2',
      ),
    );
    await tester.tap(find.text('Add client').first);
    await tester.pumpAndSettle();
    await tester.enterText(
      find.widgetWithText(TextField, 'Client name'),
      'Tablet',
    );
    await tester.pump();
    await tester.tap(find.byType(SwitchListTile).last);
    await tester.pump();
    await tester.tap(find.widgetWithText(FilledButton, 'Add client').last);
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(mutations.lastPlan!.client.keepPrivateKey, isFalse);
    expect(find.byType(WireGuardClientConfigScreen), findsNothing);
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.textContaining('PrivateKey ='), findsNothing);
    expect(find.byType(WireGuardInactiveBanner), findsNothing);
    await _finishSnackBars(tester);
  });

  testWidgets('add client: unverified activation is treated as saved but '
      'not ready (no config/QR, banner with verify/retry)', (tester) async {
    final mutations = await _pumpDetail(
      tester,
      const WireGuardMutationResult(
        outcome: ApplyOutcome(
          phase: ApplyPhase.confirmed,
          applied: UciChangeSet.empty(),
        ),
        activated: true,
        activationUnverified: true,
        clientConfig: _config,
      ),
    );
    await _openAddClientAndSubmit(tester);
    expect(mutations.addCalls, 1);
    expect(find.byType(WireGuardClientConfigScreen), findsNothing);
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.byType(WireGuardInactiveBanner), findsOneWidget);
    expect(
      find.textContaining('Could not verify that the tunnel picked up'),
      findsWidgets,
    );
    // Retry/verify succeeds and clears the banner.
    await tester.tap(find.text('Retry activation'));
    await tester.pumpAndSettle();
    expect(mutations.retryCalls, 1);
    expect(find.byType(WireGuardInactiveBanner), findsNothing);
    await _finishSnackBars(tester);
  });

  testWidgets('add client: export uses the resolved peer section after add', (
    tester,
  ) async {
    await _pumpDetail(
      tester,
      WireGuardMutationResult(
        outcome: const ApplyOutcome(
          phase: ApplyPhase.confirmed,
          applied: UciChangeSet.empty(),
        ),
        activated: true,
        clientConfig: _config,
        peerSection: 'wgclient2',
      ),
    );
    await _openAddClientAndSubmit(tester);
    expect(find.byType(WireGuardClientConfigScreen), findsOneWidget);
    final screen = tester.widget<WireGuardClientConfigScreen>(
      find.byType(WireGuardClientConfigScreen),
    );
    expect(screen.peerIdentity, 'wgclient2');
    expect(screen.initialConfig, _config);
    await _finishSnackBars(tester);
  });

  testWidgets('add client: confirmed and activated opens client config/QR '
      'screen with the plan applied', (tester) async {
    final mutations = await _pumpDetail(
      tester,
      WireGuardMutationResult(
        outcome: const ApplyOutcome(
          phase: ApplyPhase.confirmed,
          applied: UciChangeSet.empty(),
        ),
        activated: true,
        clientConfig: _config,
        peerPublicKey: _peerPublicFromPrivate,
      ),
    );
    await _openAddClientAndSubmit(tester);
    expect(mutations.addCalls, 1);
    expect(find.byType(WireGuardClientConfigScreen), findsOneWidget);
    await tester.pumpAndSettle();
    // The handed-over in-memory config is trusted directly (no re-read of a
    // stored key is needed for the just-added client).
    expect(mutations.exportCalls, 0);
    // The QR is hidden behind an explicit reveal gate + confirmation dialog.
    final reveal = find.text('Reveal config / QR');
    if (reveal.evaluate().isNotEmpty) {
      await tester.ensureVisible(reveal);
      await tester.tap(reveal);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Reveal').last);
      await tester.pumpAndSettle();
    }
    expect(find.byType(WireGuardQrCode), findsOneWidget);
    expect(find.textContaining('Client added and active'), findsWidgets);
    final configText = tester
        .widgetList<SelectableText>(find.byType(SelectableText))
        .map((w) => w.data)
        .join('\n');
    expect(configText, contains('Endpoint = vpn.example.org:51820'));
    await _finishSnackBars(tester);
  });

  testWidgets('read-only account hides add/edit/delete actions', (
    tester,
  ) async {
    final mutations = await _pumpDetail(
      tester,
      const WireGuardMutationResult(),
      manage: const FeatureAvailability.unavailable(
        UnavailableReason.noPermission,
      ),
    );
    expect(find.byType(WireGuardReadOnlyBanner), findsOneWidget);
    expect(find.text('Add client'), findsNothing);
    expect(find.text('Edit'), findsNothing);
    expect(find.text('Edit tunnel'), findsNothing);
    expect(find.text('Config / QR'), findsNothing);
    expect(find.text('Set up config'), findsNothing);
    expect(mutations.addCalls, 0);
  });

  testWidgets('iOS: read-only hides actions and banner shows', (tester) async {
    PlatformUiCapabilities.debugIOSMajorVersionOverride = 26;
    await _pumpDetail(
      tester,
      const WireGuardMutationResult(),
      manage: const FeatureAvailability.unavailable(
        UnavailableReason.noPermission,
      ),
      platform: TargetPlatform.iOS,
    );
    expect(find.byType(WireGuardReadOnlyBanner), findsOneWidget);
    expect(find.text('Add client'), findsNothing);
    expect(find.text('Edit'), findsNothing);
    expect(find.text('Edit tunnel'), findsNothing);
  });
}
