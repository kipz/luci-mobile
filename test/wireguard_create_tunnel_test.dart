import 'package:cupertino_ui/cupertino_ui.dart'
    show CupertinoButton, CupertinoDialogAction, CupertinoTextField;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:luci_mobile/l10n/app_localizations.dart';
import 'package:luci_mobile/l10n/luci_localizations.dart';

import 'package:luci_mobile/models/firewall_config.dart';
import 'package:luci_mobile/models/router_capabilities.dart';
import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/screens/wireguard_create_tunnel_screen.dart';
import 'package:luci_mobile/screens/wireguard_screen.dart';
import 'package:luci_mobile/screens/wireguard_tunnel_screen.dart';
import 'package:luci_mobile/services/uci_changeset_service.dart';
import 'package:luci_mobile/services/wireguard_keys.dart';
import 'package:luci_mobile/services/wireguard_planner.dart';
import 'package:luci_mobile/state/feature_providers.dart';
import 'package:luci_mobile/state/firewall_notifier.dart';
import 'package:luci_mobile/state/wireguard_notifier.dart';
import 'package:luci_mobile/state/wireguard_ui.dart';
import 'package:luci_mobile/widgets/platform_ui/platform_ui.dart';
import 'package:luci_mobile/widgets/wireguard_widgets.dart';
import 'package:material_ui/material_ui.dart';

const _serverPublic = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _serverPrivate = 'EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=';
const _serverPublic2 = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=';
const _serverPrivate2 = 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF=';

const _lan = FirewallZone(
  section: 'cfg02dc81',
  name: 'lan',
  input: 'ACCEPT',
  output: 'ACCEPT',
  forward: 'ACCEPT',
  networks: ['lan', 'guest'],
);
const _wan = FirewallZone(
  section: 'cfg03dc81',
  name: 'wan',
  masq: true,
  networks: ['wan', 'wan6'],
);
const _wg = FirewallZone(
  section: 'cfgw',
  name: 'wg',
  input: 'ACCEPT',
  output: 'ACCEPT',
  forward: 'ACCEPT',
  masq: true,
  networks: ['wg0'],
);

final _existingTunnel = WireGuardTunnel(
  name: 'wg0',
  section: 'wg0',
  addresses: const ['10.10.0.1/24'],
  listenPort: 51820,
  publicKey: _serverPublic,
  privateKey: _serverPrivate,
);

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
    WireGuardMutationResult? createResult,
    this.failKeygen = false,
  }) : createResult = createResult ?? _confirmed();

  WireGuardMutationResult createResult;
  bool failKeygen;
  void Function(WireGuardCreateTunnelRequest request)? onCreateApplied;
  int createCalls = 0;
  int keygenCalls = 0;
  int retryCalls = 0;
  WireGuardCreateTunnelRequest? lastRequest;
  WireGuardTunnelView? lastRetried;

  @override
  Future<WireGuardKeyPair> generateServerKeyPair() async {
    keygenCalls++;
    if (failKeygen) throw StateError('keygen failed');
    final second = keygenCalls.isOdd;
    return second
        ? const WireGuardKeyPair(
            privateKey: _serverPrivate,
            publicKey: _serverPublic,
          )
        : const WireGuardKeyPair(
            privateKey: _serverPrivate2,
            publicKey: _serverPublic2,
          );
  }

  @override
  Future<WireGuardMutationResult> createTunnel(
    WireGuardCreateTunnelRequest request, {
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    BuildContext? context,
  }) async {
    createCalls++;
    lastRequest = request;
    final result = createResult;
    if (result.applied) onCreateApplied?.call(request);
    return result;
  }

  @override
  Future<WireGuardMutationResult> retryActivation(
    WireGuardTunnelView tunnel, {
    BuildContext? context,
  }) async {
    retryCalls++;
    lastRetried = tunnel;
    return _confirmed();
  }
}

class _SheetHarness {
  late _FakeMutations mutations;
  WireGuardCreateTunnelRequest? request;
}

/// Pumps a page with a button that opens [WireGuardCreateTunnelSheet] through
/// [showAdaptiveFormSheet], as the WireGuard list does, and returns a harness
/// holding the popped request and the fake mutations.
Future<_SheetHarness> _pumpSheetHost(
  WidgetTester tester,
  WireGuardCreateContext contextData, {
  TargetPlatform platform = TargetPlatform.android,
  bool failKeygen = false,
  List<WireGuardTunnel> tunnels = const [],
  bool zonesUnavailable = false,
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
  final harness = _SheetHarness();
  await tester.pumpWidget(
    ProviderScope(
      overrides: [
        featureProvider(RouterFeature.wireguardInspect)
            .overrideWithValue(const FeatureAvailability.available()),
        featureProvider(RouterFeature.wireguardManage)
            .overrideWithValue(const FeatureAvailability.available()),
        wireguardConfigProvider.overrideWith(
          (ref) async => WireGuardConfig(tunnels: tunnels),
        ),
        wireguardLiveProvider.overrideWith(
          (ref) async => WireGuardLiveStatus.empty,
        ),
        wireGuardMutationsProvider.overrideWith((ref) {
          mutations = _FakeMutations(ref, failKeygen: failKeygen);
          return mutations;
        }),
      ],
      child: MaterialApp(
        home: Builder(
          builder: (context) => Scaffold(
            body: Center(
              child: TextButton(
                onPressed: () async {
                  final result =
                      await showAdaptiveFormSheet<WireGuardCreateTunnelRequest>(
                        context: context,
                        material:
                            const AdaptiveFormMaterialPresentation.bottomSheet(),
                        builder: (_) => WireGuardCreateTunnelSheet(
                          contextData: contextData,
                          zonesUnavailable: zonesUnavailable,
                        ),
                      );
                  harness
                    ..request = result
                    ..mutations = mutations;
                },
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
    tester.element(find.byType(WireGuardCreateTunnelSheet)),
  );
  final resolved = container.read(wireGuardMutationsProvider);
  if (resolved is _FakeMutations) mutations = resolved;
  harness.mutations = mutations;
  return harness;
}

WireGuardCreateContext _contextData({
  List<WireGuardTunnel> tunnels = const [],
  List<FirewallZone> zones = const [_lan, _wan, _wg],
}) {
  final config = WireGuardConfig(tunnels: tunnels);
  final takenNetwork = <String>{
    'lan',
    'wan',
    for (final t in tunnels) ...[t.name, ?t.section],
  };
  return WireGuardCreateContext(
    zones: zones,
    takenNetworkSections: takenNetwork,
    takenFirewallSections: {'lan', 'wan', 'wg', ...takenNetwork},
    config: config,
    suggestedName: suggestTunnelName(
      existingSections: takenNetwork,
      tunnels: tunnels,
    ),
    suggestedListenPort: suggestListenPort(tunnels),
    suggestedAddress: suggestTunnelAddress(tunnels),
  );
}

Finder _sheetConfirm() {
  if (PlatformUiCapabilities.isIOS) {
    return find.widgetWithText(CupertinoButton, 'Create tunnel');
  }
  return find.widgetWithText(FilledButton, 'Create tunnel').last;
}

Future<_FakeMutations> _pumpWireGuardScreen(
  WidgetTester tester, {
  List<WireGuardTunnel> tunnels = const [],
  FeatureAvailability manage = const FeatureAvailability.available(),
  FeatureAvailability inspect = const FeatureAvailability.available(),
  TargetPlatform platform = TargetPlatform.android,
  WireGuardMutationResult? createResult,
  bool failKeygen = false,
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
  final createdTunnels = <WireGuardTunnel>[];
  await tester.pumpWidget(
    ProviderScope(
      overrides: [
        featureProvider(RouterFeature.wireguardInspect)
            .overrideWithValue(inspect),
        featureProvider(RouterFeature.wireguardManage)
            .overrideWithValue(manage),
        wireguardConfigProvider.overrideWith(
          (ref) async =>
              WireGuardConfig(tunnels: [...tunnels, ...createdTunnels]),
        ),
        wireguardLiveProvider.overrideWith(
          (ref) async => WireGuardLiveStatus.empty,
        ),
        firewallProvider.overrideWith(
          (ref) async => const FirewallState(
            zones: [_lan, _wan, _wg],
            sectionNames: {'cfg02dc81', 'cfg03dc81', 'cfgw'},
          ),
        ),
        wireGuardNetworkSectionsProvider.overrideWith(
          (ref) async => {
            'lan',
            'wan',
            for (final t in tunnels) ...[t.name, ?t.section],
          },
        ),
        wireGuardCreateContextProvider.overrideWith(
          (ref) async => _contextData(tunnels: [...tunnels, ...createdTunnels]),
        ),
        wireGuardMutationsProvider.overrideWith((ref) {
          mutations = _FakeMutations(
            ref,
            createResult: createResult,
            failKeygen: failKeygen,
          );
          mutations.onCreateApplied = (request) {
            createdTunnels.add(
              WireGuardTunnel(
                name: request.name,
                section: request.name,
                addresses: request.addresses,
                listenPort: request.listenPort,
                publicKey: request.publicKey,
                privateKey: request.privateKey,
                description: request.description,
                mtu: request.mtu,
              ),
            );
          };
          return mutations;
        }),
      ],
      child: MaterialApp(
        localizationsDelegates: luciLocalizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: WireGuardScreen(),
      ),
    ),
  );
  await tester.pumpAndSettle();
  final container = ProviderScope.containerOf(
    tester.element(find.byType(WireGuardScreen)),
  );
  final resolved = container.read(wireGuardMutationsProvider);
  if (resolved is _FakeMutations) {
    mutations = resolved;
  }
  return mutations;
}

Finder _addAction() => find.byWidgetPredicate(
  (w) => w is AdaptiveButton && w.semanticLabel == 'Add tunnel',
);

Future<void> _finishSnackBars(WidgetTester tester) async {
  await tester.pumpWidget(const SizedBox());
  await tester.pump(const Duration(seconds: 10));
}

void main() {
  tearDown(PlatformUiCapabilities.resetDebugOverrides);

  group('create-form defaults', () {
    test('suggests unique interface name, listen port and non-overlapping '
        'subnet', () {
      expect(
        suggestTunnelName(existingSections: {'lan'}, tunnels: const []),
        'wg0',
      );
      expect(
        suggestTunnelName(
          existingSections: {'wg0'},
          tunnels: [_existingTunnel],
        ),
        'wg1',
      );
      expect(suggestListenPort(const []), 51820);
      expect(suggestListenPort([_existingTunnel]), 51821);
      expect(suggestTunnelAddress(const []), '10.10.0.1/24');
      expect(suggestTunnelAddress([_existingTunnel]), '10.11.0.1/24');
    });
  });

  group('create tunnel sheet', () {
    testWidgets('Android: prefills unique defaults and shows the generated '
        'public key, never the private key', (tester) async {
      final harness = await _pumpSheetHost(
        tester,
        _contextData(tunnels: [_existingTunnel]),
        tunnels: [_existingTunnel],
      );
      expect(harness.mutations.keygenCalls, 1);
      expect(find.text('Create tunnel'), findsWidgets);
      // Values prefilled: wg1 (wg0 exists), 51821 (51820 taken), next subnet.
      expect(find.widgetWithText(TextField, 'wg1'), findsOneWidget);
      expect(find.widgetWithText(TextField, '51821'), findsOneWidget);
      expect(find.widgetWithText(TextField, '10.11.0.1/24'), findsOneWidget);
      // Public key shown, private key not shown anywhere.
      expect(find.text(_serverPublic), findsOneWidget);
      expect(find.textContaining(_serverPrivate), findsNothing);
      // Confirm enabled with the defaults.
      expect(
        tester
            .widget<FilledButton>(
              find.widgetWithText(FilledButton, 'Create tunnel'),
            )
            .onPressed,
        isNotNull,
      );
    });

    testWidgets('Android: regenerate keys updates the shown public key', (
      tester,
    ) async {
      final harness = await _pumpSheetHost(tester, _contextData());
      expect(find.text(_serverPublic), findsOneWidget);
      await tester.tap(find.text('Regenerate keys'));
      await tester.pumpAndSettle();
      expect(harness.mutations.keygenCalls, 2);
      expect(find.text(_serverPublic2), findsOneWidget);
      expect(find.text(_serverPublic), findsNothing);
      expect(find.textContaining(_serverPrivate2), findsNothing);
    });

    testWidgets('Android: validation blocks invalid name, taken name, port '
        'and address', (tester) async {
      await _pumpSheetHost(
        tester,
        _contextData(tunnels: [_existingTunnel]),
        tunnels: [_existingTunnel],
      );

      // Invalid name.
      await tester.enterText(
        find.widgetWithText(TextField, 'wg1'),
        'bad name!',
      );
      await tester.pump();
      expect(
        find.text(
          'Use 1–15 letters, digits, hyphens or underscores, starting with a '
          'letter or digit',
        ),
        findsOneWidget,
      );
      expect(
        tester
            .widget<FilledButton>(
              find.widgetWithText(FilledButton, 'Create tunnel'),
            )
            .onPressed,
        isNull,
      );

      // Taken name.
      await tester.enterText(
        find.widgetWithText(TextField, 'bad name!'),
        'wg0',
      );
      await tester.pump();
      expect(find.text('A section named “wg0” already exists'), findsOneWidget);

      // Valid name again, port taken by wg0.
      await tester.enterText(find.widgetWithText(TextField, 'wg0'), 'wg1');
      await tester.enterText(find.widgetWithText(TextField, '51821'), '51820');
      await tester.pump();
      expect(find.text('Port 51820 is already used by wg0'), findsOneWidget);
      expect(
        tester
            .widget<FilledButton>(
              find.widgetWithText(FilledButton, 'Create tunnel'),
            )
            .onPressed,
        isNull,
      );

      // Valid port, invalid address.
      await tester.enterText(find.widgetWithText(TextField, '51820'), '51821');
      await tester.enterText(
        find.widgetWithText(TextField, '10.11.0.1/24'),
        'not-a-cidr',
      );
      await tester.pump();
      expect(
        find.text('not-a-cidr is not a valid CIDR address'),
        findsOneWidget,
      );

      // Fix address, invalid MTU.
      await tester.enterText(
        find.widgetWithText(TextField, 'not-a-cidr'),
        '10.11.0.1/24',
      );
      await tester.enterText(find.widgetWithText(TextField, 'MTU'), '100');
      await tester.pump();
      expect(
        find.text('Enter an MTU between 576 and 9000, or leave empty'),
        findsOneWidget,
      );

      // Fix MTU -> valid.
      await tester.enterText(find.widgetWithText(TextField, '100'), '1420');
      await tester.pump();
      expect(
        tester
            .widget<FilledButton>(
              find.widgetWithText(FilledButton, 'Create tunnel'),
            )
            .onPressed,
        isNotNull,
      );
    });

    Future<void> confirmZoneDialog(
      WidgetTester tester, {
      required String button,
    }) async {
      await tester.pumpAndSettle();
      expect(find.textContaining('zone'), findsWidgets);
      await tester.tap(find.text(button).last);
      await tester.pumpAndSettle();
    }

    testWidgets('Android: zone choices warn about no zone and WAN, mark '
        'owned zones, show the MTU/UDP/forwarding notes and confirm existing '
        'zones destructively', (tester) async {
      final harness = await _pumpSheetHost(tester, _contextData());
      // Default: dedicated app-owned zone hint with the zone name (once),
      // owned marker, and the UDP/forwarding requirements.
      expect(find.textContaining('luci_mobile_wg_wg0'), findsWidgets);
      expect(
        find.textContaining('The firewall must allow UDP port 51820'),
        findsOneWidget,
      );

      // Open the zone picker and pick no zone.
      await tester.tap(find.byType(DropdownButtonFormField<String>));
      await tester.pumpAndSettle();
      await tester.tap(find.text('No firewall zone').last);
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Clients will not be able to connect'),
        findsOneWidget,
      );
      expect(find.textContaining('UDP port 51820'), findsWidgets);

      // Pick the WAN zone: internet-exposure warning, MTU note, UDP note.
      await tester.tap(find.byType(DropdownButtonFormField<String>));
      await tester.pumpAndSettle();
      await tester.tap(find.textContaining('wan').last);
      await tester.pumpAndSettle();
      expect(
        find.textContaining('The WAN zone faces the internet'),
        findsOneWidget,
      );
      expect(
        find.textContaining('Adds this tunnel to the existing “wan” zone'),
        findsOneWidget,
      );
      expect(find.textContaining('Recommended MTU 1280'), findsOneWidget);
      expect(
        find.textContaining(
          'The zone must have a rule allowing UDP port 51820',
        ),
        findsOneWidget,
      );
      // The WAN fixture's forward policy is the zone default (REJECT): the
      // stronger policy note is shown instead of the generic hint.
      expect(
        find.textContaining('Forwarding is not allowed in the “wan” zone'),
        findsOneWidget,
      );
      // The picker labels the WAN zone as facing the internet.
      await tester.tap(find.byType(DropdownButtonFormField<String>));
      await tester.pumpAndSettle();
      expect(find.textContaining('wan — faces internet'), findsWidgets);
      await tester.tap(find.textContaining('wan — faces internet').last);
      await tester.pumpAndSettle();

      // Confirm with the WAN zone selected: a destructive confirmation naming
      // the zone is required before the request is produced.
      await tester.tap(_sheetConfirm());
      await tester.pumpAndSettle();
      expect(find.text('Add tunnel to the “wan” zone?'), findsOneWidget);
      expect(find.textContaining('faces the internet'), findsWidgets);
      // Cancelling keeps the sheet open and produces no request.
      await tester.tap(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.widgetWithText(TextButton, 'Cancel'),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byType(WireGuardCreateTunnelSheet), findsOneWidget);
      expect(harness.request, isNull);

      // Accepting the warning produces the request.
      await tester.tap(_sheetConfirm());
      await tester.pumpAndSettle();
      await confirmZoneDialog(tester, button: 'Add to WAN zone anyway');
      expect(harness.request, isNotNull);
      expect(harness.request!.zone.kind, WireGuardZoneKind.existing);
      expect(harness.request!.zone.zoneSection, 'cfg03dc81');
    });

    testWidgets('Android: existing non-WAN zone needs a destructive '
        'confirmation and shows forwarding/UDP notes', (tester) async {
      final harness = await _pumpSheetHost(tester, _contextData());
      await tester.tap(find.byType(DropdownButtonFormField<String>));
      await tester.pumpAndSettle();
      await tester.tap(find.text('lan').last);
      await tester.pumpAndSettle();
      expect(
        find.textContaining('The WAN zone faces the internet'),
        findsNothing,
      );
      expect(find.textContaining('existing “lan” zone'), findsOneWidget);
      expect(
        find.textContaining('Forwarding must be allowed in the “lan” zone'),
        findsOneWidget,
      );

      // Confirm with lan selected: a confirmation names the zone.
      await tester.tap(_sheetConfirm());
      await tester.pumpAndSettle();
      expect(
        find.text('Add tunnel to the existing “lan” zone?'),
        findsOneWidget,
      );
      expect(find.textContaining('keeps its rules and policy'), findsOneWidget);
      await tester.tap(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.widgetWithText(TextButton, 'Cancel'),
        ),
      );
      await tester.pumpAndSettle();
      expect(harness.request, isNull);

      await tester.tap(_sheetConfirm());
      await tester.pumpAndSettle();
      await confirmZoneDialog(tester, button: 'Add to zone');
      expect(harness.request, isNotNull);
      expect(harness.request!.zone.kind, WireGuardZoneKind.existing);
      expect(harness.request!.zone.zoneSection, 'cfg02dc81');
    });

    testWidgets('Android: changing the zone after confirming asks again', (
      tester,
    ) async {
      final harness = await _pumpSheetHost(tester, _contextData());
      await tester.tap(find.byType(DropdownButtonFormField<String>));
      await tester.pumpAndSettle();
      await tester.tap(find.text('lan').last);
      await tester.pumpAndSettle();
      await tester.tap(_sheetConfirm());
      await tester.pumpAndSettle();
      await tester.tap(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.widgetWithText(TextButton, 'Cancel'),
        ),
      );
      await tester.pumpAndSettle();
      // Switching to WAN must confirm the WAN risk, not reuse lan's state.
      await tester.tap(find.byType(DropdownButtonFormField<String>));
      await tester.pumpAndSettle();
      await tester.tap(find.textContaining('wan — faces internet').last);
      await tester.pumpAndSettle();
      await tester.tap(_sheetConfirm());
      await tester.pumpAndSettle();
      expect(find.text('Add tunnel to the “wan” zone?'), findsOneWidget);
      await confirmZoneDialog(tester, button: 'Add to WAN zone anyway');
      expect(harness.request!.zone.zoneSection, 'cfg03dc81');
    });

    testWidgets('Android: zones read failure is surfaced instead of looking '
        'like no zones', (tester) async {
      await _pumpSheetHost(
        tester,
        const WireGuardCreateContext(zonesUnavailable: true),
        zonesUnavailable: true,
      );
      expect(
        find.byKey(const ValueKey('wireguard-zones-unavailable')),
        findsOneWidget,
      );
      expect(
        find.textContaining('Couldn\'t read the firewall zones'),
        findsOneWidget,
      );
    });

    testWidgets('Android: zone with forwarding policy REJECT shows the '
        'forwarding warning', (tester) async {
      const strict = FirewallZone(
        section: 'cfg09',
        name: 'iot',
        input: 'ACCEPT',
        forward: 'REJECT',
        networks: ['iot'],
      );
      await _pumpSheetHost(
        tester,
        _contextData(zones: const [_lan, _wan, strict]),
      );
      await tester.tap(find.byType(DropdownButtonFormField<String>));
      await tester.pumpAndSettle();
      await tester.tap(find.text('iot').last);
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Forwarding is not allowed in the “iot” zone'),
        findsOneWidget,
      );
    });

    testWidgets('Android: no-zone selection is submitted as none', (
      tester,
    ) async {
      final harness = await _pumpSheetHost(tester, _contextData());
      await tester.tap(find.byType(DropdownButtonFormField<String>));
      await tester.pumpAndSettle();
      await tester.tap(find.text('No firewall zone').last);
      await tester.pumpAndSettle();
      await tester.tap(_sheetConfirm());
      await tester.pumpAndSettle();
      expect(harness.request, isNotNull);
      expect(harness.request!.zone.kind, WireGuardZoneKind.none);
    });

    testWidgets('Android: dedicated zone is the default selection', (
      tester,
    ) async {
      final harness = await _pumpSheetHost(tester, _contextData());
      await tester.tap(_sheetConfirm());
      await tester.pumpAndSettle();
      expect(harness.request, isNotNull);
      expect(harness.request!.zone.kind, WireGuardZoneKind.owned);
      expect(harness.request!.name, 'wg0');
      expect(harness.request!.listenPort, 51820);
      expect(harness.request!.addresses, ['10.10.0.1/24']);
      expect(harness.request!.privateKey, _serverPrivate);
      expect(harness.request!.publicKey, _serverPublic);
    });

    testWidgets('Android: key generation failure shows an error and keeps '
        'confirm disabled until retry succeeds', (tester) async {
      final harness = await _pumpSheetHost(
        tester,
        _contextData(),
        failKeygen: true,
      );
      expect(
        find.textContaining('Couldn’t generate a server key pair'),
        findsOneWidget,
      );
      expect(
        tester
            .widget<FilledButton>(
              find.widgetWithText(FilledButton, 'Create tunnel'),
            )
            .onPressed,
        isNull,
      );
      harness.mutations.failKeygen = false;
      await tester.tap(find.text('Regenerate keys'));
      await tester.pumpAndSettle();
      expect(find.text(_serverPublic2), findsOneWidget);
      expect(
        tester
            .widget<FilledButton>(
              find.widgetWithText(FilledButton, 'Create tunnel'),
            )
            .onPressed,
        isNotNull,
      );
    });

    testWidgets('iOS 26: grouped form with key row, notices and zone picker', (
      tester,
    ) async {
      PlatformUiCapabilities.debugIOSMajorVersionOverride = 26;
      await _pumpSheetHost(
        tester,
        _contextData(),
        platform: TargetPlatform.iOS,
      );
      expect(find.byType(AdaptiveFormSheet), findsOneWidget);
      expect(find.byType(AdaptiveFormSection), findsNWidgets(3));
      expect(find.byType(AdaptiveFormTextField), findsNWidgets(5));
      expect(find.byType(AdaptiveFormPicker<String>), findsOneWidget);
      expect(find.byType(AdaptiveFormValueRow), findsOneWidget);
      expect(find.byType(WireGuardNotice), findsWidgets);
      expect(find.text(_serverPublic), findsOneWidget);
      expect(find.text('wg0'), findsWidgets);
      // The confirm control is in the sheet navigation bar.
      expect(_sheetConfirm(), findsOneWidget);
    });

    testWidgets('iOS: zone choice uses the adaptive picker and submits', (
      tester,
    ) async {
      final harness = await _pumpSheetHost(
        tester,
        _contextData(),
        platform: TargetPlatform.iOS,
      );
      // Tap the picker row (shows the dedicated-zone value).
      await tester.tap(find.text('Dedicated zone (recommended)').last);
      await tester.pumpAndSettle();
      // Action sheet lists existing zones and "No firewall zone".
      expect(find.text('lan'), findsOneWidget);
      expect(find.textContaining('wan'), findsOneWidget);
      expect(find.text('No firewall zone'), findsOneWidget);
      await tester.tap(find.text('lan'));
      await tester.pumpAndSettle();
      expect(find.textContaining('existing “lan” zone'), findsOneWidget);
      await tester.tap(_sheetConfirm());
      await tester.pumpAndSettle();
      // Confirmation of the existing zone on iOS (Cupertino alert).
      expect(
        find.text('Add tunnel to the existing “lan” zone?'),
        findsOneWidget,
      );
      await tester.tap(
        find.widgetWithText(CupertinoDialogAction, 'Add to zone'),
      );
      await tester.pumpAndSettle();
      expect(harness.request?.zone.kind, WireGuardZoneKind.existing);
      expect(harness.request?.zone.zoneSection, 'cfg02dc81');
    });
  });

  group('create flow from the WireGuard list', () {
    testWidgets('Android: empty-state CTA opens the form and confirmed+active '
        'opens the new tunnel', (tester) async {
      final mutations = await _pumpWireGuardScreen(tester);
      // Empty state has the CTA.
      expect(find.text('No WireGuard tunnels'), findsOneWidget);
      expect(find.widgetWithText(AdaptiveButton, 'Add tunnel'), findsOneWidget);
      await tester.tap(find.widgetWithText(AdaptiveButton, 'Add tunnel'));
      await tester.pumpAndSettle();
      expect(find.byType(WireGuardCreateTunnelSheet), findsOneWidget);
      await tester.tap(_sheetConfirm());
      await tester.pumpAndSettle();
      await tester.pump(const Duration(seconds: 2));
      await tester.pumpAndSettle();
      expect(mutations.createCalls, 1);
      expect(mutations.lastRequest?.name, 'wg0');
      expect(mutations.lastRequest?.zone.kind, WireGuardZoneKind.owned);
      expect(find.text('Tunnel created and active'), findsOneWidget);
      expect(find.byType(WireGuardTunnelScreen), findsOneWidget);
      await _finishSnackBars(tester);
    });

    testWidgets('Android: app-bar + action creates a tunnel with an existing '
        'zone', (tester) async {
      final mutations = await _pumpWireGuardScreen(
        tester,
        tunnels: [_existingTunnel],
      );
      expect(find.byTooltip('Add tunnel'), findsOneWidget);
      await tester.tap(_addAction());
      await tester.pumpAndSettle();
      // Defaults shifted to wg1 / 51821 / 10.11.0.1/24.
      expect(find.widgetWithText(TextField, 'wg1'), findsOneWidget);
      await tester.tap(find.byType(DropdownButtonFormField<String>));
      await tester.pumpAndSettle();
      await tester.tap(find.text('lan').last);
      await tester.pumpAndSettle();
      await tester.tap(_sheetConfirm());
      await tester.pumpAndSettle();
      // Existing-zone selection requires the destructive confirmation.
      expect(
        find.text('Add tunnel to the existing “lan” zone?'),
        findsOneWidget,
      );
      await tester.tap(find.text('Add to zone').last);
      await tester.pumpAndSettle();
      await tester.pump(const Duration(seconds: 2));
      await tester.pumpAndSettle();
      expect(mutations.createCalls, 1);
      expect(mutations.lastRequest?.name, 'wg1');
      expect(mutations.lastRequest?.zone.kind, WireGuardZoneKind.existing);
      expect(mutations.lastRequest?.zone.zoneSection, 'cfg02dc81');
      expect(find.byType(WireGuardTunnelScreen), findsOneWidget);
      await _finishSnackBars(tester);
    });

    testWidgets('Android: saved-but-inactive opens the tunnel with the '
        'inactive banner and retry activation', (tester) async {
      final mutations = await _pumpWireGuardScreen(
        tester,
        createResult: _confirmed(activated: false, error: 'ifup failed'),
      );
      await tester.tap(find.widgetWithText(AdaptiveButton, 'Add tunnel'));
      await tester.pumpAndSettle();
      await tester.tap(_sheetConfirm());
      await tester.pumpAndSettle();
      await tester.pump(const Duration(seconds: 2));
      await tester.pumpAndSettle();
      expect(mutations.createCalls, 1);
      expect(find.byType(WireGuardTunnelScreen), findsOneWidget);
      expect(find.byType(WireGuardInactiveBanner), findsOneWidget);
      expect(find.textContaining('Saved on the router'), findsWidgets);
      expect(find.textContaining('ifup failed'), findsOneWidget);

      await tester.tap(find.text('Retry activation'));
      await tester.pumpAndSettle();
      expect(mutations.retryCalls, 1);
      expect(mutations.lastRetried?.name, 'wg0');
      expect(find.byType(WireGuardInactiveBanner), findsNothing);
      await _finishSnackBars(tester);
    });

    testWidgets('Android: create failure stays on the list with the error '
        'message', (tester) async {
      final mutations = await _pumpWireGuardScreen(
        tester,
        createResult: const WireGuardMutationResult(
          outcome: ApplyOutcome(
            phase: ApplyPhase.rolledBack,
            applied: UciChangeSet.empty(),
          ),
        ),
      );
      await tester.tap(find.widgetWithText(AdaptiveButton, 'Add tunnel'));
      await tester.pumpAndSettle();
      await tester.tap(_sheetConfirm());
      await tester.pumpAndSettle();
      await tester.pump(const Duration(seconds: 2));
      await tester.pumpAndSettle();
      expect(mutations.createCalls, 1);
      expect(find.byType(WireGuardTunnelScreen), findsNothing);
      expect(find.byType(WireGuardScreen), findsOneWidget);
      await _finishSnackBars(tester);
    });

    testWidgets('iOS: empty-state CTA opens the adaptive sheet and creates', (
      tester,
    ) async {
      final mutations = await _pumpWireGuardScreen(
        tester,
        platform: TargetPlatform.iOS,
      );
      expect(find.widgetWithText(AdaptiveButton, 'Add tunnel'), findsOneWidget);
      await tester.tap(find.widgetWithText(AdaptiveButton, 'Add tunnel'));
      await tester.pumpAndSettle();
      expect(find.byType(AdaptiveFormSheet), findsOneWidget);
      expect(find.byType(CupertinoTextField), findsWidgets);
      await tester.tap(_sheetConfirm());
      await tester.pumpAndSettle();
      await tester.pump(const Duration(seconds: 2));
      await tester.pumpAndSettle();
      expect(mutations.createCalls, 1);
      expect(find.byType(WireGuardTunnelScreen), findsOneWidget);
      await _finishSnackBars(tester);
    });

    testWidgets('read-only login hides the create action and CTA with an '
        'explanation on both platforms', (tester) async {
      for (final platform in [TargetPlatform.android, TargetPlatform.iOS]) {
        final mutations = await _pumpWireGuardScreen(
          tester,
          platform: platform,
          manage: const FeatureAvailability.unavailable(
            UnavailableReason.noPermission,
          ),
        );
        expect(_addAction(), findsNothing, reason: platform.name);
        expect(
          find.widgetWithText(AdaptiveButton, 'Add tunnel'),
          findsNothing,
          reason: platform.name,
        );
        expect(find.byType(WireGuardReadOnlyBanner), findsOneWidget);
        expect(find.textContaining('Read-only'), findsWidgets);
        expect(mutations.createCalls, 0);
      }
    });

    testWidgets('missing package gate still offers Install and hides create', (
      tester,
    ) async {
      await _pumpWireGuardScreen(
        tester,
        inspect: const FeatureAvailability.unavailable(
          UnavailableReason.missingPackage,
          requiredPackage: 'luci-proto-wireguard',
        ),
        manage: const FeatureAvailability.unavailable(
          UnavailableReason.missingPackage,
          requiredPackage: 'luci-proto-wireguard',
        ),
      );
      expect(find.text('WireGuard unavailable'), findsOneWidget);
      expect(find.text('Install'), findsOneWidget);
      expect(_addAction(), findsNothing);
    });
  });
}
