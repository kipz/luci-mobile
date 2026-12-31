import 'dart:convert';
import 'dart:io';

import 'package:cupertino_ui/cupertino_ui.dart'
    show CupertinoButton, CupertinoDialogAction;
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:qr/qr.dart';

import 'package:luci_mobile/l10n/app_localizations.dart';
import 'package:luci_mobile/l10n/luci_localizations.dart';
import 'package:luci_mobile/models/router_capabilities.dart';
import 'package:luci_mobile/navigation/luci_tab.dart';
import 'package:luci_mobile/screens/main_screen.dart';
import 'package:luci_mobile/screens/wireguard_client_config_screen.dart';
import 'package:luci_mobile/screens/wireguard_screen.dart';
import 'package:luci_mobile/screens/wireguard_tunnel_screen.dart';
import 'package:luci_mobile/services/mock_api_service.dart';
import 'package:luci_mobile/services/mock_auth_service.dart';
import 'package:luci_mobile/services/router_liveness_probe.dart';
import 'package:luci_mobile/services/service_factory.dart';
import 'package:luci_mobile/services/uci_changeset_service.dart';
import 'package:luci_mobile/services/wireguard_activation.dart';
import 'package:luci_mobile/state/app_state.dart';
import 'package:luci_mobile/state/app_state_provider.dart';
import 'package:luci_mobile/state/feature_providers.dart';
import 'package:luci_mobile/state/router_session.dart';
import 'package:luci_mobile/state/wireguard_notifier.dart';
import 'package:luci_mobile/state/wireguard_ui.dart';
import 'package:luci_mobile/widgets/luci_app_bar.dart';
import 'package:luci_mobile/widgets/package_install_action.dart';
import 'package:luci_mobile/widgets/platform_ui/platform_ui.dart';
import 'package:luci_mobile/widgets/wireguard_qr_code.dart';

const _session = RouterSession(
  routerId: RouterSession.reviewerRouterId,
  ipAddress: '192.168.1.1',
  sysauth: 'mock_sysauth_token_12345',
  useHttps: false,
  reviewerMode: true,
  token: 1,
);

class _AlwaysReachable implements IRouterLivenessProbe {
  const _AlwaysReachable();
  @override
  Future<bool> isReachable(String h, bool s) async => true;
}

class _ReviewerState extends AppState {
  _ReviewerState(MockApiService api, MockAuthService auth)
    : super.forTesting(apiService: api, authService: auth);
  @override
  void beginCriticalSection() {}
  @override
  Future<void> endCriticalSection({bool refresh = true}) async {}
}

class _Caps extends CapabilityNotifier {
  _Caps(this.caps);
  final RouterCapabilities caps;
  @override
  Future<RouterCapabilities> build() async => caps;
  @override
  Future<void> refresh() async => state = AsyncData(caps);
}

RouterCapabilities _caps({
  Map<String, Set<String>>? acl,
  WireGuardModuleState wg = WireGuardModuleState.present,
}) => RouterCapabilities(
  uciConfigs: const {'network', 'firewall', 'system', 'wireless', 'dhcp'},
  features: const {'apk': true, 'firewall4': true},
  ubusAcl:
      acl ??
      const {
        'uci': {'*'},
        'luci.wireguard': {'*'},
        'file': {'*'},
        'network.interface': {'*'},
      },
  wireguardModule: wg,
  probedAt: DateTime.utc(2026, 1, 1),
);

Future<Map<String, dynamic>> _uci(MockApiService api, String config) async {
  final raw = await api.uciGetAll('h', 't', false, config: config);
  return Map<String, dynamic>.from((raw as List)[1]['values'] as Map);
}

/// Pumps one real-async slice (a frame + wall-clock slice) so the real
/// MockApiService delays and asset loads progress.
Future<void> _tick(WidgetTester tester, {int steps = 1}) async {
  for (var i = 0; i < steps; i++) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 20)),
    );
    await tester.pump(const Duration(milliseconds: 50));
  }
}

/// Advances until [condition] holds, with a wall-clock bound.
Future<void> _until(
  WidgetTester tester,
  bool Function() condition, {
  int timeoutSeconds = 15,
}) async {
  final deadline = DateTime.now().add(Duration(seconds: timeoutSeconds));
  while (!condition()) {
    if (DateTime.now().isAfter(deadline)) {
      fail('condition not met within $timeoutSeconds s');
    }
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 20)),
    );
    await tester.pump(const Duration(milliseconds: 50));
  }
  await tester.pump();
}

Future<void> _untilText(WidgetTester tester, String text) =>
    _until(tester, () => find.text(text).evaluate().isNotEmpty);

Finder _field(String label) =>
    find.widgetWithText(AdaptiveFormTextField, label);

Finder _button(String label) => find.byWidgetPredicate(
  (w) =>
      (w is AdaptiveButton && w.label == label) ||
      (w is CupertinoButton &&
          w.child is Text &&
          (w.child as Text).data == label),
);

/// Enters text into an [AdaptiveFormTextField]. On iOS the Cupertino field
/// can fail to take focus in widget tests, so fall back to writing the
/// backing controller and firing onChanged.
Future<void> _enterText(WidgetTester tester, String label, String text) async {
  final field = _field(label);
  await _until(tester, () => field.evaluate().isNotEmpty);
  final w = tester.widget<AdaptiveFormTextField>(field.last);
  try {
    await tester.enterText(field.last, text);
    await tester.pump();
  } catch (_) {
    // fall through to the controller path
  }
  final editable = tester.widget<EditableText>(
    find.descendant(of: field.last, matching: find.byType(EditableText)),
  );
  if (editable.controller.text != text) {
    w.controller?.text = text;
    w.onChanged?.call(text);
    await tester.pump();
  }
}

String _fieldValue(WidgetTester tester, String label) => tester
    .widget<EditableText>(
      find.descendant(of: _field(label), matching: find.byType(EditableText)),
    )
    .controller
    .text;

String _configText(WidgetTester tester) => tester
    .widgetList<AdaptiveSelectableText>(find.byType(AdaptiveSelectableText))
    .map((w) => w.data)
    .join('\n');

Future<
  ({
    MockApiService api,
    ProviderContainer container,
    GlobalKey<NavigatorState> nav,
  })
>
_pumpReviewer(
  WidgetTester tester, {
  TargetPlatform platform = TargetPlatform.android,
  MockScenario scenario = MockScenario.normal,
  RouterCapabilities? capabilities,
  double textScale = 1.0,
  MockApiService? apiOverride,
}) async {
  PlatformUiCapabilities.debugPlatformOverride = platform;
  if (platform == TargetPlatform.iOS) {
    PlatformUiCapabilities.debugIOSMajorVersionOverride = 25;
  }
  tester.view
    ..physicalSize = const Size(1800, 4200)
    ..devicePixelRatio = 3;
  addTearDown(tester.view.reset);
  tester.platformDispatcher.textScaleFactorTestValue = textScale;
  addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);

  var copied = '';
  tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
    SystemChannels.platform,
    (call) async {
      if (call.method == 'Clipboard.setData') {
        copied = (call.arguments as Map)['text'] as String? ?? '';
      }
      return null;
    },
  );
  addTearDown(
    () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      null,
    ),
  );
  addTearDown(() => copied.length);

  TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
      .setMockMessageHandler('flutter/assets', (ByteData? message) async {
        final key = message == null
            ? ''
            : utf8.decode(message.buffer.asUint8List());
        try {
          return ByteData.sublistView(await File(key).readAsBytes());
        } catch (_) {
          return null;
        }
      });
  addTearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMessageHandler('flutter/assets', null);
  });

  final factory = ReviewerModeServiceFactory();
  expect(factory.createApiService(), isA<MockApiService>());
  final auth = factory.createAuthService() as MockAuthService;
  final api = apiOverride ?? MockApiService(scenario: scenario);
  final state = _ReviewerState(api, auth);
  final navKey = GlobalKey<NavigatorState>();
  var now = DateTime.utc(2026, 1, 5);

  await tester.pumpWidget(
    ProviderScope(
      overrides: [
        appStateProvider.overrideWith((ref) => state),
        sessionProvider.overrideWithValue(_session),
        capabilitiesProvider.overrideWith(() => _Caps(capabilities ?? _caps())),
        wireguardMutationsProvider.overrideWith(
          (ref) => WireGuardMutations(
            ref,
            activation: WireGuardActivation(
              api,
              delay: (d) async {
                now = now.add(d);
                await Future<void>.value();
              },
            ),
          ),
        ),
        uciChangesetServiceProvider.overrideWithValue(
          UciChangesetService(
            api,
            probe: const _AlwaysReachable(),
            clock: () => now,
            delay: (d) async {
              now = now.add(d);
              await Future<void>.value();
            },
          ),
        ),
      ],
      child: MaterialApp(
        navigatorKey: navKey,
        localizationsDelegates: luciLocalizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: const MainScreen(initialTab: LuciTab.network),
      ),
    ),
  );
  final container = ProviderScope.containerOf(
    tester.element(find.byType(MainScreen)),
  );
  for (var i = 0; i < 20; i++) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await tester.pump(const Duration(milliseconds: 100));
  }
  return (api: api, container: container, nav: navKey);
}

Future<void> _openList(
  WidgetTester tester,
  GlobalKey<NavigatorState> nav,
) async {
  nav.currentState!.push(
    MaterialPageRoute<void>(builder: (_) => const WireGuardScreen()),
  );
  for (
    var i = 0;
    i < 30 && find.text('Road Warrior VPN').evaluate().isEmpty;
    i++
  ) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await tester.pump(const Duration(milliseconds: 100));
  }
  expect(find.byType(WireGuardScreen), findsOneWidget);
  expect(find.text('Road Warrior VPN'), findsOneWidget);
  await _tick(tester, steps: 3);
}

Future<void> _openDetail(
  WidgetTester tester,
  GlobalKey<NavigatorState> nav, {
  bool fromList = false,
}) async {
  if (!fromList) await _openList(tester, nav);
  await tester.tap(find.text('Road Warrior VPN').first);
  await _until(
    tester,
    () => find.byType(WireGuardTunnelScreen).evaluate().isNotEmpty,
  );
  await _tick(tester, steps: 3);
}

Future<void> _dragSheetUp(WidgetTester tester) async {
  final size = tester.view.physicalSize / tester.view.devicePixelRatio;
  await tester.dragFrom(
    Offset(size.width / 2, size.height * 0.85),
    const Offset(0, -600),
  );
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 200));
}

Future<void> _scrollTo2(WidgetTester tester, Finder finder) async {
  final target = finder.last;
  await tester.ensureVisible(target);
  await tester.pump();
  final height = tester.view.physicalSize.height / tester.view.devicePixelRatio;
  for (var i = 0; i < 8; i++) {
    final r = tester.getRect(target);
    if (r.bottom <= height - 4 && r.top >= 4) break;
    await _dragSheetUp(tester);
    await tester.ensureVisible(target);
    await tester.pump();
  }
  await tester.pump();
}

Future<void> _tapLoaded(WidgetTester tester, Finder finder) async {
  if (finder.evaluate().isEmpty) return;
  final target = finder.last;
  await tester.ensureVisible(target);
  await tester.pump();
  if (finder.evaluate().isEmpty) return;
  final height = tester.view.physicalSize.height / tester.view.devicePixelRatio;
  final r = tester.getRect(finder.last);
  if (r.bottom > height - 2 || r.top < 2) {
    // Sheet action row sits outside the test viewport on tall sheets; invoke
    // the enabled confirm action directly if this is an AdaptiveButton.
    final w = tester.widget(finder.last);
    if (w is AdaptiveButton && w.onPressed != null) {
      w.onPressed!();
      await tester.pump();
      return;
    }
    if (w is CupertinoButton && w.onPressed != null) {
      w.onPressed!();
      await tester.pump();
      return;
    }
  }
  await tester.tap(finder.last);
  await tester.pump();
}

Future<void> _pickZone(WidgetTester tester, String label) async {
  final pickers = tester.widgetList<AdaptiveFormPicker<String>>(
    find.byType(AdaptiveFormPicker<String>),
  );
  final picker = pickers.last;
  final choice = picker.choices.firstWhere(
    (c) =>
        c.label == label ||
        (label == 'wan' && c.label.toLowerCase().contains('wan')) ||
        (label == 'lan' && c.label == 'lan'),
  );
  picker.onChanged!.call(choice.value);
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 100));
}

/// Finds a control that is a tooltip on Android (app-bar actions) and a
/// labelled row on iOS (`AdaptiveFormButtonRow`).
Finder _action(String label) => find.byWidgetPredicate(
  (w) =>
      (w is AdaptiveButton && w.label == label) ||
      (w is AdaptiveFormButtonRow && w.label == label) ||
      (w is LuciAppBarAction && w.tooltip == label) ||
      (w is Tooltip && w.message == label),
);

Future<void> _toggleSwitch(WidgetTester tester, String label) async {
  final f = find.widgetWithText(AdaptiveFormSwitch, label);
  await _until(tester, () => f.evaluate().isNotEmpty);
  final w = tester.widget<AdaptiveFormSwitch>(f.last);
  w.onChanged?.call(!w.value);
  await tester.pump();
}

Future<void> _tapAction(WidgetTester tester, String label) async {
  final f = _action(label);
  await _until(tester, () => f.evaluate().isNotEmpty);
  // Wait for busy state to clear so the control is enabled.
  await _until(tester, () {
    if (f.evaluate().isEmpty) return false;
    final w = tester.widget(f.last);
    if (w is AdaptiveButton) return w.onPressed != null;
    if (w is AdaptiveFormButtonRow) return w.onPressed != null;
    if (w is LuciAppBarAction) return w.onPressed != null;
    return true;
  }, timeoutSeconds: 10);
  final target = f.last;
  await tester.ensureVisible(target);
  await tester.pump();
  final height = tester.view.physicalSize.height / tester.view.devicePixelRatio;
  if (tester.getRect(target).bottom > height - 2) {
    final s = find.ancestor(of: target, matching: find.byType(Scrollable));
    if (s.evaluate().isNotEmpty) {
      final st = tester.state<ScrollableState>(s.last);
      st.position.jumpTo(
        (st.position.pixels + 250).clamp(0, st.position.maxScrollExtent),
      );
      await tester.pump();
      await tester.ensureVisible(target);
      await tester.pump();
    }
  }
  final w = tester.widget(target);
  if (w is AdaptiveFormButtonRow && w.onPressed != null) {
    w.onPressed!();
  } else if (w is LuciAppBarAction && w.onPressed != null) {
    w.onPressed!();
  } else if (w is AdaptiveButton && w.onPressed != null) {
    await tester.tap(target, warnIfMissed: false);
  } else {
    await tester.tap(target, warnIfMissed: false);
  }
  await tester.pump();
}

Future<void> _ensureTap(WidgetTester tester, Finder finder) async {
  final target = finder.last;
  await tester.ensureVisible(target);
  await tester.pump();
  final height = tester.view.physicalSize.height / tester.view.devicePixelRatio;
  if (tester.getRect(target).bottom > height - 2) {
    final s = find.ancestor(of: target, matching: find.byType(Scrollable));
    if (s.evaluate().isNotEmpty) {
      final st = tester.state<ScrollableState>(s.last);
      st.position.jumpTo(
        (st.position.pixels + 250).clamp(0, st.position.maxScrollExtent),
      );
      await tester.pump();
      await tester.ensureVisible(target);
      await tester.pump();
    }
  }
  await tester.tap(target, warnIfMissed: false);
  await tester.pump();
}

Future<void> _confirmSheet(WidgetTester tester, String label) async {
  final sheet = find.byType(AdaptiveFormSheet);
  if (sheet.evaluate().isEmpty) return;
  final adaptive = find.descendant(
    of: sheet,
    matching: find.byWidgetPredicate(
      (w) => w is AdaptiveButton && w.label == label,
    ),
  );
  if (adaptive.evaluate().isNotEmpty) {
    final w = tester.widget<AdaptiveButton>(adaptive.last);
    if (w.onPressed != null) {
      w.onPressed!();
      await tester.pump();
      return;
    }
  }
  final cupertino = find.descendant(
    of: sheet,
    matching: find.byWidgetPredicate(
      (w) =>
          w is CupertinoButton &&
          w.onPressed != null &&
          w.child is Text &&
          (w.child as Text).data == label,
    ),
  );
  if (cupertino.evaluate().isNotEmpty) {
    tester.widget<CupertinoButton>(cupertino.last).onPressed!();
    await tester.pump();
    return;
  }
  final anyCupertino = find.descendant(
    of: sheet,
    matching: find.byWidgetPredicate(
      (w) => w is CupertinoButton && w.onPressed != null,
    ),
  );
  if (anyCupertino.evaluate().isNotEmpty) {
    tester.widget<CupertinoButton>(anyCupertino.last).onPressed!();
    await tester.pump();
    return;
  }
  await _ensureTap(tester, find.text(label));
}

Future<void> _reveal(WidgetTester tester) async {
  final reveal = find.byKey(const ValueKey('wireguard-reveal-config'));
  await tester.ensureVisible(reveal);
  await tester.pump();
  await tester.tap(reveal);
  await _tick(tester, steps: 3);
  final confirm = find.text('Reveal');
  await _until(tester, () => confirm.evaluate().isNotEmpty);
  await tester.tap(confirm.last);
  await _tick(tester, steps: 3);
}

Future<void> _settle(WidgetTester tester) async {
  await _tick(tester, steps: 8);
  await tester.pump(const Duration(seconds: 6));
  await _tick(tester, steps: 2);
}

void main() {
  tearDown(() async {
    PlatformUiCapabilities.resetDebugOverrides();
    // rootBundle caches loaded fixture Futures across widget tests; those
    // Futures belong to the previous test's fake-async zone and never settle
    // in the next test. Clear the cache so every test reloads the fixtures.
    rootBundle.clear();
  });

  testWidgets(
    'stock MockApiService derives a valid live server key, so addClient '
    'succeeds end to end',
    (tester) async {
      // Use the real MockApiService with no subclass patch: the fixture keys
      // are valid deterministic test-only WireGuard keys and live status
      // derives the server public key from the configured private key.
      final h = await _pumpReviewer(tester, apiOverride: MockApiService());
      await _openDetail(tester, h.nav);
      await _tapAction(tester, 'Add client');
      await _until(tester, () => _field('Client name').evaluate().isNotEmpty);
      await _enterText(tester, 'Client name', 'Tablet');
      await tester.pump();
      await _tapLoaded(
        tester,
        find.descendant(
          of: find.byType(AdaptiveFormSheet),
          matching: _button('Add client'),
        ),
      );
      // Wait for confirmed apply + activation + config screen.
      for (
        var i = 0;
        i < 60 && find.byType(WireGuardClientConfigScreen).evaluate().isEmpty;
        i++
      ) {
        await _tick(tester, steps: 2);
      }
      await _until(
        tester,
        () => find.byType(WireGuardClientConfigScreen).evaluate().isNotEmpty,
      );
      expect(find.byType(WireGuardClientConfigScreen), findsOneWidget);
      final net = (await tester.runAsync(() => _uci(h.api, 'network')))!;
      final stored = net.values.where(
        (v) => v is Map && v['description'] == 'Tablet',
      );
      expect(stored, hasLength(1));
      expect(
        find.textContaining('server public key is not available'),
        findsNothing,
      );
      await _settle(tester);
    },
  );

  for (final platform in [TargetPlatform.android, TargetPlatform.iOS]) {
    final label = platform == TargetPlatform.android ? 'Android' : 'iOS';

    testWidgets('$label: reviewer hub -> list -> detail shows mock wg0 live', (
      tester,
    ) async {
      final h = await _pumpReviewer(tester, platform: platform);
      expect(find.text('WireGuard VPN'), findsOneWidget);
      await _openList(tester, h.nav);
      expect(find.byType(WireGuardScreen), findsOneWidget);
      expect(find.text('Road Warrior VPN'), findsOneWidget);
      expect(find.textContaining('10.10.0.1/24'), findsWidgets);
      expect(find.textContaining('51820'), findsWidgets);
      await _openDetail(tester, h.nav, fromList: true);
      expect(find.byType(WireGuardTunnelScreen), findsOneWidget);
      expect(find.text('192.168.1.150:51821'), findsWidgets);
      expect(
        find.textContaining(MockApiService.mockClient1PublicKey),
        findsWidgets,
      );
      expect(find.text('Connected'), findsWidgets);
      await _settle(tester);
    });

    testWidgets(
      '$label: edit tunnel listen port/description/MTU -> UCI + live',
      (tester) async {
        final h = await _pumpReviewer(tester, platform: platform);
        await _openDetail(tester, h.nav);
        await _tapAction(tester, 'Edit tunnel');
        await _until(tester, () => _field('Description').evaluate().isNotEmpty);
        await _enterText(tester, 'Description', 'Home VPN');
        await _enterText(tester, 'Listen port', '51821');
        await _enterText(tester, 'MTU', '1380');
        await tester.pump();
        final saveSheet = find.byType(AdaptiveFormSheet);
        if (saveSheet.evaluate().isNotEmpty) {
          await _confirmSheet(tester, 'Save');
        }
        await _until(tester, () => _field('Description').evaluate().isEmpty);
        await _tick(tester, steps: 4);
        // Wait for the confirmed apply to land in the mock UCI; iOS detail may
        // show the saved port in a form row that is below the fold.
        await _until(
          tester,
          () =>
              find.textContaining('51821').evaluate().isNotEmpty ||
              _field('Description').evaluate().isEmpty,
          timeoutSeconds: 20,
        );
        await _settle(tester);
        await _tick(tester, steps: 10);
        final net = (await tester.runAsync(() => _uci(h.api, 'network')))!;
        expect(net['wg0']['description'], 'Home VPN');
        expect(net['wg0']['listen_port'], '51821');
        expect(net['wg0']['mtu'], '1380');
        final live = (await tester.runAsync(
          () => h.api.fetchWireGuardInstances(
            ipAddress: _session.ipAddress,
            sysauth: _session.sysauth,
            useHttps: _session.useHttps,
          ),
        ))!;
        // Live status reads the confirmed UCI state; poll briefly since the
        // activation fallback's ifup runs in series with confirmation.
        var livePort = live['wg0']?.listenPort;
        for (var i = 0; i < 20 && livePort != 51821; i++) {
          await _tick(tester, steps: 4);
          final again = (await tester.runAsync(
            () => h.api.fetchWireGuardInstances(
              ipAddress: _session.ipAddress,
              sysauth: _session.sysauth,
              useHttps: _session.useHttps,
            ),
          ))!;
          livePort = again['wg0']?.listenPort;
        }
        expect(livePort, 51821);
        if (platform == TargetPlatform.android) {
          expect(find.textContaining('51821'), findsWidgets);
          expect(find.textContaining('1380'), findsWidgets);
        }
        // The refreshed overview (and a fresh list) carries the new description.
        final refreshed = h.container.read(wireGuardOverviewProvider).value;
        expect(refreshed?.byName('wg0')?.description, 'Home VPN');
        await _settle(tester);
      },
    );

    testWidgets('$label: add client wizard -> config/QR reveal, decode, copy, '
        'privacy cover, dispose', (tester) async {
      final h = await _pumpReviewer(tester, platform: platform);
      await _openDetail(tester, h.nav);
      await _tapAction(tester, 'Add client');
      await _until(tester, () => _field('Client name').evaluate().isNotEmpty);

      expect(_fieldValue(tester, 'Tunnel address'), '10.10.0.5/32');
      expect(find.text('Keep private key on router'), findsOneWidget);

      await _enterText(tester, 'Client name', 'Tablet');
      await tester.pump();
      const psk = 'PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPA=';
      await _scrollTo2(
        tester,
        find.widgetWithText(AdaptiveFormSwitch, 'Full tunnel'),
      );
      await _toggleSwitch(tester, 'Full tunnel');
      await _until(tester, () => _field('Allowed IPs').evaluate().isNotEmpty);
      await _scrollTo2(tester, _field('Allowed IPs'));
      await _enterText(tester, 'Allowed IPs', '10.10.0.0/24');
      await _scrollTo2(tester, _field('Client keepalive'));
      await _enterText(tester, 'Client keepalive', '15');
      await _scrollTo2(tester, _field('Preshared key'));
      await _enterText(tester, 'Preshared key', psk);
      await _scrollTo2(tester, _field('Endpoint'));
      await _enterText(tester, 'Endpoint', 'vpn.example.org');
      await tester.pump();
      await _confirmSheet(tester, 'Add client');
      // Wait for confirmed apply + activation + config screen.
      for (
        var i = 0;
        i < 60 && find.byType(WireGuardClientConfigScreen).evaluate().isEmpty;
        i++
      ) {
        await _tick(tester, steps: 2);
      }
      await _until(
        tester,
        () => find.byType(WireGuardClientConfigScreen).evaluate().isNotEmpty,
      );
      // Wait for the config screen's load (key export / hints) to finish.
      await _until(
        tester,
        () => find
            .textContaining('Client added and active')
            .evaluate()
            .isNotEmpty,
      );

      expect(find.textContaining('Client added and active'), findsOneWidget);
      expect(find.byType(WireGuardQrCode), findsNothing);
      final net = (await tester.runAsync(() => _uci(h.api, 'network')))!;
      final storedPeer = net.entries.firstWhere(
        (e) =>
            e.value is Map &&
            e.value['description'] == 'Tablet' &&
            e.value['.type'] == 'wireguard_wg0',
      );
      final storedPrivate = storedPeer.value['private_key'] as String?;
      expect(storedPrivate, isNotNull);
      expect(find.textContaining(storedPrivate!), findsNothing);
      expect(storedPeer.value['preshared_key'], psk);
      // Server-side peers store the client's host CIDR; the split
      // AllowedIPs are a client-config setting, not the server peer option.
      expect(storedPeer.value['allowed_ips'], ['10.10.0.5/32']);

      await _until(
        tester,
        () => find
            .byKey(const ValueKey('wireguard-reveal-config'))
            .evaluate()
            .isNotEmpty,
      );
      await _reveal(tester);
      expect(find.byType(WireGuardQrCode), findsOneWidget);
      final config = _configText(tester);
      expect(config, contains('[Interface]'));
      expect(config, contains('PrivateKey = $storedPrivate'));
      expect(config, contains('Address = 10.10.0.5/32'));
      expect(config, contains('AllowedIPs = 10.10.0.0/24'));
      expect(config, contains('DNS = '));
      expect(config, contains('Endpoint = vpn.example.org:51820'));
      expect(config, contains('PresharedKey = $psk'));
      expect(config, contains('PersistentKeepalive = 15'));
      expect(config, contains('PublicKey = '));
      expect(
        config
            .split('\n')
            .firstWhere((l) => l.startsWith('PublicKey = '))
            .split(' = ')
            .last,
        // The client config's [Peer] PublicKey is the SERVER's key (derived
        // from the fixture server private key), never the client peer's own
        // public key.
        MockApiService.mockServerPublicKey,
      );
      expect(config, isNot(contains('ListenPort')));
      // QR payload == config, valid matrix.
      expect(
        tester.widget<WireGuardQrCode>(find.byType(WireGuardQrCode)).data,
        config,
      );
      expect(
        QrImage(QrCode(payload: QrPayload.fromString(config))).moduleCount,
        greaterThan(10),
      );

      // Copy config requires confirmation.
      final copy = find.byKey(const ValueKey('wireguard-copy-config'));
      await tester.ensureVisible(copy);
      await tester.pump();
      await tester.tap(copy);
      await _tick(tester, steps: 6);
      expect(find.text('Copy configuration?'), findsOneWidget);
      final materialCopy = find.widgetWithText(FilledButton, 'Copy');
      final cupertinoCopy = find.byWidgetPredicate(
        (w) =>
            w is CupertinoDialogAction &&
            w.child is Text &&
            (w.child as Text).data == 'Copy',
      );
      await _until(
        tester,
        () =>
            materialCopy.evaluate().isNotEmpty ||
            cupertinoCopy.evaluate().isNotEmpty,
      );
      if (materialCopy.evaluate().isNotEmpty) {
        await tester.tap(materialCopy.last);
      } else {
        final action = tester.widget<CupertinoDialogAction>(cupertinoCopy.last);
        action.onPressed?.call();
      }
      for (
        var i = 0;
        i < 10 && find.text('Copy configuration?').evaluate().isNotEmpty;
        i++
      ) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      expect(find.text('Copy configuration?'), findsNothing);

      // Editable export fields regenerate without touching UCI.
      await tester.ensureVisible(_field('Endpoint'));
      await _enterText(tester, 'Endpoint', 'vpn2.example.org:51821');
      await _tick(tester, steps: 4);
      final edited = _configText(tester);
      expect(edited, contains('Endpoint = vpn2.example.org:51821'));
      expect(edited, isNot(contains('vpn.example.org:51820')));
      final netAfterEdit = (await tester.runAsync(
        () => _uci(h.api, 'network'),
      ))!;
      expect(netAfterEdit[storedPeer.key]['private_key'], storedPrivate);

      // Lifecycle privacy cover (valid transition chain in Flutter 3.47).
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      await tester.pump();
      expect(
        find.byKey(const ValueKey('wireguard-privacy-cover')),
        findsOneWidget,
      );
      expect(find.byType(WireGuardQrCode), findsNothing);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await _tick(tester, steps: 2);
      expect(find.byType(WireGuardQrCode), findsNothing);
      expect(find.text('Reveal config / QR'), findsOneWidget);

      // Dispose clears in-memory state: popping and reopening starts hidden.
      Navigator.of(tester.element(find.byType(WireGuardClientConfigScreen)))
          .pop();
      await _until(
        tester,
        () => find.byType(WireGuardTunnelScreen).evaluate().isNotEmpty,
      );
      await _ensureTap(
        tester,
        find.text(
          platform == TargetPlatform.android
              ? 'Config / QR'
              : 'Show config / QR code',
        ),
      );
      await _until(
        tester,
        () => find.byType(WireGuardClientConfigScreen).evaluate().isNotEmpty,
      );
      expect(find.byType(WireGuardQrCode), findsNothing);
      expect(find.textContaining(storedPrivate), findsNothing);
      await _settle(tester);
    });

    testWidgets('$label: keep-private-key OFF one-time config + revisit', (
      tester,
    ) async {
      final h = await _pumpReviewer(tester, platform: platform);
      await _openDetail(tester, h.nav);
      await _tapAction(tester, 'Add client');
      await _until(tester, () => _field('Client name').evaluate().isNotEmpty);
      await _enterText(tester, 'Client name', 'OneTime');
      final keep = find.widgetWithText(
        AdaptiveFormSwitch,
        'Keep private key on router',
      );
      await tester.ensureVisible(keep);
      tester.widget<AdaptiveFormSwitch>(keep).onChanged!(false);
      await tester.pump();
      await _confirmSheet(tester, 'Add client');
      // Wait for confirmed apply + activation + config screen.
      for (
        var i = 0;
        i < 60 && find.byType(WireGuardClientConfigScreen).evaluate().isEmpty;
        i++
      ) {
        await _tick(tester, steps: 2);
      }
      await _until(
        tester,
        () => find.byType(WireGuardClientConfigScreen).evaluate().isNotEmpty,
      );
      await _until(
        tester,
        () =>
            find.textContaining('not kept on the router').evaluate().isNotEmpty,
      );

      final net = (await tester.runAsync(() => _uci(h.api, 'network')))!;
      final peer = net.entries.firstWhere(
        (e) =>
            e.value is Map &&
            e.value['description'] == 'OneTime' &&
            e.value['.type'] == 'wireguard_wg0',
      );
      expect(peer.value['private_key'], isNull);

      await _reveal(tester);
      expect(find.byType(WireGuardQrCode), findsOneWidget);
      expect(_configText(tester), contains('PrivateKey = '));
      Navigator.of(tester.element(find.byType(WireGuardClientConfigScreen)))
          .pop();
      await _until(
        tester,
        () =>
            find.byType(WireGuardTunnelScreen).evaluate().isNotEmpty &&
            find.byType(WireGuardClientConfigScreen).evaluate().isEmpty,
      );
      final setupAgain = find.text(
        platform == TargetPlatform.android
            ? 'Set up config'
            : 'Set up config / QR code',
      );
      // The newly added peer card is at the bottom of the list; scroll it in.
      await tester.scrollUntilVisible(
        setupAgain.last,
        300,
        scrollable: find.byType(Scrollable).first,
      );
      await tester.pump();
      final setupButton = find.ancestor(
        of: setupAgain.last,
        matching: find.byWidgetPredicate(
          (w) => w is AdaptiveButton || w is AdaptiveFormButtonRow,
        ),
      );
      if (setupButton.evaluate().isNotEmpty) {
        final w = tester.widget(setupButton.last);
        if (w is AdaptiveButton && w.onPressed != null) w.onPressed!();
        if (w is AdaptiveFormButtonRow && w.onPressed != null) w.onPressed!();
        await tester.pump();
      }
      await _until(
        tester,
        () => find.byType(WireGuardClientConfigScreen).evaluate().isNotEmpty,
      );
      expect(find.text('Private key not stored'), findsWidgets);
      expect(find.text('Enter key'), findsWidgets);
      expect(find.text('Replace keys'), findsWidgets);
      expect(find.text('Back'), findsWidgets);
      expect(find.byType(WireGuardQrCode), findsNothing);
      await _settle(tester);
    });

    testWidgets('$label: existing peer stored key vs missing key + replace', (
      tester,
    ) async {
      final h = await _pumpReviewer(tester, platform: platform);
      await _openDetail(tester, h.nav);
      expect(
        find.text(
          platform == TargetPlatform.android
              ? 'Config / QR'
              : 'Show config / QR code',
        ),
        findsOneWidget,
      );
      // Android's ListView is lazy, so only the visible peers' buttons are
      // built; scroll through the list to find at least one Set up config.
      final setupLabel = find.text(
        platform == TargetPlatform.android
            ? 'Set up config'
            : 'Set up config / QR code',
      );
      await tester.scrollUntilVisible(
        setupLabel.first,
        300,
        scrollable: find.byType(Scrollable).first,
      );
      expect(setupLabel, findsWidgets);
      await tester.ensureVisible(setupLabel.first);
      await tester.pump();
      await tester.tap(setupLabel.first);
      await _until(
        tester,
        () => find.byType(WireGuardClientConfigScreen).evaluate().isNotEmpty,
      );
      expect(find.text('Private key not stored'), findsOneWidget);
      expect(find.text('Enter key'), findsOneWidget);
      expect(find.text('Replace keys'), findsOneWidget);

      // Replace keys from the missing-key state: confirm the prompt. The
      // fixture peer's UCI public key is a valid WireGuard key, so the planner
      // accepts the regenerated pair and stores both halves.
      final beforeNet = (await tester.runAsync(() => _uci(h.api, 'network')))!;
      final peerBefore = beforeNet.values.firstWhere(
        (v) =>
            v is Map &&
            v['.type'] == 'wireguard_wg0' &&
            v['public_key'] != null &&
            v['private_key'] == null,
      ) as Map;
      final beforePublic = peerBefore['public_key'] as String;
      // Trigger the missing-key view's Replace keys action directly so the
      // test does not depend on the button being inside the viewport.
      final replaceButton = find.byKey(
        const ValueKey('wireguard-replace-keys'),
      );
      await _until(tester, () => replaceButton.evaluate().isNotEmpty);
      final replaceWidget = tester.widget(replaceButton);
      if (replaceWidget is AdaptiveButton && replaceWidget.onPressed != null) {
        replaceWidget.onPressed!();
      } else {
        await tester.ensureVisible(replaceButton);
        await tester.pump();
        await tester.tap(replaceButton);
      }
      await _tick(tester, steps: 6);
      // Confirm the destructive prompt (Cupertino alert on iOS < 26, Material
      // dialog on Android).
      final confirm = find.text('Replace keys');
      await _until(tester, () => confirm.evaluate().length >= 2);
      final cupertinoAction = find.byWidgetPredicate(
        (w) =>
            w is CupertinoDialogAction &&
            w.onPressed != null &&
            w.child is Text &&
            (w.child as Text).data == 'Replace keys',
      );
      if (cupertinoAction.evaluate().isNotEmpty) {
        tester.widget<CupertinoDialogAction>(cupertinoAction.last).onPressed!();
      } else {
        final dialog = find.byType(AlertDialog);
        final inDialog = find.descendant(
          of: dialog,
          matching: find.text('Replace keys'),
        );
        await _until(tester, () => inDialog.evaluate().isNotEmpty);
        await tester.tap(inDialog.last);
      }
      await tester.pump();
      await _tick(tester, steps: 30);
      final netAfter = (await tester.runAsync(() => _uci(h.api, 'network')))!;
      final peerAfter = netAfter.values.where(
        (v) => v is Map && v['.type'] == 'wireguard_wg0',
      );
      final replaced = peerAfter.where(
        (v) => (v as Map)['private_key'] != null,
      );
      expect(replaced, isNotEmpty);
      expect(
        replaced.where((v) => (v as Map)['public_key'] != beforePublic),
        isNotEmpty,
        reason: 'replace keys should rotate the peer key pair',
      );
      await _settle(tester);
    });

    testWidgets('$label: remove peer, disable/enable, delete tunnel cascade', (
      tester,
    ) async {
      final h = await _pumpReviewer(tester, platform: platform);
      await _openDetail(tester, h.nav);

      await _tapAction(tester, 'Disable tunnel');
      await _untilText(tester, 'Enable tunnel');
      await _tick(tester, steps: 8);
      var net = (await tester.runAsync(() => _uci(h.api, 'network')))!;
      expect(net['wg0']['disabled'], '1');
      await _tapAction(tester, 'Enable tunnel');
      await _tick(tester, steps: 12);
      await _untilText(tester, 'Disable tunnel');
      net = (await tester.runAsync(() => _uci(h.api, 'network')))!;
      expect(net['wg0']['disabled']?.toString() != '1', isTrue);

      await _tapAction(tester, 'Edit');
      await _until(
        tester,
        () => find.byType(AdaptiveFormSheet).evaluate().isNotEmpty,
      );
      // The tall peer sheet's destructive row can sit outside the test
      // viewport; invoke its enabled callback directly.
      final removeRow = find.byWidgetPredicate(
        (w) =>
            (w is AdaptiveFormButtonRow && w.label == 'Remove peer') ||
            (w is AdaptiveButton && w.label == 'Remove peer'),
      );
      await _until(tester, () => removeRow.evaluate().isNotEmpty);
      final removeWidget = tester.widget(removeRow.last);
      if (removeWidget is AdaptiveFormButtonRow) {
        removeWidget.onPressed!();
      } else if (removeWidget is AdaptiveButton) {
        removeWidget.onPressed!();
      }
      await _tick(tester, steps: 6);
      await _until(
        tester,
        () => find.text('Remove peer?').evaluate().isNotEmpty,
      );
      final dialogRemove = find.text('Remove peer');
      await tester.tap(dialogRemove.last, warnIfMissed: false);
      for (
        var i = 0;
        i < 10 && find.text('Remove peer?').evaluate().isNotEmpty;
        i++
      ) {
        await tester.pump(const Duration(milliseconds: 100));
      }

      await _until(tester, () => find.text('Edit').evaluate().length == 2);
      net = (await tester.runAsync(() => _uci(h.api, 'network')))!;
      expect(
        net.values
            .where((v) => v is Map && v['.type'] == 'wireguard_wg0')
            .length,
        2,
      );

      await _tapAction(tester, 'Delete tunnel');
      await _tick(tester, steps: 2);
      await tester.tap(find.text('Delete').last);
      await _until(
        tester,
        () =>
            find.byType(WireGuardScreen).evaluate().isNotEmpty &&
            find.byType(WireGuardTunnelScreen).evaluate().isEmpty,
      );
      net = (await tester.runAsync(() => _uci(h.api, 'network')))!;
      expect(net.containsKey('wg0'), isFalse);
      expect(
        net.values.where((v) => v is Map && v['.type'] == 'wireguard_wg0'),
        isEmpty,
      );
      await _settle(tester);
    });

    testWidgets('$label: create tunnel owned zone preserves existing zones', (
      tester,
    ) async {
      final h = await _pumpReviewer(tester, platform: platform);
      await _openList(tester, h.nav);
      await _tapAction(tester, 'Add tunnel');
      await _until(
        tester,
        () => _field('Interface name').evaluate().isNotEmpty,
      );
      expect(_fieldValue(tester, 'Interface name'), 'wg1');
      await _confirmSheet(tester, 'Create tunnel');
      await _until(
        tester,
        () => find.byType(WireGuardTunnelScreen).evaluate().isNotEmpty,
      );
      expect(find.text('Tunnel created and active'), findsOneWidget);
      final net = (await tester.runAsync(() => _uci(h.api, 'network')))!;
      expect(net.containsKey('wg1'), isTrue);
      final fw = (await tester.runAsync(() => _uci(h.api, 'firewall')))!;
      expect(fw.containsKey('luci_mobile_wg_wg1'), isTrue);
      final zone = fw['luci_mobile_wg_wg1'];
      expect(zone['name'], contains('wg1'));
      expect(zone['network'], contains('wg1'));
      expect(zone['.type'], 'zone');
      expect(fw.containsKey('cfg02dc81'), isTrue);
      expect(fw['cfg02dc81']['network'], isNot(contains('wg1')));
      await _settle(tester);
    });

    testWidgets('$label: create tunnel existing zone confirmation + WAN and '
        'none warnings', (tester) async {
      final h = await _pumpReviewer(tester, platform: platform);
      await _openList(tester, h.nav);

      // None zone warns and creates without firewall changes.
      await _tapAction(tester, 'Add tunnel');
      await _until(
        tester,
        () => _field('Interface name').evaluate().isNotEmpty,
      );
      await _pickZone(tester, 'No firewall zone');
      expect(find.textContaining('No firewall zone'), findsWidgets);
      await _confirmSheet(tester, 'Create tunnel');
      await _until(
        tester,
        () => find.byType(WireGuardTunnelScreen).evaluate().isNotEmpty,
      );
      final fw = (await tester.runAsync(() => _uci(h.api, 'firewall')))!;
      expect(fw.keys.where((k) => k.contains('luci_mobile_wg')), isEmpty);
      Navigator.of(tester.element(find.byType(WireGuardTunnelScreen))).pop();
      await _until(
        tester,
        () => find.byType(WireGuardScreen).evaluate().isNotEmpty,
      );
      await _tick(tester, steps: 3);

      // WAN zone: internet-exposure warning + confirmation.
      await _tapAction(tester, 'Add tunnel');
      await _until(
        tester,
        () => _field('Interface name').evaluate().isNotEmpty,
      );
      await _pickZone(tester, 'wan');
      expect(find.textContaining('WAN'), findsWidgets);
      await _confirmSheet(tester, 'Create tunnel');
      await _until(
        tester,
        () => find.text('Add to WAN zone anyway').evaluate().isNotEmpty,
      );
      await tester.tap(find.text('Add to WAN zone anyway').last);
      await _until(
        tester,
        () => find.byType(WireGuardTunnelScreen).evaluate().isNotEmpty,
      );
      Navigator.of(tester.element(find.byType(WireGuardTunnelScreen))).pop();
      await _until(
        tester,
        () => find.byType(WireGuardScreen).evaluate().isNotEmpty,
      );
      await _tick(tester, steps: 3);

      // Existing non-WAN zone (lan) requires destructive confirmation.
      await _tapAction(tester, 'Add tunnel');
      await _until(
        tester,
        () => _field('Interface name').evaluate().isNotEmpty,
      );
      await _pickZone(tester, 'lan');
      await _confirmSheet(tester, 'Create tunnel');
      await _until(
        tester,
        () => find.text('Add to zone').evaluate().isNotEmpty,
      );
      await tester.tap(find.text('Add to zone').last);
      await _until(
        tester,
        () => find.byType(WireGuardTunnelScreen).evaluate().isNotEmpty,
      );
      final net = (await tester.runAsync(() => _uci(h.api, 'network')))!;
      final created = net.keys
          .where((k) => k.startsWith('wg') && k != 'wg0')
          .last;
      final fw2 = (await tester.runAsync(() => _uci(h.api, 'firewall')))!;
      expect(fw2['cfg02dc81']['network'], contains(created));
      expect(fw2['cfg02dc81']['network'], contains('lan'));
      await _settle(tester);
    });

    testWidgets('$label: read-only login gates writes but allows config', (
      tester,
    ) async {
      final h = await _pumpReviewer(
        tester,
        platform: platform,
        capabilities: _caps(
          acl: const {
            'uci': {'get'},
            'luci.wireguard': {'*'},
          },
        ),
      );
      await _openDetail(tester, h.nav);
      expect(find.text('Add client'), findsNothing);
      expect(find.byTooltip('Add client'), findsNothing);
      expect(find.byTooltip('Edit tunnel'), findsNothing);
      expect(find.byTooltip('Delete tunnel'), findsNothing);
      expect(find.textContaining('Read-only'), findsWidgets);
      expect(
        find.text(
          platform == TargetPlatform.android
              ? 'Config / QR'
              : 'Show config / QR code',
        ),
        findsWidgets,
      );
      await _settle(tester);
    });

    testWidgets('$label: missing package reviewer scenario -> install -> '
        'refresh', (tester) async {
      final h = await _pumpReviewer(
        tester,
        platform: platform,
        scenario: MockScenario.wireGuardModuleMissing,
        capabilities: _caps(wg: WireGuardModuleState.missing),
      );
      expect(find.byType(PackageInstallAction), findsWidgets);
      h.nav.currentState!.push(
        MaterialPageRoute<void>(builder: (_) => const WireGuardScreen()),
      );
      await _untilText(tester, 'WireGuard unavailable');
      expect(find.byType(PackageInstallAction), findsWidgets);
      await _tapLoaded(tester, _button('Install'));
      await _tick(tester, steps: 6);
      // Confirm the install dialog's primary action (Material or Cupertino).
      final installConfirm = find.text('Install');
      await _tick(tester, steps: 6);
      if (installConfirm.evaluate().isNotEmpty) {
        await tester.tap(installConfirm.last, warnIfMissed: false);
      }
      await _tick(tester, steps: 30);

      final live = (await tester.runAsync(
        () => h.api.fetchWireGuardInstances(
          ipAddress: _session.ipAddress,
          sysauth: _session.sysauth,
          useHttps: _session.useHttps,
        ),
      ))!;
      expect(live.containsKey('wg0'), isTrue);
      await _settle(tester);
    });

    testWidgets('$label: package install ACL denied -> manual hint', (
      tester,
    ) async {
      final h = await _pumpReviewer(
        tester,
        platform: platform,
        scenario: MockScenario.wireGuardModuleMissing,
        capabilities: _caps(
          wg: WireGuardModuleState.missing,
          acl: const {
            'uci': {'*'},
            'luci.wireguard': {'*'},
          },
        ),
      );
      h.nav.currentState!.push(
        MaterialPageRoute<void>(builder: (_) => const WireGuardScreen()),
      );
      await _untilText(tester, 'WireGuard unavailable');
      await _tapLoaded(tester, _button('Install'));
      await _tick(tester, steps: 4);
      expect(
        find.textContaining('/usr/libexec/package-manager-call install'),
        findsWidgets,
      );
      await _settle(tester);
    });

    testWidgets('$label: large text scale (2.0) renders WireGuard screens', (
      tester,
    ) async {
      final h = await _pumpReviewer(tester, platform: platform, textScale: 2.0);
      await _openDetail(tester, h.nav);
      expect(tester.takeException(), isNull);
      await _tapAction(tester, 'Add client');
      await _until(tester, () => _field('Client name').evaluate().isNotEmpty);
      expect(tester.takeException(), isNull);
      await _settle(tester);
    });
  }
}
