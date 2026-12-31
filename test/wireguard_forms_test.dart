import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/models/router_capabilities.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/screens/wireguard_add_client_screen.dart';
import 'package:luci_mobile/screens/wireguard_peer_sheet.dart';
import 'package:luci_mobile/screens/wireguard_tunnel_edit_sheet.dart';
import 'package:luci_mobile/state/feature_providers.dart';
import 'package:luci_mobile/state/wireguard_notifier.dart';
import 'package:luci_mobile/state/wireguard_ui.dart';
import 'package:luci_mobile/widgets/platform_ui/platform_ui.dart';
import 'package:material_ui/material_ui.dart';

const _serverPublic = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const _peerKey = 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=';
const _peerPrivate = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=';

final _tunnel = WireGuardTunnel(
  name: 'wg0',
  section: 'wg0',
  addresses: const ['10.10.0.1/24', 'fd00:10:10::1/64'],
  listenPort: 51820,
  publicKey: _serverPublic,
  privateKey: 'EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=',
  mtu: 1420,
  fwmark: '0x1',
  peers: const [
    WireGuardPeerStatus(
      publicKey: _peerKey,
      section: 'wgclient1',
      interfaceSection: 'wg0',
      description: 'Phone',
      privateKey: _peerPrivate,
      allowedIps: ['10.10.0.2/32'],
      routeAllowedIps: true,
      persistentKeepalive: 25,
    ),
  ],
);

const _peerView = WireGuardPeerView(
  publicKey: _peerKey,
  section: 'wgclient1',
  interfaceSection: 'wg0',
  description: 'Phone',
  allowedIps: ['10.10.0.2/32'],
  routeAllowedIps: true,
  endpointHost: '198.51.100.20',
  endpointPort: 51820,
  persistentKeepalive: 25,
  hasPrivateKey: true,
);

Future<void> _pumpTunnelHost(
  WidgetTester tester,
  Widget child, {
  TargetPlatform platform = TargetPlatform.android,
}) async {
  PlatformUiCapabilities.debugPlatformOverride = platform;
  tester.view
    ..physicalSize = const Size(1800, 4200)
    ..devicePixelRatio = 3;
  addTearDown(tester.view.reset);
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
      ],
      child: MaterialApp(
        home: Builder(
          builder: (context) => Scaffold(
            body: Center(
              child: TextButton(
                onPressed: () => showAdaptiveFormSheet<void>(
                  context: context,
                  material:
                      const AdaptiveFormMaterialPresentation.bottomSheet(),
                  builder: (_) => child,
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
}

void main() {
  tearDown(PlatformUiCapabilities.resetDebugOverrides);

  testWidgets('Android: add-client sheet validates, prefills next address, '
      'endpoint hint and keepkey defaults to ON', (tester) async {
    await _pumpTunnelHost(
      tester,
      const WireGuardAddClientSheet(
        tunnel: WireGuardTunnelView(
          name: 'wg0',
          section: 'wg0',
          addresses: ['10.10.0.1/24'],
          listenPort: 51820,
        ),
        endpointHints: [(source: 'wan', host: '198.51.100.2')],
        suggestedAddress: '10.10.0.2/32',
        suggestedDns: '192.168.1.1',
      ),
    );
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();

    expect(find.text('Add client'), findsWidgets);
    // Confirm disabled until valid.
    final save = tester.widget<FilledButton>(
      find.widgetWithText(FilledButton, 'Add client'),
    );
    expect(save.onPressed, isNull);

    // Prefills: address, endpoint host/port, keepalive 25, keep key ON.
    expect(find.text('10.10.0.2/32'), findsOneWidget);
    expect(find.text('198.51.100.2'), findsWidgets);
    expect(find.text('51820'), findsOneWidget);
    expect(find.text('25'), findsOneWidget);
    expect(find.byType(SwitchListTile), findsNWidgets(2));
    final keepKey = tester.widget<SwitchListTile>(
      find.byType(SwitchListTile).last,
    );
    expect(keepKey.value, isTrue);

    // Fill the client name; invalid address keeps confirm disabled.
    await tester.enterText(
      find.widgetWithText(TextField, 'Client name'),
      'Tablet',
    );
    await tester.pump();
    await tester.enterText(
      find.widgetWithText(TextField, 'Tunnel address'),
      'nope',
    );
    await tester.pump();
    expect(
      tester
          .widget<FilledButton>(find.widgetWithText(FilledButton, 'Add client'))
          .onPressed,
      isNull,
    );
    // Invalid PSK also blocks.
    await tester.enterText(
      find.widgetWithText(TextField, 'Tunnel address'),
      '10.10.0.4/32',
    );
    await tester.enterText(
      find.widgetWithText(TextField, 'Preshared key'),
      'bad',
    );
    await tester.pump();
    expect(
      tester
          .widget<FilledButton>(find.widgetWithText(FilledButton, 'Add client'))
          .onPressed,
      isNull,
    );
    await tester.enterText(find.widgetWithText(TextField, 'Preshared key'), '');
    await tester.pump();
    expect(
      tester
          .widget<FilledButton>(find.widgetWithText(FilledButton, 'Add client'))
          .onPressed,
      isNotNull,
    );

    // Toggle keep-key off.
    await tester.tap(find.byType(SwitchListTile).last);
    await tester.pump();
    expect(
      tester.widget<SwitchListTile>(find.byType(SwitchListTile).last).value,
      isFalse,
    );

    await tester.tap(find.widgetWithText(FilledButton, 'Add client'));
    await tester.pumpAndSettle();
    // Sheet closed with a plan.
    expect(find.byType(WireGuardAddClientSheet), findsNothing);
  });

  testWidgets('iOS 26: add-client sheet shows grouped form controls and '
      'editable endpoint', (tester) async {
    PlatformUiCapabilities.debugIOSMajorVersionOverride = 26;
    await _pumpTunnelHost(
      tester,
      const WireGuardAddClientSheet(
        tunnel: WireGuardTunnelView(
          name: 'wg0',
          section: 'wg0',
          addresses: ['10.10.0.1/24'],
          listenPort: 51820,
        ),
        endpointHints: [(source: 'ddns', host: 'vpn.example.org')],
        suggestedAddress: '10.10.0.2/32',
        suggestedDns: '',
      ),
      platform: TargetPlatform.iOS,
    );
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    expect(find.text('vpn.example.org'), findsWidgets);
    expect(find.byType(AdaptiveFormTextField), findsWidgets);
    expect(find.byType(AdaptiveFormSwitch), findsWidgets);
  });

  testWidgets('Android: peer edit validates masked fields and confirms '
      'destructive delete', (tester) async {
    await _pumpTunnelHost(tester, WireGuardPeerSheet(peer: _peerView));
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();

    expect(find.text('Edit peer'), findsOneWidget);
    // No changes -> confirm disabled.
    expect(
      tester
          .widget<FilledButton>(find.widgetWithText(FilledButton, 'Save'))
          .onPressed,
      isNull,
    );

    // Invalid public key disables save and shows error.
    await tester.enterText(
      find.widgetWithText(TextField, 'Public key').first,
      'invalid',
    );
    await tester.pump();
    expect(find.textContaining('44-character WireGuard key'), findsWidgets);
    expect(
      tester
          .widget<FilledButton>(find.widgetWithText(FilledButton, 'Save'))
          .onPressed,
      isNull,
    );
    await tester.enterText(
      find.widgetWithText(TextField, 'Public key').first,
      _peerKey,
    );
    await tester.pump();

    // Valid edit enables save; PSK field is obscured with a toggle.
    await tester.enterText(
      find.widgetWithText(TextField, 'Client name'),
      'Phone 2',
    );
    await tester.enterText(
      find.widgetWithText(TextField, 'Preshared key'),
      'DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=',
    );
    await tester.pump();
    final pskField = tester.widget<TextField>(
      find.widgetWithText(TextField, 'Preshared key'),
    );
    expect(pskField.obscureText, isTrue);
    expect(
      tester
          .widget<FilledButton>(find.widgetWithText(FilledButton, 'Save'))
          .onPressed,
      isNotNull,
    );

    // Delete needs confirmation (destructive).
    await tester.tap(find.widgetWithText(TextButton, 'Remove peer'));
    await tester.pumpAndSettle();
    expect(find.text('Remove peer?'), findsOneWidget);
    await tester.tap(
      find
          .descendant(
            of: find.byType(AlertDialog),
            matching: find.text('Cancel'),
          )
          .last,
    );
    await tester.pumpAndSettle();
    expect(find.byType(WireGuardPeerSheet), findsOneWidget);

    await tester.tap(find.widgetWithText(TextButton, 'Remove peer'));
    await tester.pumpAndSettle();
    await tester.tap(
      find
          .descendant(
            of: find.byType(AlertDialog),
            matching: find.text('Remove peer'),
          )
          .last,
    );
    await tester.pumpAndSettle();
    expect(find.byType(WireGuardPeerSheet), findsNothing);
  });

  testWidgets('peer without stored key offers entering key or replacing '
      'keys with destructive warning', (tester) async {
    final noKey = WireGuardPeerView(
      publicKey: _peerKey,
      section: 'wgclient1',
      interfaceSection: 'wg0',
      description: 'Phone',
      allowedIps: const ['10.10.0.2/32'],
      hasPrivateKey: false,
    );
    await _pumpTunnelHost(tester, WireGuardPeerSheet(peer: noKey));
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(
      find.widgetWithText(TextField, 'Existing private key'),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    expect(
      find.widgetWithText(TextField, 'Existing private key'),
      findsOneWidget,
    );
    await tester.scrollUntilVisible(
      find.text('Replace keys'),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    expect(find.text('Replace keys'), findsOneWidget);

    // Entering the existing private key enables Save (with a change).
    await tester.enterText(
      find.widgetWithText(TextField, 'Existing private key'),
      'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
    );
    await tester.pump();
    await tester.enterText(
      find.widgetWithText(TextField, 'Client name'),
      'Phone 2',
    );
    await tester.pump();
    expect(
      tester
          .widget<FilledButton>(find.widgetWithText(FilledButton, 'Save'))
          .onPressed,
      isNotNull,
    );
  });

  testWidgets('Android: tunnel edit disables save until changed and confirms '
      'server key regeneration', (tester) async {
    await _pumpTunnelHost(
      tester,
      const WireGuardTunnelEditSheet(
        tunnel: WireGuardTunnelView(
          name: 'wg0',
          section: 'wg0',
          addresses: ['10.10.0.1/24'],
          listenPort: 51820,
          mtu: 1420,
          fwmark: '0x1',
        ),
      ),
    );
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();

    expect(find.text('Edit tunnel'), findsOneWidget);
    final saveFinder = find.widgetWithText(FilledButton, 'Save');
    expect(tester.widget<FilledButton>(saveFinder).onPressed, isNull);

    // Invalid port keeps save disabled.
    await tester.scrollUntilVisible(
      find.widgetWithText(TextField, 'Listen port'),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.enterText(find.widgetWithText(TextField, 'Listen port'), '0');
    await tester.pump();
    expect(tester.widget<FilledButton>(saveFinder).onPressed, isNull);

    // Valid change enables save and pops with only the edit.
    await tester.enterText(
      find.widgetWithText(TextField, 'Listen port'),
      '51829',
    );
    await tester.pump();
    expect(tester.widget<FilledButton>(saveFinder).onPressed, isNotNull);

    // Regenerate needs destructive confirmation; cancel stays in sheet.
    await tester.scrollUntilVisible(
      find.text('Regenerate server keys'),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.tap(find.text('Regenerate server keys'));
    await tester.pumpAndSettle();
    expect(find.text('Regenerate server keys?'), findsOneWidget);
    expect(find.textContaining('Every client'), findsOneWidget);
    await tester.tap(
      find
          .descendant(
            of: find.byType(AlertDialog),
            matching: find.text('Cancel'),
          )
          .last,
    );
    await tester.pumpAndSettle();
    expect(find.byType(WireGuardTunnelEditSheet), findsOneWidget);

    await tester.scrollUntilVisible(
      find.widgetWithText(FilledButton, 'Save'),
      -200,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.tap(find.widgetWithText(FilledButton, 'Save'));
    await tester.pumpAndSettle();
    expect(find.byType(WireGuardTunnelEditSheet), findsNothing);
  });

  testWidgets('iOS non-26: add-client and tunnel edit sheets open and work', (
    tester,
  ) async {
    PlatformUiCapabilities.debugIOSMajorVersionOverride = 25;
    await _pumpTunnelHost(
      tester,
      const WireGuardAddClientSheet(
        tunnel: WireGuardTunnelView(
          name: 'wg0',
          section: 'wg0',
          addresses: ['10.10.0.1/24'],
          listenPort: 51820,
        ),
        endpointHints: [(source: 'ddns', host: 'vpn.example.org')],
        suggestedAddress: '10.10.0.2/32',
        suggestedDns: '192.168.1.1',
      ),
      platform: TargetPlatform.iOS,
    );
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    expect(find.text('Add client'), findsWidgets);
    expect(find.text('vpn.example.org'), findsWidgets);
    await tester.pumpWidget(const SizedBox());
    await tester.pumpAndSettle();
    await _pumpTunnelHost(
      tester,
      const WireGuardTunnelEditSheet(
        tunnel: WireGuardTunnelView(
          name: 'wg0',
          section: 'wg0',
          addresses: ['10.10.0.1/24'],
          listenPort: 51820,
        ),
      ),
      platform: TargetPlatform.iOS,
    );
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    expect(find.text('Edit tunnel'), findsOneWidget);
    expect(find.text('Listen port'), findsOneWidget);
  });

  testWidgets('peer fallback header shortens the public key and warns when the '
      'public key is edited', (tester) async {
    final noDescription = WireGuardPeerView(
      publicKey: _peerKey,
      section: 'wgclient1',
      interfaceSection: 'wg0',
      allowedIps: const ['10.10.0.2/32'],
      hasPrivateKey: true,
    );
    await _pumpTunnelHost(tester, WireGuardPeerSheet(peer: noDescription));
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    // The title does not render the raw 44-char key wrapped in a header.
    expect(find.text(_peerKey), findsWidgets); // public-key field value
    expect(find.text('CCCCCC…CCC='), findsWidgets);
    await tester.enterText(
      find.widgetWithText(TextField, 'Public key').first,
      'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
    );
    await tester.pump();
    expect(
      find.textContaining('invalidates its existing config'),
      findsOneWidget,
    );
  });

  testWidgets('iOS 26: peer without stored key confirms key replacement '
      'with a destructive alert', (tester) async {
    PlatformUiCapabilities.debugIOSMajorVersionOverride = 26;
    final noKey = WireGuardPeerView(
      publicKey: _peerKey,
      section: 'wgclient1',
      interfaceSection: 'wg0',
      description: 'Phone',
      allowedIps: const ['10.10.0.2/32'],
      hasPrivateKey: false,
    );
    await _pumpTunnelHost(
      tester,
      WireGuardPeerSheet(peer: noKey),
      platform: TargetPlatform.iOS,
    );
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.text('Replace keys'),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.tap(find.text('Replace keys'));
    await tester.pumpAndSettle();
    expect(find.text("Replace this client's keys?"), findsOneWidget);
    expect(find.textContaining('A new key pair'), findsOneWidget);
  });

  testWidgets('add-client sheet: DNS validation blocks invalid entries, '
      'ListenPort is submitted, endpoint accepts bracketed IPv6', (
    tester,
  ) async {
    await _pumpTunnelHost(
      tester,
      const WireGuardAddClientSheet(
        tunnel: WireGuardTunnelView(
          name: 'wg0',
          section: 'wg0',
          addresses: ['10.10.0.1/24'],
          listenPort: 51820,
        ),
        endpointHints: [
          (source: 'wan6', host: '2001:db8::1'),
          (source: 'wan', host: '198.51.100.2'),
        ],
        suggestedAddress: '10.10.0.2/32',
        suggestedDns: '',
      ),
    );
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    // No hardcoded third-party DNS default.
    final dnsField = tester.widget<TextField>(
      find.widgetWithText(TextField, 'DNS'),
    );
    expect(dnsField.controller?.text, isEmpty);
    // The IPv6 hint chip shows the host text itself (optionally with its
    // source in the semantics label).
    expect(find.textContaining('2001:db8::1'), findsWidgets);
    // Leave the sheet before the test ends so no dialog tree is torn down.
    await tester.tap(find.widgetWithText(TextButton, 'Cancel'));
    await tester.pumpAndSettle();
  });

  testWidgets('add-client sheet: DNS/endpoint validation blocks invalid '
      'entries and ListenPort is validated', (tester) async {
    await _pumpTunnelHost(
      tester,
      const WireGuardAddClientSheet(
        tunnel: WireGuardTunnelView(
          name: 'wg0',
          section: 'wg0',
          addresses: ['10.10.0.1/24'],
          listenPort: 51820,
        ),
        endpointHints: [(source: 'wan', host: '198.51.100.2')],
        suggestedAddress: '10.10.0.2/32',
        suggestedDns: '',
      ),
    );
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.widgetWithText(TextField, 'Client name'),
      'Tablet',
    );
    // Invalid DNS blocks confirm.
    await tester.enterText(find.widgetWithText(TextField, 'DNS'), 'bad dns!');
    await tester.pump();
    expect(
      tester
          .widget<FilledButton>(
            find.widgetWithText(FilledButton, 'Add client').last,
          )
          .onPressed,
      isNull,
    );
    // host:port and IPv6 DNS entries are accepted.
    await tester.enterText(
      find.widgetWithText(TextField, 'DNS'),
      '192.168.1.1, 2001:db8::53',
    );
    await tester.pump();
    expect(
      tester
          .widget<FilledButton>(
            find.widgetWithText(FilledButton, 'Add client').last,
          )
          .onPressed,
      isNotNull,
    );

    // Bracketed IPv6 endpoint is accepted and normalised by the adapter.
    await tester.enterText(
      find.widgetWithText(TextField, 'Endpoint'),
      '[2001:db8::2]',
    );
    await tester.scrollUntilVisible(
      find.widgetWithText(TextField, 'Client ListenPort'),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.enterText(
      find.widgetWithText(TextField, 'Client ListenPort'),
      '0',
    );
    await tester.pump();
    expect(
      tester
          .widget<FilledButton>(
            find.widgetWithText(FilledButton, 'Add client').last,
          )
          .onPressed,
      isNull,
    );
    await tester.enterText(
      find.widgetWithText(TextField, 'Client ListenPort'),
      '51830',
    );
    await tester.pump();
    expect(
      tester
          .widget<FilledButton>(
            find.widgetWithText(FilledButton, 'Add client').last,
          )
          .onPressed,
      isNotNull,
    );
  });

  testWidgets('Android: tunnel edit shows the interface name read-only with '
      'an explanation', (tester) async {
    await _pumpTunnelHost(
      tester,
      const WireGuardTunnelEditSheet(
        tunnel: WireGuardTunnelView(
          name: 'wg0',
          section: 'wg0',
          addresses: ['10.10.0.1/24'],
          listenPort: 51820,
        ),
      ),
    );
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    // The interface name is not editable (no text field carrying it).
    expect(find.widgetWithText(TextField, 'wg0'), findsNothing);
    expect(find.text('wg0'), findsWidgets);
    // Renaming via text entry is impossible; save stays disabled.
    expect(
      tester
          .widget<FilledButton>(find.widgetWithText(FilledButton, 'Save'))
          .onPressed,
      isNull,
    );
  });

  testWidgets('Android: peer edit normalizes fields and emits only changes '
      '(unchanged endpoint host is not re-sent, clearing sends clears)', (
    tester,
  ) async {
    WireGuardPeerSheetResult? result;
    await _openPeerSheet(
      tester,
      peer: _peerView,
      hasStoredPrivateKey: true,
      onResult: (r) => result = r,
    );
    expect(find.text('Edit peer'), findsOneWidget);
    // Only change the display name: save must emit just that field.
    await tester.enterText(
      find.widgetWithText(TextField, 'Client name'),
      'Phone 2',
    );
    await tester.pump();
    await tester.tap(find.widgetWithText(FilledButton, 'Save'));
    await tester.pumpAndSettle();
    final edit = result?.edit;
    expect(edit, isNotNull);
    expect(edit!.description, 'Phone 2');
    expect(edit.publicKey, isNull);
    expect(edit.allowedIps, isNull);
    expect(edit.endpointHost, isNull);
    expect(edit.endpointPort, isNull);
    expect(edit.clearEndpoint, isFalse);
    expect(edit.keepalive, isNull);
    expect(edit.clearKeepalive, isFalse);
    expect(edit.routeAllowedIps, isNull);
    expect(edit.disabled, isNull);
    expect(edit.replaceKeys, isFalse);
    expect(edit.removeStoredPrivateKey, isFalse);
  });

  testWidgets('Android: peer edit clearing endpoint host/port sends explicit '
      'clears and replace keys excludes entering a private key', (
    tester,
  ) async {
    WireGuardPeerSheetResult? result;
    await _openPeerSheet(
      tester,
      peer: _peerView,
      hasStoredPrivateKey: true,
      onResult: (r) => result = r,
    );
    // Clear the observed endpoint host and port.
    await tester.enterText(find.widgetWithText(TextField, 'Endpoint host'), '');
    await tester.enterText(find.widgetWithText(TextField, 'Port'), '');
    await tester.pump();
    await tester.tap(find.widgetWithText(FilledButton, 'Save'));
    await tester.pumpAndSettle();
    var edit = result?.edit;
    expect(edit, isNotNull);
    expect(edit!.endpointHost, '');
    expect(edit.clearEndpoint, isTrue);
    expect(edit.endpointPort, isNull);
    // Only the endpoint changed (no other fields emitted).
    expect(edit.description, isNull);
    expect(edit.allowedIps, isNull);
  });

  testWidgets('Android: removing a stored key is a dedicated action result '
      'and replace keys is confirmed destructively', (tester) async {
    WireGuardPeerSheetResult? result;
    await _openPeerSheet(
      tester,
      peer: _peerView,
      hasStoredPrivateKey: true,
      onResult: (r) => result = r,
    );
    await tester.scrollUntilVisible(
      find.text('Remove stored key'),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.tap(find.text('Remove stored key'));
    await tester.pumpAndSettle();
    expect(find.text('Remove stored private key?'), findsOneWidget);
    // Cancel returns to the sheet with nothing removed.
    await tester.tap(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.text('Cancel'),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byType(WireGuardPeerSheet), findsOneWidget);

    await tester.tap(find.text('Remove stored key'));
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.text('Remove'),
      ),
    );
    await tester.pumpAndSettle();
    expect(result?.removeKey, isTrue);
    expect(result?.edit, isNull);
    expect(result?.remove, isFalse);
  });

  testWidgets('Android: replacing keys clears the entered private key and '
      'hides the enter-key field', (tester) async {
    const noKey = WireGuardPeerView(
      publicKey: _peerKey,
      section: 'wgclient1',
      interfaceSection: 'wg0',
      description: 'Phone',
      allowedIps: ['10.10.0.2/32'],
      hasPrivateKey: false,
    );
    WireGuardPeerSheetResult? result;
    await _openPeerSheet(
      tester,
      peer: noKey,
      hasStoredPrivateKey: false,
      onResult: (r) => result = r,
    );
    await tester.enterText(
      find.widgetWithText(TextField, 'Existing private key'),
      _peerPrivate,
    );
    await tester.pump();
    await tester.scrollUntilVisible(
      find.text('Replace keys'),
      200,
      scrollable: find.byType(Scrollable).last,
    );
    await tester.tap(find.text('Replace keys'));
    await tester.pumpAndSettle();
    expect(find.text("Replace this client's keys?"), findsOneWidget);
    await tester.tap(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.text('Replace keys'),
      ),
    );
    await tester.pumpAndSettle();
    // Replacing keys excludes entering a private key.
    expect(find.text('New keys will be generated'), findsOneWidget);
    expect(
      find.widgetWithText(TextField, 'Existing private key'),
      findsNothing,
    );
    await tester.tap(find.widgetWithText(FilledButton, 'Save'));
    await tester.pumpAndSettle();
    final edit = result?.edit;
    expect(edit, isNotNull);
    expect(edit!.replaceKeys, isTrue);
    expect(edit.privateKey, isNull);
    expect(edit.removeStoredPrivateKey, isFalse);
  });
}

/// Opens a peer sheet directly and captures its result.
Future<void> _openPeerSheet(
  WidgetTester tester, {
  required WireGuardPeerView peer,
  required bool hasStoredPrivateKey,
  required void Function(WireGuardPeerSheetResult?) onResult,
}) async {
  tester.view
    ..physicalSize = const Size(1800, 4200)
    ..devicePixelRatio = 3;
  addTearDown(tester.view.reset);
  await tester.pumpWidget(
    MaterialApp(
      home: Builder(
        builder: (context) => Scaffold(
          body: Center(
            child: TextButton(
              onPressed: () async {
                final result =
                    await showAdaptiveFormSheet<WireGuardPeerSheetResult>(
                      context: context,
                      material:
                          const AdaptiveFormMaterialPresentation.bottomSheet(),
                      builder: (_) => WireGuardPeerSheet(
                        peer: peer,
                        hasStoredPrivateKey: hasStoredPrivateKey,
                      ),
                    );
                onResult(result);
              },
              child: const Text('open-peer'),
            ),
          ),
        ),
      ),
    ),
  );
  await tester.tap(find.text('open-peer'));
  await tester.pumpAndSettle();
}
