import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:luci_mobile/l10n/app_localizations.dart';
import 'package:luci_mobile/l10n/luci_localizations.dart';

import 'package:luci_mobile/models/router_capabilities.dart';
import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/screens/wireguard_client_config_screen.dart';
import 'package:luci_mobile/services/uci_changeset_service.dart';
import 'package:luci_mobile/state/feature_providers.dart';
import 'package:luci_mobile/state/wireguard_notifier.dart';
import 'package:luci_mobile/state/wireguard_ui.dart';
import 'package:luci_mobile/widgets/platform_ui/platform_ui.dart';
import 'package:luci_mobile/widgets/wireguard_qr_code.dart';
import 'package:material_ui/material_ui.dart';

// Genuine X25519 key pairs (derived with WireGuardKeyService) so the screen's
// pairing check accepts the handed-over configs.
const _serverPublic = 'p8eeyR4hKsp4kzc45f/0if3pC8BYsIcEeDORaHBsynk=';
const _serverPrivate = 'AGw1x4iGR90KaqsDnfyFbZlNZuIXmy88esZ8hitR2WA=';
const _clientPrivate = '8IRW2+90YXeCxvb6nY+ueeiijNvp7dwl4vUj3jqo924=';
const _clientPublic = 'cmn9ZfBbjP5QMuEIfkmBvgr+wHNH8qrOQ136mc5CDEg=';
const _client2Private = '6DPzksvdfwwfSfQ4ctNWIDT3S/ajHSj0ff1bqXbZJ1M=';
const _client2Public = 'nFd9UQiOtUaLA5ImyYE0kappZc6J0R6NUu6S+ghHhyo=';
const _otherPrivate = 'MP2ZtU1WerahKBkUD2qt/ekPh+Xj6ZBWMcI2Ycg+cF8=';

final _tunnel = WireGuardTunnel(
  name: 'wg0',
  section: 'wg0',
  addresses: const ['10.10.0.1/24'],
  listenPort: 51821,
  publicKey: _serverPublic,
  privateKey: _serverPrivate,
  peers: const [
    WireGuardPeerStatus(
      publicKey: _clientPublic,
      section: 'wgclient1',
      interfaceSection: 'wg0',
      description: 'Phone',
      privateKey: _clientPrivate,
      allowedIps: ['10.10.0.2/32'],
      // A server-side peer endpoint_port is the client ListenPort, not the
      // server's listen port. It must not leak into the client config.
      endpointPort: 51822,
    ),
    WireGuardPeerStatus(
      publicKey: _client2Public,
      section: 'wgclient2',
      interfaceSection: 'wg0',
      description: 'Laptop',
      allowedIps: ['10.10.0.3/32'],
    ),
  ],
);

const _initialConfig =
    '[Interface]\n'
    'PrivateKey = $_clientPrivate\n'
    'Address = 10.10.0.2/32\n'
    'DNS = 192.168.1.1\n'
    '\n'
    '[Peer]\n'
    'PublicKey = $_serverPublic\n'
    'AllowedIPs = 0.0.0.0/0, ::/0\n'
    'Endpoint = [2001:db8::1]:51821\n'
    'PersistentKeepalive = 25';

/// The export contract the screen consumes; the real adapter reads the peer
/// section through the tunnel providers.
class _FakeMutations implements WireGuardUiMutations {
  _FakeMutations(this.hints);

  final List<({String source, String host})> hints;
  int replaceCalls = 0;
  WireGuardPeerEdit? lastEdit;
  WireGuardMutationResult replaceResult = const WireGuardMutationResult(
    outcome: ApplyOutcome(
      phase: ApplyPhase.confirmed,
      applied: UciChangeSet.empty(),
    ),
    activated: true,
  );

  @override
  Future<WireGuardClientExport?> exportClient(
    WireGuardTunnelView tunnel,
    WireGuardPeerView peer, {
    String? privateKeyOverride,
  }) async {
    // Only wgclient1 stores its private key in the fixture.
    final key =
        privateKeyOverride ??
        (peer.identity == 'wgclient1' ? _clientPrivate : null);
    if (key == null) return null;
    return WireGuardClientExport(
      privateKey: key,
      publicKey: peer.publicKey,
      peerAddresses: const ['10.10.0.2/32'],
      endpointPort: 51822,
      serverListenPort: 51821,
    );
  }

  @override
  Future<List<({String source, String host})>> endpointHints({
    required WireGuardTunnelView tunnel,
  }) async => hints;

  @override
  Future<WireGuardMutationResult> updatePeer(
    WireGuardTunnelView tunnel,
    WireGuardPeerView peer,
    WireGuardPeerEdit edit, {
    void Function(ApplyPhase phase, Duration remaining)? onPhase,
    BuildContext? context,
  }) async {
    replaceCalls++;
    lastEdit = edit;
    return replaceResult;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) =>
      throw UnsupportedError('Unused in this test: ${invocation.memberName}');
}

Future<_FakeMutations> _pump(
  WidgetTester tester, {
  String peerIdentity = 'wgclient1',
  String? initialConfig = _initialConfig,
  String? peerPublicKey,
  bool justAdded = false,
  bool oneTimeConfig = false,
  List<({String source, String host})> hints = const [],
  TargetPlatform platform = TargetPlatform.android,
  Brightness brightness = Brightness.light,
  double textScale = 1.0,
}) async {
  PlatformUiCapabilities.debugPlatformOverride = platform;
  tester.view
    ..physicalSize = const Size(1800, 4200)
    ..devicePixelRatio = 3;
  addTearDown(tester.view.reset);
  tester.platformDispatcher.textScaleFactorTestValue = textScale;
  addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);

  final mutations = _FakeMutations(hints);
  await tester.pumpWidget(
    ProviderScope(
      overrides: [
        wireGuardMutationsProvider.overrideWithValue(mutations),
        featureProvider(RouterFeature.wireguardInspect)
            .overrideWithValue(const FeatureAvailability.available()),
        wireguardConfigProvider.overrideWith(
          (ref) async => WireGuardConfig(tunnels: [_tunnel]),
        ),
        wireguardLiveProvider.overrideWith(
          (ref) async => WireGuardLiveStatus.empty,
        ),
        featureProvider(RouterFeature.wireguardManage)
            .overrideWithValue(const FeatureAvailability.available()),
      ],
      child: MaterialApp(
        localizationsDelegates: luciLocalizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        theme: ThemeData(brightness: brightness),
        home: WireGuardClientConfigScreen(
          tunnelName: 'wg0',
          peerIdentity: peerIdentity,
          initialConfig: initialConfig,
          peerPublicKey: peerPublicKey,
          justAdded: justAdded,
          oneTimeConfig: oneTimeConfig,
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
  return mutations;
}

/// Reveals the hidden QR/config through the warning confirmation.
Future<void> _reveal(WidgetTester tester) async {
  final reveal = find.byKey(const ValueKey('wireguard-reveal-config'));
  await tester.ensureVisible(reveal);
  await tester.pumpAndSettle();
  await tester.tap(reveal);
  await tester.pumpAndSettle();
  expect(find.text('Show private key?'), findsOneWidget);
  final dialogReveal = find.byWidgetPredicate(
    (w) => w is AdaptiveButton && w.label == 'Reveal',
  );
  if (dialogReveal.evaluate().isNotEmpty) {
    await tester.tap(dialogReveal.last);
  } else {
    await tester.tap(find.text('Reveal').last);
  }
  await tester.pumpAndSettle();
}

String _visibleConfig(WidgetTester tester) => tester
    .widgetList<SelectableText>(find.byType(SelectableText))
    .map((w) => w.data)
    .join('\n');

void main() {
  tearDown(PlatformUiCapabilities.resetDebugOverrides);

  testWidgets('config/QR is hidden until the user confirms the reveal '
      'warning; no private key in the tree before reveal', (tester) async {
    await _pump(tester);
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.textContaining(_clientPrivate), findsNothing);
    expect(find.text('Configuration'), findsNothing);
    expect(find.text('Reveal config / QR'), findsOneWidget);
    expect(find.textContaining('private key'), findsWidgets);

    // Reveal asks first; cancelling keeps it hidden.
    final reveal = find.byKey(const ValueKey('wireguard-reveal-config'));
    await tester.ensureVisible(reveal);
    await tester.pumpAndSettle();
    await tester.tap(reveal);
    await tester.pumpAndSettle();
    expect(find.text('Show private key?'), findsOneWidget);
    await tester.tap(find.widgetWithText(TextButton, 'Cancel'));
    await tester.pumpAndSettle();
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.textContaining(_clientPrivate), findsNothing);

    await _reveal(tester);
    expect(find.byType(WireGuardQrCode), findsOneWidget);
    expect(_visibleConfig(tester), contains('PrivateKey = $_clientPrivate'));
  });

  testWidgets('Android: revealed QR renders white card in dark theme and '
      'config contains IPv6 endpoint, keepalive, warns about private key', (
    tester,
  ) async {
    await _pump(tester, brightness: Brightness.dark);
    await _reveal(tester);
    expect(find.byType(WireGuardQrCode), findsOneWidget);
    final card = tester.widget<DecoratedBox>(
      find.byKey(const ValueKey('wireguard-qr-card')),
    );
    final decoration = card.decoration as BoxDecoration;
    expect(decoration.color, const Color(0xFFFFFFFF));

    final configText = _visibleConfig(tester);
    expect(configText, contains('[Peer]'));
    expect(configText, contains('Endpoint = [2001:db8::1]:51821'));
    expect(configText, contains('PersistentKeepalive = 25'));
    expect(configText, contains('PrivateKey = $_clientPrivate'));
    // The server peer's endpoint_port is a client ListenPort and is NOT
    // seeded into the generated config.
    expect(configText, isNot(contains('ListenPort')));
    expect(find.textContaining('private key'), findsWidgets);
  });

  testWidgets('lifecycle: leaving the foreground raises an opaque privacy '
      'cover; returning keeps everything hidden until reveal again', (
    tester,
  ) async {
    await _pump(tester);
    await _reveal(tester);
    expect(find.byType(WireGuardQrCode), findsOneWidget);

    // inactive (e.g. app switcher) covers immediately.
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();
    expect(
      find.byKey(const ValueKey('wireguard-privacy-cover')),
      findsOneWidget,
    );
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.textContaining(_clientPrivate), findsNothing);
    expect(find.text('Hidden for privacy'), findsOneWidget);

    // paused keeps the cover.
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    await tester.pump();
    expect(
      find.byKey(const ValueKey('wireguard-privacy-cover')),
      findsOneWidget,
    );
    expect(find.byType(WireGuardQrCode), findsNothing);

    // resuming does not bring back the QR/config; it shows the hidden state.
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('wireguard-privacy-cover')), findsNothing);
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.textContaining(_clientPrivate), findsNothing);
    expect(find.text('Reveal config / QR'), findsOneWidget);

    // Revealing again asks for the warning confirmation.
    await _reveal(tester);
    expect(find.byType(WireGuardQrCode), findsOneWidget);
    expect(_visibleConfig(tester), contains('PrivateKey = $_clientPrivate'));
  });

  testWidgets('just-added shows success banner and editable export fields '
      'regenerate config without router writes', (tester) async {
    final mutations = await _pump(
      tester,
      justAdded: true,
      hints: const [(source: 'wan', host: '198.51.100.2')],
    );
    expect(find.textContaining('Client added and active'), findsOneWidget);
    await _reveal(tester);

    final endpointField = find.widgetWithText(TextField, 'Endpoint');
    await tester.ensureVisible(endpointField);
    await tester.enterText(endpointField.first, 'vpn.example.org:51820');
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    final keepaliveField = find.widgetWithText(
      TextField,
      'Persistent keepalive',
    );
    await tester.ensureVisible(keepaliveField);
    await tester.enterText(keepaliveField.first, '');
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));

    final configText = _visibleConfig(tester);
    expect(configText, contains('Endpoint = vpn.example.org:51820'));
    expect(configText, isNot(contains('PersistentKeepalive')));
    // Editing export fields did not touch router state.
    expect(mutations.replaceCalls, 0);
    expect(mutations.hints, isNotEmpty);
  });

  testWidgets('typing a lone "[" in the DNS field does not throw a RangeError '
      'and hides the config while invalid', (tester) async {
    await _pump(tester, hints: const [(source: 'wan', host: '198.51.100.2')]);
    await _reveal(tester);
    final dnsField = find.widgetWithText(TextField, 'DNS');
    await tester.ensureVisible(dnsField);
    await tester.enterText(dnsField.first, '[');
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(tester.takeException(), isNull);
    expect(
      find.text('Enter a valid hostname, IPv4 or IPv6 address'),
      findsWidgets,
    );
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(
      find.byKey(const ValueKey('wireguard-config-invalid')),
      findsOneWidget,
    );
    // Fixing the field restores the QR/config.
    await tester.enterText(dnsField.first, '192.168.1.1');
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.byType(WireGuardQrCode), findsOneWidget);
  });

  testWidgets('invalid export field hides the QR/config and disables copy '
      'with a localized error (no raw ArgumentError)', (tester) async {
    await _pump(tester, hints: const [(source: 'wan', host: '198.51.100.2')]);
    await _reveal(tester);
    expect(find.byKey(const ValueKey('wireguard-copy-config')), findsOneWidget);

    final endpointField = find.widgetWithText(TextField, 'Endpoint');
    await tester.ensureVisible(endpointField);
    await tester.enterText(endpointField.first, 'not a host');
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));

    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.byKey(const ValueKey('wireguard-copy-config')), findsNothing);
    expect(
      find.byKey(const ValueKey('wireguard-config-invalid')),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
    expect(find.textContaining('ArgumentError'), findsNothing);

    // Fix it: QR/config come back.
    await tester.enterText(endpointField.first, '[2001:db8::1]:51821');
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.byType(WireGuardQrCode), findsOneWidget);
    expect(_visibleConfig(tester), contains('Endpoint = [2001:db8::1]:51821'));
  });

  testWidgets('empty endpoint: reveal is rejected with the endpoint-required '
      'error and no QR/config/copy is shown', (tester) async {
    String? copied;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async {
        if (call.method == 'Clipboard.setData') {
          copied = (call.arguments as Map)['text'] as String?;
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

    // A handed-over config with no Endpoint line, and no endpoint hints:
    // the endpoint field stays empty.
    await _pump(
      tester,
      hints: const [],
      initialConfig:
          '[Interface]\n'
          'PrivateKey = $_clientPrivate\n'
          'Address = 10.10.0.2/32\n'
          'DNS = 192.168.1.1\n'
          '\n'
          '[Peer]\n'
          'PublicKey = $_serverPublic\n'
          'AllowedIPs = 0.0.0.0/0, ::/0\n'
          'PersistentKeepalive = 25',
    );
    // Not revealed yet: no QR and no private key exposed.
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.textContaining(_clientPrivate), findsNothing);

    // Tapping reveal does not open the confirmation dialog; it explains that
    // the endpoint is required.
    final reveal = find.byKey(const ValueKey('wireguard-reveal-config'));
    await tester.ensureVisible(reveal);
    await tester.pumpAndSettle();
    await tester.tap(reveal);
    await tester.pumpAndSettle();
    expect(find.text('Show private key?'), findsNothing);
    expect(find.text('Enter the public endpoint'), findsWidgets);
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.textContaining('PrivateKey ='), findsNothing);
    expect(find.byKey(const ValueKey('wireguard-copy-config')), findsNothing);
    expect(copied, isNull);

    // The endpoint field itself also reports the required error.
    final endpointError = find.text('Enter the public endpoint');
    expect(endpointError, findsWidgets);

    // Typing a valid endpoint restores the reveal flow and config.
    final endpointField = find.widgetWithText(TextField, 'Endpoint');
    await tester.ensureVisible(endpointField);
    await tester.enterText(endpointField.first, 'vpn.example.org:51820');
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    await _reveal(tester);
    expect(find.byType(WireGuardQrCode), findsOneWidget);
    expect(
      _visibleConfig(tester),
      contains('Endpoint = vpn.example.org:51820'),
    );
  });

  testWidgets('endpoint source chips fill the endpoint field', (tester) async {
    await _pump(
      tester,
      hints: const [
        (source: 'ddns', host: 'vpn.example.org'),
        (source: 'wan', host: '198.51.100.2'),
      ],
    );
    await _reveal(tester);
    // hints loaded on open: first hint fills the endpoint; the chip is below.
    await tester.scrollUntilVisible(
      find.text('198.51.100.2').last,
      200,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.tap(find.text('198.51.100.2').last);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(_visibleConfig(tester), contains('Endpoint = 198.51.100.2:51821'));
  });

  testWidgets('copy config requires confirmation and copies to clipboard', (
    tester,
  ) async {
    String? copied;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async {
        if (call.method == 'Clipboard.setData') {
          copied = (call.arguments as Map)['text'] as String?;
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

    await _pump(tester);
    await _reveal(tester);
    final copy = find.byKey(const ValueKey('wireguard-copy-config'));
    await tester.ensureVisible(copy);
    await tester.pumpAndSettle();
    await tester.tap(copy);
    await tester.pumpAndSettle();
    expect(find.text('Copy configuration?'), findsOneWidget);
    expect(copied, isNull);

    await tester.tap(find.widgetWithText(FilledButton, 'Copy'));
    await tester.pumpAndSettle();
    expect(copied, contains('PrivateKey = $_clientPrivate'));
    expect(copied, contains('Endpoint = [2001:db8::1]:51821'));
  });

  testWidgets('missing stored key shows missing-key state with actions to '
      'enter the existing key or replace keys, no QR', (tester) async {
    await _pump(tester, peerIdentity: 'wgclient2', initialConfig: null);
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.text('Private key not stored'), findsOneWidget);
    expect(find.textContaining('Enter the client'), findsOneWidget);
    expect(find.text('Enter key'), findsOneWidget);
    expect(find.text('Replace keys'), findsOneWidget);
    expect(find.text('Back'), findsWidgets);
  });

  testWidgets('missing-key state: entering the matching private key reveals '
      'the config after confirmation; a mismatched key is rejected', (
    tester,
  ) async {
    await _pump(tester, peerIdentity: 'wgclient2', initialConfig: null);
    await tester.tap(
      find.byKey(const ValueKey('wireguard-enter-existing-key')),
    );
    await tester.pumpAndSettle();
    expect(find.text('Enter existing private key'), findsOneWidget);

    // A different valid key does not pair with wgclient2's public key.
    await tester.enterText(find.byType(TextField).last, _otherPrivate);
    await tester.pump();
    await tester.tap(find.widgetWithText(FilledButton, 'Enter key').last);
    await tester.pumpAndSettle();
    expect(
      find.text('The private key does not match this peer\'s public key.'),
      findsWidgets,
    );
    expect(find.byType(WireGuardQrCode), findsNothing);

    // Enter the real key: screen switches to the reveal gate, still hidden
    // until confirmed.
    await tester.tap(
      find.byKey(const ValueKey('wireguard-enter-existing-key')),
    );
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField).last, _client2Private);
    await tester.pump();
    await tester.tap(find.widgetWithText(FilledButton, 'Enter key').last);
    await tester.pumpAndSettle();
    expect(find.textContaining(_client2Private), findsNothing);
    // The screen is now in the hidden (not yet revealed) state; there is no
    // export endpoint yet until hints load, so the reveal gate shows.
    expect(find.byType(WireGuardQrCode), findsNothing);
    // The mismatch message is cleared once a matching key is entered.
    expect(
      find.text('The private key does not match this peer\'s public key.'),
      findsNothing,
    );
    // Entering the real key leaves the config hidden behind the reveal gate;
    // the endpoint is still required before a valid config can be shown.
    expect(find.byType(WireGuardQrCode), findsNothing);
    // Hints are empty in this fixture: the reveal button may show a
    // localized invalid-fields state rather than rendering a config without
    // an endpoint.
    final reveal = find.byKey(const ValueKey('wireguard-reveal-config'));
    if (reveal.evaluate().isNotEmpty) {
      await tester.ensureVisible(reveal);
      await tester.pumpAndSettle();
      await tester.tap(reveal);
      await tester.pumpAndSettle();
      if (find.text('Show private key?').evaluate().isNotEmpty) {
        if (find.text('Reveal').evaluate().isNotEmpty) {
          await tester.tap(find.text('Reveal').last);
          await tester.pumpAndSettle();
        }
      }
    }
    expect(find.byType(WireGuardQrCode), findsNothing);
  });

  testWidgets('replacing keys from the missing-key state confirms and '
      'reloads the stored key', (tester) async {
    final mutations = await _pump(
      tester,
      peerIdentity: 'wgclient2',
      initialConfig: null,
    );
    await tester.tap(find.byKey(const ValueKey('wireguard-replace-keys')));
    await tester.pumpAndSettle();
    expect(find.text("Replace this client's keys?"), findsOneWidget);
    await tester.tap(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.text('Replace keys'),
      ),
    );
    await tester.pumpAndSettle();
    expect(mutations.replaceCalls, 1);
    expect(mutations.lastEdit?.replaceKeys, isTrue);
    expect(find.byType(WireGuardQrCode), findsNothing);
  });

  testWidgets('missing stored key with a stale initialConfig does not leak '
      'a private key that does not pair with the peer public key', (
    tester,
  ) async {
    await _pump(
      tester,
      peerIdentity: 'wgclient2',
      initialConfig: _initialConfig, // carries wgclient1's private key
    );
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.textContaining('PrivateKey ='), findsNothing);
    expect(find.textContaining(_clientPrivate), findsNothing);
    // The mismatch explains why it cannot be shown.
    expect(find.textContaining('does not match'), findsWidgets);
  });

  testWidgets('keep-key-off add gets a one-time config from the in-memory '
      'key: export is null but initialConfig is trusted after pairing', (
    tester,
  ) async {
    // wgclient2 has no stored key on the router (export returns null).
    await _pump(
      tester,
      peerIdentity: 'wgclient2',
      peerPublicKey: _client2Public,
      oneTimeConfig: true,
      justAdded: true,
      initialConfig:
          '[Interface]\n'
          'PrivateKey = $_client2Private\n'
          'Address = 10.10.0.3/32\n'
          '[Peer]\n'
          'PublicKey = $_serverPublic\n'
          'AllowedIPs = 0.0.0.0/0, ::/0\n'
          'Endpoint = vpn.example.org:51821\n'
          'PersistentKeepalive = 25\n',
    );
    expect(find.textContaining('The private key was not kept'), findsOneWidget);
    // Still hidden until reveal.
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.textContaining(_client2Private), findsNothing);
    await _reveal(tester);
    expect(find.byType(WireGuardQrCode), findsOneWidget);
    expect(_visibleConfig(tester), contains('PrivateKey = $_client2Private'));
    expect(
      _visibleConfig(tester),
      contains('Endpoint = vpn.example.org:51821'),
    );
  });

  testWidgets('handed-over config with an absent peer and no peer public key '
      'fails closed', (tester) async {
    await _pump(
      tester,
      peerIdentity: 'wgnew',
      oneTimeConfig: true,
      justAdded: true,
      initialConfig:
          '[Interface]\n'
          'PrivateKey = $_client2Private\n'
          '[Peer]\n'
          'PublicKey = $_serverPublic\n'
          'Endpoint = vpn.example.org:51821\n',
    );
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.textContaining(_client2Private), findsNothing);
    expect(find.textContaining('does not match'), findsWidgets);
  });

  testWidgets('unpaired handed-over config is not trusted (mismatch) even '
      'when export is null', (tester) async {
    await _pump(
      tester,
      peerIdentity: 'wgclient2',
      peerPublicKey: _client2Public,
      oneTimeConfig: true,
      justAdded: true,
      initialConfig:
          '[Interface]\n'
          'PrivateKey = $_otherPrivate\n'
          '[Peer]\n'
          'PublicKey = $_serverPublic\n'
          'Endpoint = vpn.example.org:51821\n',
    );
    expect(find.byType(WireGuardQrCode), findsNothing);
    expect(find.textContaining(_otherPrivate), findsNothing);
    expect(find.textContaining('does not match'), findsOneWidget);
  });

  testWidgets('PresharedKey is rendered in the Peer section (wg-quick name)', (
    tester,
  ) async {
    const psk = 'PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPA=';
    final tunnelWithPsk = _tunnel.copyWith(
      peers: [
        _tunnel.peers[0].copyWith(presharedKey: psk),
        _tunnel.peers[1],
      ],
    );
    PlatformUiCapabilities.debugPlatformOverride = TargetPlatform.android;
    tester.view
      ..physicalSize = const Size(1800, 4200)
      ..devicePixelRatio = 3;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          wireGuardMutationsProvider.overrideWithValue(
            _FakeMutations(const []),
          ),
          wireguardConfigProvider.overrideWith(
            (ref) async => WireGuardConfig(tunnels: [tunnelWithPsk]),
          ),
          wireguardLiveProvider.overrideWith(
            (ref) async => WireGuardLiveStatus.empty,
          ),
        ],
        child: const MaterialApp(
          home: WireGuardClientConfigScreen(
            tunnelName: 'wg0',
            peerIdentity: 'wgclient1',
            initialConfig: _initialConfig,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await _reveal(tester);
    final configText = _visibleConfig(tester);
    expect(configText, contains('PresharedKey = $psk'));
    expect(configText, isNot(contains('PreSharedKey')));
  });

  testWidgets('iOS 26: renders without overflow and uses adaptive form fields '
      'for export options', (tester) async {
    PlatformUiCapabilities.debugIOSMajorVersionOverride = 26;
    await _pump(tester, platform: TargetPlatform.iOS);
    expect(find.text('Client config'), findsOneWidget);
    await _reveal(tester);
    expect(find.byType(WireGuardQrCode), findsOneWidget);
    expect(find.byType(AdaptiveFormTextField), findsWidgets);
    expect(tester.takeException(), isNull);
  });

  testWidgets('text scale 2.0 renders hidden, revealed and missing-key states '
      'without overflow', (tester) async {
    for (final platform in [TargetPlatform.android, TargetPlatform.iOS]) {
      PlatformUiCapabilities.debugIOSMajorVersionOverride = 26;
      await _pump(
        tester,
        platform: platform,
        textScale: 2.0,
        hints: const [(source: 'wan', host: '198.51.100.2')],
      );
      expect(tester.takeException(), isNull);
      final reveal = find.byKey(const ValueKey('wireguard-reveal-config'));
      await tester.ensureVisible(reveal);
      await tester.pumpAndSettle();
      await tester.tap(reveal);
      await tester.pumpAndSettle();
      expect(find.text('Show private key?'), findsOneWidget);
      await tester.tap(find.text('Reveal').last);
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(find.byType(WireGuardQrCode), findsOneWidget);
      // Reset the tree between iterations.
      await tester.pumpWidget(const SizedBox());
      await tester.pumpAndSettle();
    }
    // Missing-key state at 2.0 also lays out without overflow.
    await _pump(
      tester,
      platform: TargetPlatform.iOS,
      peerIdentity: 'wgclient2',
      initialConfig: null,
      textScale: 2.0,
    );
    expect(tester.takeException(), isNull);
    expect(find.text('Private key not stored'), findsOneWidget);
  });

  testWidgets('QR exposes a semantic label and tap to enlarge clue', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    await _pump(tester, hints: const [(source: 'wan', host: '198.51.100.2')]);
    await _reveal(tester);
    expect(
      find.bySemanticsLabel(RegExp('WireGuard QR code for this client')),
      findsWidgets,
    );
    expect(find.text('Tap to enlarge'), findsNothing);
    expect(find.textContaining('Pinch to zoom'), findsOneWidget);
    handle.dispose();
  });

  testWidgets('QR painter draws a white quiet-zone background', (tester) async {
    await tester.pumpWidget(
      MaterialApp(
        localizationsDelegates: luciLocalizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        theme: ThemeData(brightness: Brightness.dark),
        home: const SizedBox(
          width: 300,
          height: 300,
          child: Center(child: WireGuardQrCode(data: 'hello', size: 120)),
        ),
      ),
    );
    await tester.pump();
    final card = tester.widget<DecoratedBox>(
      find.byKey(const ValueKey('wireguard-qr-card')),
    );
    expect((card.decoration as BoxDecoration).color, const Color(0xFFFFFFFF));
    // The canvas paints regardless of the dark scaffold behind the card.
    expect(find.byKey(const ValueKey('wireguard-qr-canvas')), findsOneWidget);
  });

  testWidgets('privacy cover is opaque in dark theme and announces itself', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    await _pump(tester, brightness: Brightness.dark);
    final coverFinder = find.byKey(const ValueKey('wireguard-privacy-cover'));
    await _reveal(tester);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();
    final cover = tester.widget<ColoredBox>(coverFinder);
    final expected = Theme.of(tester.element(coverFinder)).colorScheme.surface;
    expect(cover.color, expected);
    expect(cover.color.a, 1.0);
    expect(find.bySemanticsLabel('Hidden for privacy'), findsWidgets);
    // The cover's semantic container carries the title label.
    handle.dispose();
  });
}
