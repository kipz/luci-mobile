import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'package:luci_mobile/design/luci_design_system.dart';
import 'package:luci_mobile/l10n/failure_text.dart';
import 'package:luci_mobile/l10n/app_localizations.dart';
import 'package:luci_mobile/l10n/luci_localizations.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/services/wireguard_client_config.dart';
import 'package:luci_mobile/services/wireguard_keys.dart'
    show WireGuardKeyService;
import 'package:luci_mobile/services/wireguard_validators.dart';
import 'package:luci_mobile/state/wireguard_notifier.dart';
import 'package:luci_mobile/state/wireguard_ui.dart';
import 'package:luci_mobile/utils/keyboards.dart';
import 'package:luci_mobile/widgets/luci_app_bar.dart';
import 'package:luci_mobile/widgets/luci_loading_states.dart';
import 'package:luci_mobile/widgets/platform_ui/platform_ui.dart';
import 'package:luci_mobile/widgets/platform_ui/vocabulary.dart';
import 'package:luci_mobile/widgets/wireguard_qr_code.dart';
import 'package:luci_mobile/widgets/wireguard_widgets.dart';

/// Client config and QR screen.
///
/// Privacy model:
/// - Nothing sensitive (QR code or `wg-quick` config text containing the
///   client private key) is rendered until the user explicitly reveals it
///   with a warning confirmation. This applies both after an add and to an
///   existing peer with a stored key.
/// - When the app leaves the foreground (inactive/paused/hidden/detached) an
///   opaque privacy cover replaces the content; returning to the foreground
///   keeps the cover until the user reveals again.
/// - A client added with "keep private key on router" OFF gets a one-time
///   config/QR from the in-memory key right after the add; revisiting it later
///   shows the missing-key state with actions to enter the existing private
///   key or replace the keys.
/// - The screen stays hidden while an export field is invalid (the QR/config
///   is stale or incomplete then) and while activation is unverified.
/// - Secrets are held only in widget state while this screen is mounted on
///   the reveal path and are cleared on dispose.
///
/// The export fields (endpoint, DNS, client Address/AllowedIPs, keepalive,
/// ListenPort) are editable and re-render the QR/text locally without writing
/// to the router.
class WireGuardClientConfigScreen extends ConsumerStatefulWidget {
  const WireGuardClientConfigScreen({
    super.key,
    required this.tunnelName,
    required this.peerIdentity,
    this.initialConfig,
    this.peerPublicKey,
    this.justAdded = false,
    this.oneTimeConfig = false,
  });

  final String tunnelName;

  /// UCI section name of the peer (or public key for live-only peers).
  final String peerIdentity;

  /// Config text handed over right after a successful add (avoids a
  /// re-read race); when null, the key is read through the mutation adapter.
  /// Only trusted when it carries a valid private key that pairs with the
  /// peer's public key.
  final String? initialConfig;

  /// Optional peer public key handed over after an add, used to match the
  /// refreshed peer when the section name is unknown and to validate that
  /// the handed-over private key pairs with it.
  final String? peerPublicKey;

  /// Whether the client was just added and activated, for the success banner.
  final bool justAdded;

  /// Whether [initialConfig] came from an in-memory key that is NOT stored on
  /// the router (keep-private-key off): the config is one-time only.
  final bool oneTimeConfig;

  @override
  ConsumerState<WireGuardClientConfigScreen> createState() =>
      _WireGuardClientConfigScreenState();
}

class _WireGuardClientConfigScreenState
    extends ConsumerState<WireGuardClientConfigScreen>
    with WidgetsBindingObserver {
  final _endpoint = TextEditingController();
  final _dns = TextEditingController();
  final _address = TextEditingController();
  final _allowedIps = TextEditingController();
  final _keepalive = TextEditingController();
  final _listenPort = TextEditingController();

  int _serverListenPort = wireGuardDefaultListenPort;
  String? _privateKey;
  String? _presharedKey;
  String? _serverPublicKey;
  String? _config;

  /// Whether the config was computed from a valid private key pairing with
  /// the peer's public key. Values read from a stored key are trusted;
  /// handed-over configs are verified by deriving the public key.
  bool _keyUsable = false;

  /// The stored key on the router is usable but the peer's public key is not
  /// known to pair with it (should not happen for stored keys); shown as a
  /// mismatch state rather than guessing.
  bool _keyMismatch = false;

  bool _loading = true;
  Object? _error;
  bool _seeded = false;

  /// Explicit reveal gate: QR and selectable config are not rendered until
  /// the user confirms the private-key warning.
  bool _revealed = false;

  /// Debounce for export-field regeneration.
  int _generation = 0;

  /// The peer view loaded with the config (used for hint refresh and error
  /// details).
  WireGuardPeerView? _loadedPeer;

  /// Inline explanation for a key mismatch (entered key does not pair), shown
  /// in the missing-key view; null when not mismatched.
  String? _mismatchDetail;

  /// The selected endpoint hint source, for the chip highlight.
  String _endpointSource = 'manual';
  List<({String source, String host})> _endpointHints = const [];

  /// True while endpoint hints are being fetched (or queued after load): an
  /// empty endpoint is then "still loading" rather than an error, so the
  /// hidden notice is suppressed and the reveal gate explains instead.
  bool _hintsLoading = false;

  /// Guards against overlapping endpoint-hints fetches.
  bool _hintsInFlight = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) => _loadKey());
  }

  /// Whether the app is currently in the foreground. The cover is shown
  /// whenever the app is not resumed; it is not a latch, so a resumed app can
  /// never show stale sensitive content behind a remembered cover state.
  bool get _isForeground {
    final life = WidgetsBinding.instance.lifecycleState;
    return !_coverLatched &&
        (life == null || life == AppLifecycleState.resumed);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    // Never retain secrets after the screen is gone.
    _privateKey = null;
    _presharedKey = null;
    _config = null;
    _hintsLoading = false;
    _hintsInFlight = false;
    _endpoint.dispose();
    _dns.dispose();
    _address.dispose();
    _allowedIps.dispose();
    _keepalive.dispose();
    _listenPort.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (!mounted) return;
    // Leaving the foreground is derived from the binding's lifecycle state
    // in build (the cover replaces the body); returning to the foreground
    // lands on the hidden, reveal-gated body so the private-key warning is
    // confirmed again.
    if (state == AppLifecycleState.resumed) {
      if (_revealed || _coverLatched) {
        setState(() {
          _coverLatched = false;
          _revealed = false;
        });
      } else {
        setState(() {});
      }
    } else if (state == AppLifecycleState.hidden ||
        state == AppLifecycleState.paused ||
        state == AppLifecycleState.inactive) {
      // Using setState rebuilds with the binding's state; the test binding
      // may report a different synthesized state, so latch the cover too.
      _coverLatched = true;
      setState(() {});
    } else {
      setState(() {});
    }
  }

  bool _coverLatched = false;

  // ------------------------------------------------------------ lifecycle

  /// Opaque privacy cover shown while the app is not in the foreground, so
  /// the QR/config never shows in the app switcher. The sensitive body is not
  /// built at all while covered.
  Widget _privacyCoverBody(BuildContext context) {
    final l10n = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final needsReveal = _hasUsableKey;
    return Semantics(
      container: true,
      liveRegion: true,
      label: l10n.wireGuardPrivacyCoverTitle,
      child: ColoredBox(
        key: const ValueKey('wireguard-privacy-cover'),
        color: scheme.surface,
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(LuciSpacing.lg),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(
                  Icons.visibility_off_outlined,
                  size: 48,
                  color: scheme.onSurfaceVariant,
                ),
                const SizedBox(height: LuciSpacing.md),
                Text(
                  l10n.wireGuardPrivacyCoverTitle,
                  textAlign: TextAlign.center,
                  style: LuciTextStyles.cardTitle(context),
                ),
                const SizedBox(height: LuciSpacing.sm),
                Text(
                  l10n.wireGuardPrivacyCoverHint,
                  textAlign: TextAlign.center,
                  style: LuciTextStyles.cardSubtitle(context),
                ),
                const SizedBox(height: LuciSpacing.md),
                if (needsReveal)
                  AdaptiveButton(
                    onPressed: _confirmRevealAgain,
                    label: l10n.wireGuardPrivacyCoverAction,
                    style: AdaptiveButtonStyle.filled,
                    minSize: const Size(48, 48),
                  ),
                const SizedBox(height: LuciSpacing.xs),
                AdaptiveButton(
                  onPressed: () => Navigator.of(context).maybePop(),
                  label: l10n.back,
                  style: AdaptiveButtonStyle.plain,
                  minSize: const Size(48, 48),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  bool get _hasUsableKey =>
      _keyUsable && _privateKey != null && isValidWireGuardKey(_privateKey!);

  Future<void> _confirmRevealAgain() async {
    final l10n = context.l10n;
    final confirmed = await AdaptiveAlertDialog.confirm(
      context: context,
      title: l10n.wireGuardRevealConfigTitle,
      message: l10n.wireGuardRevealConfigWarning,
      confirmLabel: l10n.wireGuardRevealAction,
      cancelLabel: l10n.cancel,
      destructive: false,
    );
    if (!confirmed || !mounted) return;
    setState(() {
      _revealed = true;
      _coverLatched = false;
    });
  }

  // ---------------------------------------------------------------- loading

  Future<void> _loadKey() async {
    setState(() {
      _loading = true;
      _error = null;
      _keyMismatch = false;
      _mismatchDetail = null;
    });
    try {
      await ref.read(wireguardTunnelsProvider.future);
      final tunnel = ref
          .read(wireGuardOverviewProvider)
          .value
          ?.byName(widget.tunnelName);
      if (tunnel == null) {
        setState(() {
          _loading = false;
          _error = StateError('tunnel-not-found');
        });
        return;
      }
      WireGuardPeerView? peer;
      for (final p in tunnel.peers) {
        if (p.identity == widget.peerIdentity ||
            (widget.peerPublicKey != null &&
                p.publicKey == widget.peerPublicKey)) {
          peer = p;
          break;
        }
      }
      _loadedPeer = peer;
      if (!mounted) return;

      // Parse the handed-over config independently of whether the export
      // succeeds: a keep-off add has no stored key (export null), but the
      // in-memory config from the add is the one-time source.
      final parsed = _parseInitialConfig(widget.initialConfig);
      final initialKey = _nonEmpty(
        parsed?['PrivateKey'] ?? parsed?['privatekey'],
      );

      // Stored-key export is the source of truth when the peer stores a key.
      WireGuardClientExport? export;
      final peerHasStoredKey = peer?.hasPrivateKey ?? false;
      if (peer != null && (peerHasStoredKey || widget.initialConfig == null)) {
        export = await ref
            .read(wireGuardMutationsProvider)
            .exportClient(tunnel, peer);
        if (!mounted) return;
      } else if (peer == null) {
        // Peer not in the refreshed overview (e.g. live-only or just added
        // and not yet listed): nothing to export unless a config was handed
        // over.
        export = null;
      }

      // The peer's public key (the freshly generated public key after an add
      // is handed over as [peerPublicKey]; the refreshed peer may not be
      // listed yet). The [Peer] PublicKey inside the client config is the
      // SERVER's key, never the client's own.
      final peerPublicKey =
          _nonEmpty(widget.peerPublicKey) ?? _nonEmpty(peer?.publicKey);
      final configPeerPublic = _nonEmpty(
        parsed?['PublicKey'] ?? parsed?['publickey'],
      );

      String? privateKey;
      String? presharedKey;
      String? serverPublicKey;

      if (export != null && isValidWireGuardKey(export.privateKey)) {
        privateKey = export.privateKey.trim();
        var psk = _nonEmpty(export.presharedKey);
        if (psk == null && (peer?.hasPresharedKey ?? false)) {
          final rawTunnel = ref
              .read(wireGuardRawTunnelProvider(widget.tunnelName))
              .value;
          for (final rawPeer in rawTunnel?.peers ?? const []) {
            if (rawPeer.publicKey == peer?.publicKey &&
                rawPeer.section == peer?.section) {
              psk = _nonEmpty(rawPeer.presharedKey);
              break;
            }
          }
        }
        presharedKey = psk;
        serverPublicKey = _nonEmpty(
          parsed?['PublicKey'] ?? parsed?['publickey'],
        );
        // A handed-over initial config must pair with the peer's public key;
        // when it is valid and pairs, prefer it for seed data but the stored
        // export key stays the source of truth.
        final pairs = await _privateKeyPairsWith(
          privateKey,
          peerPublicKey ?? export.publicKey,
        );
        if (!mounted) return;
        if (pairs == false) {
          _keyMismatch = true;
          privateKey = null;
        }
      } else if (initialKey != null && isValidWireGuardKey(initialKey)) {
        // Compare the private key's derived public key with the peer's public
        // key. For a client config, the config's [Peer] PublicKey is the
        // server, so the client's own public key comes from the peer (or the
        // handed-over peerPublicKey). Without a known public key we fail
        // closed: a handed-over private key is never trusted on its own.
        final expectedPublic = peerPublicKey;
        final pairs = expectedPublic == null
            ? null
            : await _privateKeyPairsWith(initialKey, expectedPublic);
        if (!mounted) return;
        if (pairs == null) {
          // No peer public key to compare against: refuse to trust a key
          // we cannot pair (the mismatch state explains it).
          _keyMismatch = true;
          privateKey = null;
        } else if (!pairs) {
          _keyMismatch = true;
          privateKey = null;
        } else {
          privateKey = initialKey.trim();
          presharedKey = _nonEmpty(
            export?.presharedKey ??
                parsed?['PresharedKey'] ??
                parsed?['PreSharedKey'] ??
                parsed?['presharedkey'],
          );
          serverPublicKey = configPeerPublic;
        }
      }

      if (privateKey == null) {
        setState(() {
          _loading = false;
          _privateKey = null;
          _presharedKey = null;
          _config = null;
          _keyUsable = false;
        });
        return;
      }

      // Seed export fields from the handed-over config whenever it matches
      // the key in use (including a stored key that was kept after an add),
      // so fields like Endpoint/DNS the user already chose survive the
      // round-trip through the config.
      final initialParsedKey =
          parsed != null &&
              _nonEmpty(parsed['PrivateKey'] ?? parsed['privatekey']) ==
                  privateKey.trim()
          ? parsed
          : null;

      setState(() {
        _loading = false;
        _serverListenPort =
            export?.serverListenPort ?? tunnel.listenPort ?? 51820;
        _privateKey = privateKey;
        _presharedKey = presharedKey;
        _serverPublicKey =
            _nonEmpty(serverPublicKey) ??
            _nonEmpty(parsed?['PublicKey'] ?? parsed?['publickey']) ??
            tunnel.publicKey;
        _keyUsable = true;
        if (!_seeded) {
          if (initialParsedKey != null) {
            _seedDefaultsFromConfig(initialParsedKey);
          }
          // Never seed the client Endpoint from the server peer's
          // endpoint_host/endpoint_port: on the server side that option is the
          // roaming client's observed address (or absent), not the router's
          // public endpoint. Use the tunnel listen port and endpoint hints.
          _seedDefaults(tunnel, peer, export);
          if (_endpoint.text.trim().isNotEmpty &&
              (initialParsedKey == null ||
                  initialParsedKey['Endpoint'] == null)) {
            _endpointSource = 'manual';
          } else if (initialParsedKey != null &&
              initialParsedKey['Endpoint'] != null) {
            _endpointSource = 'manual';
          }
          _seeded = true;
        }
        _config = _tryBuildConfig();
        // Hints are about to load (endpoint empty or chips not yet fetched):
        // mark the endpoint as still loading so an empty endpoint is treated
        // as "loading", not as an invalid field.
        if (_endpoint.text.trim().isEmpty || _endpointHints.isEmpty) {
          _hintsLoading = true;
        }
      });
      if (_endpoint.text.trim().isEmpty || _endpointHints.isEmpty) {
        await _loadEndpointHints(tunnel);
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _error = e;
      });
    }
  }

  Future<void> _loadEndpointHints(WireGuardTunnelView tunnel) async {
    if (_hintsInFlight) return;
    _hintsInFlight = true;
    if (mounted && !_hintsLoading) {
      setState(() => _hintsLoading = true);
    }
    try {
      final hints = await ref
          .read(wireGuardMutationsProvider)
          .endpointHints(tunnel: tunnel);
      _hintsInFlight = false;
      if (!mounted) return;
      setState(() {
        _hintsLoading = false;
        if (hints.isEmpty) return;
        _endpointHints = hints;
        // Also pick up the LAN IPv4 DNS default when the tunnel has no IPv4
        // server address (or the field is still empty).
        if (_dns.text.trim().isEmpty) {
          final lan = ref.read(wireGuardLanIpv4Provider).value;
          if (lan != null && lan.isNotEmpty) _dns.text = lan;
        }
        if (_endpoint.text.trim().isEmpty) {
          final port = tunnel.listenPort ?? _serverListenPort;
          _endpointSource = hints.first.source;
          _endpoint.text = formatWireGuardEndpoint(hints.first.host, port);
        }
      });
      _regenerateConfigNow();
    } catch (_) {
      // Hints are best-effort; manual entry always remains available.
      _hintsInFlight = false;
      if (mounted) {
        setState(() => _hintsLoading = false);
      }
    }
  }

  /// Derives the public key from [privateKey] and compares it with
  /// [expectedPublicKey]. Returns true/false when [expectedPublicKey] is
  /// known, null when it cannot be determined.
  Future<bool?> _privateKeyPairsWith(
    String privateKey,
    String? expectedPublicKey,
  ) async {
    final expected = _nonEmpty(expectedPublicKey);
    if (expected == null) return null;
    if (!isValidWireGuardKey(privateKey) || !isValidWireGuardKey(expected)) {
      return false;
    }
    if (privateKey.trim() == expected) return false;
    try {
      return await WireGuardKeyService.instance.keysPaired(
        privateKey: privateKey.trim(),
        publicKey: expected,
      );
    } catch (_) {
      // Derivation failed (low-order key, bad encoding): not paired.
      return false;
    }
  }

  static String? _nonEmpty(String? value) {
    final trimmed = value?.trim();
    return trimmed == null || trimmed.isEmpty ? null : trimmed;
  }

  /// Parses a wg-quick config into section-keyed field values so the screen
  /// can seed its export fields from the config handed over after an add.
  /// Returns null when [config] is null.
  Map<String, String>? _parseInitialConfig(String? config) {
    if (config == null) return null;
    final out = <String, String>{};
    for (final raw in config.split('\n')) {
      final line = raw.trim();
      final eq = line.indexOf('=');
      if (eq <= 0) continue;
      final key = line.substring(0, eq).trim();
      final value = line.substring(eq + 1).trim();
      if (value.isEmpty) continue;
      out[key] = value;
    }
    return out;
  }

  void _seedDefaults(
    WireGuardTunnelView tunnel,
    WireGuardPeerView? peer,
    WireGuardClientExport? export,
  ) {
    _serverPublicKey ??= tunnel.publicKey;
    if (_address.text.isEmpty) {
      final fromExport = export?.peerAddresses ?? const <String>[];
      final addresses = fromExport.isNotEmpty
          ? fromExport
          : peer != null
          ? WireGuardClientConfig.clientAddressesFromAllowedIps(peer.allowedIps)
          : const <String>[];
      if (addresses.isNotEmpty) _address.text = addresses.join(', ');
    }
    if (_allowedIps.text.isEmpty) {
      _allowedIps.text = wireGuardFullTunnelAllowedIps.join(', ');
    }
    if (_keepalive.text.isEmpty) _keepalive.text = '25';
    // The client doesn't need a local ListenPort; leave it empty unless the
    // user sets one (the server peer's endpoint_port is not a client
    // setting).
    if (_dns.text.isEmpty) {
      final routerIp = _routerLanAddress(tunnel);
      if (routerIp != null) _dns.text = routerIp;
    }
  }

  String? _routerLanAddress(WireGuardTunnelView tunnel) {
    for (final cidr in tunnel.addresses) {
      final ip = cidr.split('/').first;
      if (!ip.contains(':') && ip.isNotEmpty) return ip;
    }
    return null;
  }

  void _seedDefaultsFromConfig(Map<String, String> parsed) {
    _address.text = parsed['Address'] ?? _address.text;
    _dns.text = parsed['DNS'] ?? _dns.text;
    _endpoint.text = parsed['Endpoint'] ?? _endpoint.text;
    _allowedIps.text = parsed['AllowedIPs'] ?? _allowedIps.text;
    _keepalive.text = parsed['PersistentKeepalive'] ?? _keepalive.text;
    final listen = parsed['ListenPort'];
    if (listen != null) _listenPort.text = listen;
  }

  // -------------------------------------------------------------- validation

  // The validators live on the state and are re-run whenever the field
  // changes; the field error widgets are built from stable codes resolved to
  // localized text in `build` (not from the `context.l10n` extension getter,
  // which is captured once when the state is fields-initialized).

  String? _endpointErrorCode() {
    if (_endpoint.text.trim().isEmpty) return 'required';
    final endpoint = WireGuardEndpointInput.parse(
      _endpoint.text,
      fallbackPort: _serverListenPort,
    );
    return endpoint.isValid ? null : 'host';
  }

  String? _dnsErrorCode() {
    final dns = _dns.text.trim();
    if (dns.isEmpty) return null;
    for (final raw in parseWireGuardDnsList(dns)) {
      if (!isValidWireGuardDnsEntry(raw)) return 'host';
    }
    return null;
  }

  String? _addressErrorCode() {
    final raw = _address.text.trim();
    if (raw.isEmpty) return 'required';
    return invalidCidrIn(raw) == null ? null : 'cidr';
  }

  String? _allowedErrorCode() {
    final raw = _allowedIps.text.trim();
    if (raw.isEmpty) return 'required';
    return invalidCidrIn(raw) == null ? null : 'cidr';
  }

  String? _keepaliveErrorCode() =>
      isValidKeepalive(_keepalive.text) ? null : 'keepalive';

  String? _listenPortErrorCode() {
    final text = _listenPort.text.trim();
    if (text.isEmpty) return null;
    return isValidPort(text) ? null : 'port';
  }

  // NOTE: `context.l10n` is an extension getter on BuildContext that is
  // captured once at State field initialization (so after a locale change it
  // would keep the old strings). Resolve through `AppLocalizations.of` in the
  // build path so the current locale is always used.
  AppLocalizations _l10nOf(BuildContext context) =>
      AppLocalizations.of(context) ??
      lookupAppLocalizations(const Locale('en'));

  String? _resolveEndpointError(BuildContext context) {
    if (_endpointErrorCode() == null) return null;
    return _endpoint.text.trim().isEmpty
        ? _l10nOf(context).wireGuardEndpointRequired
        : _l10nOf(context).wireGuardInvalidHost;
  }

  String? _resolveDnsError(BuildContext context) =>
      _dnsErrorCode() == null ? null : _l10nOf(context).wireGuardInvalidHost;

  String? _resolveAddressError(BuildContext context) {
    final raw = _address.text.trim();
    if (raw.isEmpty) return _l10nOf(context).wireGuardAddressRequired;
    final invalid = invalidCidrIn(raw);
    return invalid == null
        ? null
        : _l10nOf(context).wireGuardInvalidCidr(invalid);
  }

  String? _resolveAllowedError(BuildContext context) {
    final raw = _allowedIps.text.trim();
    if (raw.isEmpty) return _l10nOf(context).wireGuardAddressRequired;
    final invalid = invalidCidrIn(raw);
    return invalid == null
        ? null
        : _l10nOf(context).wireGuardInvalidCidr(invalid);
  }

  String? _resolveKeepaliveError(BuildContext context) =>
      isValidKeepalive(_keepalive.text)
      ? null
      : _l10nOf(context).wireGuardInvalidKeepalive;

  String? _resolveListenPortError(BuildContext context) {
    final text = _listenPort.text.trim();
    if (text.isEmpty) return null;
    return isValidPort(text) ? null : _l10nOf(context).invalidPort;
  }

  bool get _baseConfigValid {
    final serverKey = _serverPublicKey?.trim() ?? '';
    final priv = _privateKey?.trim() ?? '';
    final psk = _presharedKey?.trim() ?? '';
    return isValidWireGuardKey(serverKey) &&
        isValidWireGuardKey(priv) &&
        (psk.isEmpty || isValidWireGuardKey(psk));
  }

  /// Whether every export field (including a valid, non-empty endpoint) is
  /// valid. The endpoint is always required: a client without an endpoint
  /// cannot connect, so no config/QR is built or revealed until one is
  /// present.
  bool get _exportValid =>
      _endpointErrorCode() == null &&
      _dnsErrorCode() == null &&
      _addressErrorCode() == null &&
      _allowedErrorCode() == null &&
      _keepaliveErrorCode() == null &&
      _listenPortErrorCode() == null;

  /// All conditions for showing the QR and config text: a valid key, valid
  /// export fields (including a valid endpoint) and the explicit reveal.
  bool get _canShowConfig =>
      _hasUsableKey && _baseConfigValid && _exportValid && _revealed;

  /// Localized problem text for the hidden/invalid config notice, or null
  /// when the fields are valid (or the endpoint hints are still loading, in
  /// which case the reveal gate explains instead of reporting an error).
  String? _invalidReason(BuildContext context) {
    if (!_baseConfigValid) return _l10nOf(context).wireGuardConfigInvalid;
    if (_exportValid) return null;
    if (_endpointFieldAbsent && _hintsLoading) return null;
    if (_endpointFieldAbsent) {
      return _l10nOf(context).wireGuardEndpointRequired;
    }
    return _l10nOf(context).wireGuardConfigInvalid;
  }

  bool get _endpointFieldAbsent => _endpoint.text.trim().isEmpty;

  String? _tryBuildConfig() {
    if (!_baseConfigValid || !_exportValid) return null;
    return _buildConfigNow();
  }

  String? _buildConfigNow() {
    final endpoint = WireGuardEndpointInput.parse(
      _endpoint.text,
      fallbackPort: _serverListenPort,
    );
    if (!endpoint.isValid) return null;
    final endpointHost = endpoint.host!;
    final endpointPort = endpoint.port!;
    final psk = _presharedKey?.trim() ?? '';
    final keepaliveText = _keepalive.text.trim().toLowerCase();
    int? keepalive;
    if (keepaliveText.isNotEmpty && keepaliveText != 'off') {
      final parsed = int.tryParse(keepaliveText);
      if (parsed == null || parsed < 0 || parsed > 65535) return null;
      if (parsed > 0) keepalive = parsed;
    }
    int? listenPort;
    final listenText = _listenPort.text.trim();
    if (listenText.isNotEmpty) {
      final parsed = int.tryParse(listenText);
      if (parsed == null || parsed < 1 || parsed > 65535) return null;
      listenPort = parsed;
    }
    final pskValue = psk.isEmpty ? null : psk;
    try {
      return WireGuardClientConfig.build(
        WireGuardClientConfigOptions(
          serverPublicKey: _serverPublicKey!.trim(),
          endpointHost: endpointHost,
          endpointPort: endpointPort,
          clientPrivateKey: _privateKey!.trim(),
          clientAddresses: parseCidrList(_address.text),
          clientAllowedIps: parseCidrList(_allowedIps.text),
          dns: parseWireGuardDnsList(_dns.text),
          clientKeepalive: keepalive,
          presharedKey: pskValue,
          listenPort: listenPort,
        ),
      );
    } catch (_) {
      return null;
    }
  }

  void _regenerateConfig() {
    if (!_exportValid || !_baseConfigValid) {
      // Invalidate immediately so a stale QR/config is never shown while a
      // field is wrong.
      if (_config != null) {
        setState(() => _config = null);
      } else {
        setState(() {});
      }
      return;
    }
    setState(() {});
    final generation = ++_generation;
    Future<void>.delayed(const Duration(milliseconds: 200), () {
      if (!mounted || generation != _generation) return;
      _regenerateConfigNow();
    });
  }

  /// Rebuilds config/QR synchronously (used for debounced regeneration and
  /// seeding paths).
  void _regenerateConfigNow() {
    if (!mounted) return;
    final config = _tryBuildConfig();
    if (config == null) {
      setState(() => _config = null);
      return;
    }
    setState(() => _config = config);
  }

  // ----------------------------------------------------------------- actions

  Future<void> _reveal() async {
    final l10n = context.l10n;
    if (!_baseConfigValid || !_hasUsableKey) {
      AdaptiveSnackBar.show(
        context,
        message: l10n.wireGuardConfigInvalid,
        type: AdaptiveSnackBarType.warning,
      );
      return;
    }
    if (!_exportValid) {
      AdaptiveSnackBar.show(
        context,
        message: _endpointFieldAbsent
            ? l10n.wireGuardEndpointRequired
            : l10n.wireGuardConfigInvalid,
        type: AdaptiveSnackBarType.warning,
      );
      return;
    }
    final confirmed = await AdaptiveAlertDialog.confirm(
      context: context,
      title: l10n.wireGuardRevealConfigTitle,
      message: l10n.wireGuardRevealConfigWarning,
      confirmLabel: l10n.wireGuardRevealAction,
      cancelLabel: l10n.cancel,
      destructive: false,
    );
    if (!confirmed || !mounted) return;
    setState(() {
      _revealed = true;
      _coverLatched = false;
    });
    _regenerateConfigNow();
    if (_config == null) {
      AdaptiveSnackBar.show(
        context,
        message: l10n.wireGuardConfigInvalid,
        type: AdaptiveSnackBarType.warning,
      );
    }
  }

  Future<void> _copyConfig() async {
    final config = _config;
    if (config == null || !_canShowConfig) return;
    final l10n = context.l10n;
    final confirmed = await AdaptiveAlertDialog.confirm(
      context: context,
      title: l10n.wireGuardCopyConfigTitle,
      message: l10n.wireGuardCopyConfigWarning,
      confirmLabel: l10n.copy,
      cancelLabel: l10n.cancel,
      destructive: false,
    );
    if (!confirmed || !mounted) return;
    await Clipboard.setData(ClipboardData(text: config));
    if (!mounted) return;
    AdaptiveSnackBar.show(
      context,
      message: l10n.copiedToClipboard(l10n.wireGuardConfigLabel),
    );
  }

  Future<void> _enterExistingKey() async {
    final l10n = context.l10n;
    final entered = await showAdaptiveFormSheet<String>(
      context: context,
      material: const AdaptiveFormMaterialPresentation.bottomSheet(),
      builder: (sheetContext) => const _EnterPrivateKeySheet(),
    );
    if (entered == null || !mounted) return;
    final key = entered.trim();
    if (!isValidWireGuardKey(key)) {
      AdaptiveSnackBar.show(
        context,
        message: l10n.wireGuardInvalidKey,
        type: AdaptiveSnackBarType.error,
      );
      return;
    }
    final peerPublicKey =
        _nonEmpty(_loadedPeer?.publicKey) ?? _nonEmpty(widget.peerPublicKey);
    final pairs = await _privateKeyPairsWith(key, peerPublicKey);
    if (!mounted) return;
    if (pairs == false) {
      // Inline mismatch in the missing-key state; a toast alone would time
      // out and leave no persistent explanation.
      setState(() {
        _keyMismatch = true;
        _mismatchDetail = l10n.wireGuardKeyPairMismatch;
      });
      return;
    }
    final tunnel = ref
        .read(wireGuardOverviewProvider)
        .value
        ?.byName(widget.tunnelName);
    setState(() {
      _privateKey = key;
      _presharedKey ??= null;
      _keyMismatch = false;
      _mismatchDetail = null;
      _keyUsable = true;
      _serverPublicKey ??= tunnel?.publicKey;
      _config = _tryBuildConfig();
      if (_endpoint.text.trim().isEmpty && tunnel != null) {
        _hintsLoading = true;
      }
    });
    if (_endpoint.text.trim().isEmpty && tunnel != null) {
      await _loadEndpointHints(tunnel);
    }
  }

  Future<void> _replaceKeys() async {
    final l10n = context.l10n;
    final tunnel = ref
        .read(wireGuardOverviewProvider)
        .value
        ?.byName(widget.tunnelName);
    final peer = _loadedPeer;
    if (tunnel == null || peer == null) return;
    final confirmed = await AdaptiveAlertDialog.confirm(
      context: context,
      title: l10n.wireGuardReplaceKeysTitle,
      message: l10n.wireGuardReplaceKeysWarning,
      confirmLabel: l10n.wireGuardReplaceKeys,
      cancelLabel: l10n.cancel,
      destructive: true,
    );
    if (!confirmed || !mounted) return;
    final mutations = ref.read(wireGuardMutationsProvider);
    final result = await mutations.updatePeer(
      tunnel,
      peer,
      const WireGuardPeerEdit(replaceKeys: true),
      context: context,
    );
    if (!mounted) return;
    invalidateAfterWireGuardChange(ref);
    if (result.failed) {
      AdaptiveSnackBar.show(
        context,
        message: result.message != null
            ? apiErrorText(context, result.message!)
            : l10n.wireGuardLoadFailed,
        type: AdaptiveSnackBarType.error,
      );
      return;
    }
    if (result.savedButInactive) {
      AdaptiveSnackBar.show(
        context,
        message: l10n.wireGuardSavedNotActive,
        type: AdaptiveSnackBarType.warning,
      );
      return;
    }
    await _loadKey();
  }

  // ------------------------------------------------------------------ build

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final grouped = PlatformUiCapabilities.isIOS
        ? CupertinoColors.systemGroupedBackground.resolveFrom(context)
        : null;
    // The parent may also restore the app lifecycle during a pump (e.g. the
    // test binding resets a synthetic lifecycle between runs); sync here so a
    // foreground binding never shows a stale cover.
    // Covered whenever the app is not in the foreground: the sensitive body
    // is not built underneath, so nothing leaks to the app switcher.
    final covered = !_isForeground;
    return AdaptiveLuciScaffold(
      backgroundColor: grouped,
      appBar: LuciAppBar(
        title: l10n.wireGuardClientConfig,
        showBack: true,
        backgroundColor: grouped?.withValues(alpha: 0.94),
      ),
      body: covered ? _privacyCoverBody(context) : _body(context),
    );
  }

  Widget _body(BuildContext context) {
    final l10n = context.l10n;
    if (_loading) {
      return ListView(
        padding: const EdgeInsets.all(LuciSpacing.md),
        children: const [LuciCardSkeleton(contentLines: 6)],
      );
    }
    final error = _error;
    if (error != null) {
      final String detail;
      if (error is StateError && error.message == 'tunnel-not-found') {
        detail = l10n.wireGuardTunnelNotFound(widget.tunnelName);
      } else if (error is StateError && error.message == 'missing-key') {
        detail = l10n.wireGuardMissingKey;
      } else {
        detail = apiErrorText(context, error);
      }
      return LuciMessageState(
        icon: Icons.error_outline,
        title: l10n.wireGuardClientConfigError,
        message: detail,
        action: l10n.retry,
        onAction: _loadKey,
      );
    }
    if (!_hasUsableKey) {
      return _missingKeyView(context);
    }
    final invalidReason = _invalidReason(context);
    final showConfig =
        _canShowConfig && invalidReason == null && _config != null;
    return ListView(
      padding: const EdgeInsets.only(bottom: LuciSpacing.xl),
      keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
      children: [
        if (widget.justAdded) _successBanner(context),
        _securityWarning(context),
        _missingKeyActionRow(context),
        if (!_revealed) ...[
          _revealCard(context, invalidReason: invalidReason),
          // While a field blocks the reveal (e.g. the endpoint is required
          // and no hints were available), keep the export fields reachable so
          // the user can fix the field without a dead end. They contain no
          // private-key material.
          if (invalidReason != null) _exportFields(context),
        ] else ...[
          if (showConfig) ...[
            _qrCard(context, _config!),
            _configTextCard(context, _config!),
          ] else
            Padding(
              padding: const EdgeInsets.fromLTRB(
                LuciSpacing.md,
                LuciSpacing.md,
                LuciSpacing.md,
                0,
              ),
              child: WireGuardNotice(
                key: const ValueKey('wireguard-config-invalid'),
                text: invalidReason ?? l10n.wireGuardConfigInvalid,
                kind: WireGuardNoticeKind.warning,
              ),
            ),
          _exportFields(context),
        ],
      ],
    );
  }

  /// Secondary actions available regardless of the reveal state: reopen the
  /// peer editor (enter/replace keys) or return to the previous screen.
  Widget _missingKeyActionRow(BuildContext context) {
    final l10n = context.l10n;
    final peer = _loadedPeer;
    return Padding(
      padding: const EdgeInsets.fromLTRB(
        LuciSpacing.md,
        LuciSpacing.sm,
        LuciSpacing.md,
        LuciSpacing.xs,
      ),
      child: Wrap(
        spacing: LuciSpacing.sm,
        runSpacing: LuciSpacing.xs,
        children: [
          if (peer != null)
            AdaptiveButton(
              key: const ValueKey('wireguard-replace-keys-sheet'),
              onPressed: _replaceKeys,
              label: l10n.wireGuardReplaceKeys,
              style: AdaptiveButtonStyle.tinted,
              color: Theme.of(context).colorScheme.error,
              size: AdaptiveButtonSize.small,
              minSize: const Size(48, 48),
            ),
          AdaptiveButton(
            onPressed: () => Navigator.of(context).maybePop(),
            label: l10n.back,
            style: AdaptiveButtonStyle.plain,
            size: AdaptiveButtonSize.small,
            minSize: const Size(48, 48),
          ),
        ],
      ),
    );
  }

  Widget _successBanner(BuildContext context) {
    final l10n = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final oneTime = widget.oneTimeConfig;
    return Container(
      margin: const EdgeInsets.fromLTRB(
        LuciSpacing.md,
        LuciSpacing.sm,
        LuciSpacing.md,
        0,
      ),
      padding: const EdgeInsets.all(LuciSpacing.sm + 4),
      decoration: BoxDecoration(
        color: scheme.primaryContainer,
        borderRadius: BorderRadius.circular(12),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.check_circle, size: 20, color: scheme.onPrimaryContainer),
          const SizedBox(width: LuciSpacing.sm),
          Expanded(
            child: Text(
              oneTime
                  ? l10n.wireGuardClientAddedOneTime
                  : l10n.wireGuardClientReady,
              style: LuciTextStyles.detailValue(context)
                  .copyWith(color: scheme.onPrimaryContainer),
            ),
          ),
        ],
      ),
    );
  }

  Widget _revealCard(BuildContext context, {String? invalidReason}) {
    final l10n = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    return Padding(
      padding: const EdgeInsets.fromLTRB(
        LuciSpacing.md,
        LuciSpacing.md,
        LuciSpacing.md,
        0,
      ),
      child: Semantics(
        container: true,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Container(
              padding: const EdgeInsets.all(LuciSpacing.md),
              decoration: BoxDecoration(
                color: scheme.surfaceContainerHighest,
                borderRadius: BorderRadius.circular(12),
              ),
              child: Column(
                children: [
                  Icon(
                    Icons.qr_code_2,
                    size: 48,
                    color: scheme.onSurfaceVariant,
                  ),
                  const SizedBox(height: LuciSpacing.sm),
                  Text(
                    invalidReason ?? l10n.wireGuardConfigHiddenHint,
                    textAlign: TextAlign.center,
                    style: LuciTextStyles.cardSubtitle(context),
                  ),
                ],
              ),
            ),
            const SizedBox(height: LuciSpacing.sm),
            AdaptiveButton(
              key: const ValueKey('wireguard-reveal-config'),
              // The reveal button is always tappable: tapping with an invalid
              // or missing field explains why instead of being a dead
              // control, and the field remains editable below.
              onPressed: _reveal,
              label: l10n.wireGuardRevealConfig,
              materialIcon: Icons.visibility_outlined,
              sfSymbol: const SFSymbol('eye'),
              style: AdaptiveButtonStyle.filled,
              minSize: const Size(48, 48),
            ),
            if (widget.oneTimeConfig) ...[
              const SizedBox(height: LuciSpacing.sm),
              AdaptiveButton(
                onPressed: _enterExistingKey,
                label: l10n.wireGuardEnterPrivateKeyInstead,
                style: AdaptiveButtonStyle.plain,
                minSize: const Size(48, 48),
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _securityWarning(BuildContext context) {
    final l10n = context.l10n;
    return Padding(
      padding: const EdgeInsets.fromLTRB(
        LuciSpacing.md,
        LuciSpacing.sm,
        LuciSpacing.md,
        0,
      ),
      child: WireGuardNotice(
        text: l10n.wireGuardPrivateKeyWarning,
        kind: WireGuardNoticeKind.warning,
      ),
    );
  }

  Widget _qrCard(BuildContext context, String config) {
    final l10n = context.l10n;
    return Padding(
      padding: const EdgeInsets.fromLTRB(
        LuciSpacing.md,
        LuciSpacing.md,
        LuciSpacing.md,
        0,
      ),
      child: Column(
        children: [
          Center(
            child: Semantics(
              button: true,
              label: l10n.wireGuardConfigOpenQr,
              child: GestureDetector(
                onTap: _showEnlargedQr,
                child: InteractiveViewer(
                  minScale: 1,
                  maxScale: 3,
                  child: WireGuardQrCode(
                    data: config,
                    size: 240,
                    semanticLabel: l10n.wireGuardQrSemantics,
                  ),
                ),
              ),
            ),
          ),
          const SizedBox(height: LuciSpacing.sm),
          Text(
            l10n.wireGuardQrHint,
            textAlign: TextAlign.center,
            style: LuciTextStyles.cardSubtitle(context),
          ),
          const SizedBox(height: 2),
          Text(
            l10n.wireGuardQrEnlargeHint,
            textAlign: TextAlign.center,
            style: LuciTextStyles.detailLabel(context),
          ),
        ],
      ),
    );
  }

  Future<void> _showEnlargedQr() async {
    final l10n = context.l10n;
    await AdaptiveAlertDialog.show(
      context: context,
      title: l10n.wireGuardQrEnlargeTitle,
      message: l10n.wireGuardQrHint,
      actions: [
        AlertAction(
          title: l10n.close,
          style: AlertActionStyle.primary,
          onPressed: () {},
        ),
      ],
    );
  }

  Widget _exportFields(BuildContext context) {
    final l10n = context.l10n;
    final endpointError = _resolveEndpointError(context);
    final dnsError = _resolveDnsError(context);
    final addressError = _resolveAddressError(context);
    final allowedError = _resolveAllowedError(context);
    final keepaliveError = _resolveKeepaliveError(context);
    final listenPortError = _resolveListenPortError(context);
    final hints = _endpointHints;
    return Padding(
      padding: const EdgeInsets.fromLTRB(
        LuciSpacing.md,
        LuciSpacing.lg,
        LuciSpacing.md,
        0,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            l10n.wireGuardExportOptions,
            style: LuciTextStyles.sectionHeader(context),
          ),
          const SizedBox(height: LuciSpacing.xs),
          Text(
            l10n.wireGuardExportOptionsHint,
            style: LuciTextStyles.cardSubtitle(context),
          ),
          const SizedBox(height: LuciSpacing.sm),
          if (hints.isNotEmpty) ...[
            Wrap(
              spacing: LuciSpacing.xs,
              runSpacing: LuciSpacing.xs,
              children: [
                for (final hint in hints)
                  AdaptiveButton(
                    label: hint.host,
                    style: _endpointSource == hint.source
                        ? AdaptiveButtonStyle.filled
                        : AdaptiveButtonStyle.tinted,
                    size: AdaptiveButtonSize.small,
                    semanticLabel:
                        '${_sourceLabel(context, hint.source)}: '
                        '${hint.host}',
                    minSize: const Size(48, 48),
                    onPressed: () => _applyEndpointHint(hint.source, hint.host),
                  ),
                AdaptiveButton(
                  label: l10n.wireGuardManualEndpoint,
                  style: _endpointSource == 'manual'
                      ? AdaptiveButtonStyle.filled
                      : AdaptiveButtonStyle.tinted,
                  size: AdaptiveButtonSize.small,
                  minSize: const Size(48, 48),
                  onPressed: () => _applyEndpointHint(
                    'manual',
                    WireGuardEndpointInput.parse(_endpoint.text).host ?? '',
                  ),
                ),
              ],
            ),
            const SizedBox(height: LuciSpacing.sm),
          ],
          AdaptiveForm(
            sections: [
              AdaptiveFormSection(
                children: [
                  AdaptiveFormTextField(
                    label: l10n.endpoint,
                    controller: _endpoint,
                    placeholder: l10n.wireGuardEndpointHostHint,
                    helper: l10n.wireGuardEndpointHostHint,
                    error: endpointError,
                    autocorrect: false,
                    enableSuggestions: false,
                    onChanged: (_) {
                      _endpointSource = 'manual';
                      _regenerateConfig();
                    },
                  ),
                  AdaptiveFormTextField(
                    label: l10n.dns,
                    controller: _dns,
                    placeholder: l10n.wireGuardDnsHint,
                    helper: l10n.wireGuardDnsHelper,
                    error: dnsError,
                    autocorrect: false,
                    enableSuggestions: false,
                    onChanged: (_) => _regenerateConfig(),
                  ),
                  AdaptiveFormTextField(
                    label: l10n.wireGuardClientAddress,
                    controller: _address,
                    placeholder: l10n.wireGuardTunnelAddressHint,
                    error: addressError,
                    autocorrect: false,
                    enableSuggestions: false,
                    onChanged: (_) => _regenerateConfig(),
                  ),
                  AdaptiveFormTextField(
                    label: l10n.wireGuardClientAllowedIps,
                    controller: _allowedIps,
                    placeholder: l10n.wireGuardAllowedIpsHint,
                    error: allowedError,
                    autocorrect: false,
                    enableSuggestions: false,
                    onChanged: (_) => _regenerateConfig(),
                  ),
                  AdaptiveFormTextField(
                    label: l10n.persistentKeepalive,
                    controller: _keepalive,
                    placeholder: l10n.wireGuardKeepaliveOffHint,
                    keyboardType: numericAddressKeyboard,
                    error: keepaliveError,
                    onChanged: (_) => _regenerateConfig(),
                  ),
                  AdaptiveFormTextField(
                    label: l10n.listenPort,
                    controller: _listenPort,
                    placeholder: l10n.wireGuardOptional,
                    helper: l10n.wireGuardClientListenPortHint,
                    keyboardType: numericAddressKeyboard,
                    error: listenPortError,
                    onChanged: (_) => _regenerateConfig(),
                  ),
                ],
              ),
            ],
          ),
        ],
      ),
    );
  }

  void _applyEndpointHint(String source, String host) {
    if (host.isEmpty) return;
    setState(() {
      _endpointSource = source;
      final port =
          WireGuardEndpointInput.parse(
            _endpoint.text,
            fallbackPort: _serverListenPort,
          ).port ??
          _serverListenPort;
      _endpoint.text = formatWireGuardEndpoint(host, port);
    });
    _regenerateConfigNow();
  }

  String _sourceLabel(BuildContext context, String source) {
    final l10n = context.l10n;
    return switch (source) {
      'ddns' => l10n.wireGuardEndpointSourceDdns,
      'hostname' => l10n.wireGuardEndpointSourceHostname,
      'wan' => l10n.wireGuardEndpointSourceWan,
      'wan6' => l10n.wireGuardEndpointSourceWan6,
      _ => l10n.wireGuardManualEndpoint,
    };
  }

  Widget _configTextCard(BuildContext context, String config) {
    final l10n = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    return Padding(
      padding: const EdgeInsets.fromLTRB(
        LuciSpacing.md,
        LuciSpacing.lg,
        LuciSpacing.md,
        0,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: LuciSpacing.xs,
            runSpacing: LuciSpacing.xs,
            children: [
              Text(
                l10n.wireGuardConfigLabel,
                style: LuciTextStyles.sectionHeader(context),
              ),
              AdaptiveButton(
                key: const ValueKey('wireguard-copy-config'),
                onPressed: _canShowConfig ? _copyConfig : null,
                label: l10n.wireGuardCopyConfig,
                style: AdaptiveButtonStyle.plain,
                size: AdaptiveButtonSize.small,
                minSize: const Size(48, 48),
              ),
            ],
          ),
          const SizedBox(height: LuciSpacing.sm),
          Container(
            padding: const EdgeInsets.all(LuciSpacing.md),
            decoration: BoxDecoration(
              color: scheme.surfaceContainerHighest,
              borderRadius: BorderRadius.circular(12),
            ),
            child: AdaptiveSelectableText(
              config,
              style: const TextStyle(
                fontFamily: 'monospace',
                fontSize: 13,
                height: 1.4,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _missingKeyView(BuildContext context) {
    final l10n = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final mismatch = _keyMismatch;
    final canReplace = _loadedPeer != null;
    return ListView(
      padding: const EdgeInsets.all(LuciSpacing.md),
      children: [
        _securityWarning(context),
        const SizedBox(height: LuciSpacing.md),
        Semantics(
          container: true,
          child: Column(
            children: [
              Icon(Icons.key_off_outlined, size: 48, color: scheme.outline),
              const SizedBox(height: LuciSpacing.md),
              Text(
                l10n.wireGuardMissingKeyTitle,
                textAlign: TextAlign.center,
                style: LuciTextStyles.cardTitle(context),
              ),
              const SizedBox(height: LuciSpacing.sm),
              Text(
                mismatch
                    ? (_mismatchDetail ?? l10n.wireGuardConfigKeyMismatch)
                    : l10n.wireGuardMissingKeyHint,
                textAlign: TextAlign.center,
                style: LuciTextStyles.cardSubtitle(context),
              ),
              const SizedBox(height: LuciSpacing.md),
              AdaptiveButton(
                key: const ValueKey('wireguard-enter-existing-key'),
                onPressed: _enterExistingKey,
                label: l10n.wireGuardEnterKeyAction,
                materialIcon: Icons.key_outlined,
                sfSymbol: const SFSymbol('key'),
                style: AdaptiveButtonStyle.filled,
                minSize: const Size(48, 48),
              ),
              const SizedBox(height: LuciSpacing.sm),
              if (canReplace)
                AdaptiveButton(
                  key: const ValueKey('wireguard-replace-keys'),
                  onPressed: _replaceKeys,
                  label: l10n.wireGuardReplaceKeys,
                  style: AdaptiveButtonStyle.tinted,
                  color: scheme.error,
                  minSize: const Size(48, 48),
                ),
              const SizedBox(height: LuciSpacing.sm),
              AdaptiveButton(
                onPressed: () => Navigator.of(context).maybePop(),
                label: l10n.back,
                style: AdaptiveButtonStyle.plain,
                minSize: const Size(48, 48),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

/// Parses an endpoint field: `host:port`, `[IPv6]:port`, a bare IPv6 literal
/// (with the fallback port) or `host:port` with a forced port. Validation
/// rejects malformed forms instead of silently truncating.
@immutable
class WireGuardEndpointInput {
  const WireGuardEndpointInput._({required this.isValid, this.host, this.port});

  factory WireGuardEndpointInput.parse(String raw, {int? fallbackPort}) {
    final text = raw.trim();
    if (text.isEmpty) return const WireGuardEndpointInput._(isValid: false);
    if (text.startsWith('[')) {
      final close = text.indexOf(']');
      if (close <= 1) {
        return const WireGuardEndpointInput._(isValid: false);
      }
      final host = text.substring(1, close);
      if (!isIpv6(host)) {
        return const WireGuardEndpointInput._(isValid: false);
      }
      final rest = text.substring(close + 1);
      if (rest.isEmpty) {
        if (fallbackPort == null || !isValidPort('$fallbackPort')) {
          return const WireGuardEndpointInput._(isValid: false);
        }
        return WireGuardEndpointInput._(
          isValid: true,
          host: host,
          port: fallbackPort,
        );
      }
      if (!rest.startsWith(':')) {
        return const WireGuardEndpointInput._(isValid: false);
      }
      final portText = rest.substring(1);
      if (!isValidPort(portText)) {
        return const WireGuardEndpointInput._(isValid: false);
      }
      return WireGuardEndpointInput._(
        isValid: true,
        host: host,
        port: int.parse(portText),
      );
    }
    final colons = ':'.allMatches(text).length;
    if (colons == 0) {
      if (!isValidEndpointHost(text)) {
        return const WireGuardEndpointInput._(isValid: false);
      }
      if (fallbackPort != null) {
        if (!isValidPort('$fallbackPort')) {
          return const WireGuardEndpointInput._(isValid: false);
        }
        return WireGuardEndpointInput._(
          isValid: true,
          host: text,
          port: fallbackPort,
        );
      }
      return const WireGuardEndpointInput._(isValid: false);
    }
    if (colons == 1) {
      final idx = text.indexOf(':');
      final host = text.substring(0, idx);
      final port = text.substring(idx + 1);
      if (!isValidEndpointHost(host) || !isValidPort(port)) {
        return const WireGuardEndpointInput._(isValid: false);
      }
      return WireGuardEndpointInput._(
        isValid: true,
        host: host,
        port: int.parse(port),
      );
    }
    // Multiple colons: only a bare IPv6 literal is acceptable (fallback
    // port), anything else (e.g. a bad host:port or unbracketed IPv6:port)
    // is rejected.
    if (isIpv6(text)) {
      if (fallbackPort != null) {
        if (!isValidPort('$fallbackPort')) {
          return const WireGuardEndpointInput._(isValid: false);
        }
        return WireGuardEndpointInput._(
          isValid: true,
          host: text,
          port: fallbackPort,
        );
      }
      return const WireGuardEndpointInput._(isValid: false);
    }
    return const WireGuardEndpointInput._(isValid: false);
  }

  final bool isValid;
  final String? host;
  final int? port;
}

/// Sheet used to enter an existing client private key without leaving the
/// config screen (when the stored key is missing or mismatched).
class _EnterPrivateKeySheet extends StatefulWidget {
  const _EnterPrivateKeySheet();

  @override
  State<_EnterPrivateKeySheet> createState() => _EnterPrivateKeySheetState();
}

class _EnterPrivateKeySheetState extends State<_EnterPrivateKeySheet> {
  bool _obscure = true;
  final _controller = TextEditingController();

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final text = _controller.text.trim();
    final error = text.isEmpty || isValidWireGuardKey(text)
        ? null
        : l10n.wireGuardInvalidKey;
    return AdaptiveFormSheet(
      title: l10n.wireGuardEnterKeyTitle,
      cancelLabel: l10n.cancel,
      confirmLabel: l10n.wireGuardEnterKeyAction,
      onConfirm: isValidWireGuardKey(text)
          ? () => Navigator.of(context).pop(_controller.text)
          : null,
      grouped: true,
      child: AdaptiveForm(
        sections: [
          AdaptiveFormSection(
            footer: l10n.wireGuardExistingPrivateKeyHint,
            children: [
              AdaptiveFormTextField(
                label: l10n.wireGuardExistingPrivateKey,
                controller: _controller,
                placeholder: l10n.wireGuardPrivateKeyHint,
                helper: l10n.wireGuardExistingPrivateKeyHint,
                error: error,
                obscureText: _obscure,
                autocorrect: false,
                enableSuggestions: false,
                onChanged: (_) => setState(() {}),
                suffix: AdaptiveObscureToggle(
                  obscured: _obscure,
                  onPressed: () => setState(() => _obscure = !_obscure),
                  semanticLabel: _obscure
                      ? l10n.showPassword
                      : l10n.hidePassword,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
