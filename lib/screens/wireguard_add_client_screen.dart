import 'package:flutter/widgets.dart';

import 'package:luci_mobile/design/luci_design_system.dart';
import 'package:luci_mobile/l10n/luci_localizations.dart';
import 'package:luci_mobile/services/wireguard_client_config.dart';
import 'package:luci_mobile/services/wireguard_validators.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/state/wireguard_ui.dart';
import 'package:luci_mobile/utils/keyboards.dart';
import 'package:luci_mobile/widgets/platform_ui/platform_ui.dart';

/// How the client's AllowedIPs are chosen.
enum _AllowedIpsMode { full, split }

/// Add-client wizard: name, tunnel address, DNS, client AllowedIPs, public
/// endpoint, keepalive, optional preshared key, and whether to keep the
/// client private key on the router.
///
/// Shows as an adaptive form sheet. Completes with [WireGuardAddClientPlan] plus
/// the chosen endpoint (used to build the client config) when valid; the
/// caller performs the apply and activation, and only opens the config/QR
/// screen after both succeeded.
@immutable
class WireGuardAddClientPlan {
  const WireGuardAddClientPlan({
    required this.client,
    required this.endpointHost,
    required this.endpointPort,
    required this.dns,
    required this.clientAllowedIps,
    this.clientKeepalive,
    this.clientAddresses = const [],
    this.clientListenPort,
  });

  final WireGuardNewClient client;

  /// Public endpoint the client will connect to.
  final String endpointHost;
  final int endpointPort;

  /// DNS servers for the generated client config (editable there too).
  final String dns;

  /// Client-side AllowedIPs: full tunnel or split list.
  final List<String> clientAllowedIps;

  /// Client-side PersistentKeepalive (independent of the server-side peer
  /// keepalive).
  final int? clientKeepalive;

  /// Client `Address` entries (e.g. `10.10.0.2/24`). When empty the adapter
  /// derives them from the host entries of the peer's `allowedIps`.
  final List<String> clientAddresses;

  /// Optional client `ListenPort` (null omits the line).
  final int? clientListenPort;
}

class WireGuardAddClientSheet extends StatefulWidget {
  const WireGuardAddClientSheet({
    super.key,
    required this.tunnel,
    required this.endpointHints,
    required this.suggestedAddress,
    required this.suggestedDns,
  });

  final WireGuardTunnel tunnel;

  /// Endpoint host hints, ordered ddns -> hostname -> WAN -> WAN6.
  final List<({String source, String host})> endpointHints;

  /// Auto-suggested next free client address (`10.10.0.2/32`), or null.
  final String? suggestedAddress;

  /// Best-effort default DNS, or empty.
  final String suggestedDns;

  @override
  State<WireGuardAddClientSheet> createState() =>
      _WireGuardAddClientSheetState();
}

class _WireGuardAddClientSheetState extends State<WireGuardAddClientSheet> {
  late final TextEditingController _name;
  late final TextEditingController _address;
  late final TextEditingController _dns;
  late final TextEditingController _splitAllowedIps;
  late final TextEditingController _endpointHost;
  late final TextEditingController _endpointPort;
  late final TextEditingController _keepalive;
  late final TextEditingController _presharedKey;
  late final TextEditingController _listenPort;

  _AllowedIpsMode _allowedIpsMode = _AllowedIpsMode.full;
  bool _keepPrivateKey = true;
  bool _obscurePsk = true;
  String _endpointSource = 'manual';

  @override
  void initState() {
    super.initState();
    final hints = widget.endpointHints;
    final firstHint = hints.isEmpty ? null : hints.first;
    _name = TextEditingController();
    _address = TextEditingController(text: widget.suggestedAddress ?? '');
    _dns = TextEditingController(text: widget.suggestedDns);
    _splitAllowedIps = TextEditingController(
      text: _defaultSplitAllowedIps(widget.tunnel),
    );
    _endpointHost = TextEditingController(text: firstHint?.host ?? '');
    _endpointSource = firstHint?.source ?? 'manual';
    final port = widget.tunnel.listenPort ?? 51820;
    _endpointPort = TextEditingController(text: '$port');
    _keepalive = TextEditingController(text: '25');
    _presharedKey = TextEditingController();
    _listenPort = TextEditingController();
  }

  /// A sensible split-tunnel preset: only the tunnel's own subnet (server
  /// side) is routed by the client. The advertisement is broad enough to keep
  /// the tunnel useful without touching the default route.
  static String _defaultSplitAllowedIps(WireGuardTunnel tunnel) {
    final parts = <String>[];
    for (final cidr in tunnel.addresses) {
      final slash = cidr.indexOf('/');
      if (slash <= 0) continue;
      final prefix = int.tryParse(cidr.substring(slash + 1));
      if (prefix == null) continue;
      final host = cidr.substring(0, slash);
      if (host.contains(':')) {
        // Keep IPv6 subnets as-is (assumes network-aligned config).
        parts.add(cidr);
        continue;
      }
      final octets = host.split('.');
      if (octets.length != 4) {
        parts.add(cidr);
        continue;
      }
      final addr =
          (int.parse(octets[0]) << 24) |
          (int.parse(octets[1]) << 16) |
          (int.parse(octets[2]) << 8) |
          int.parse(octets[3]);
      final mask = prefix == 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF;
      final net = addr & mask;
      parts.add(
        '${(net >> 24) & 0xFF}.${(net >> 16) & 0xFF}.'
        '${(net >> 8) & 0xFF}.${net & 0xFF}/$prefix',
      );
    }
    return parts.join(', ');
  }

  @override
  void dispose() {
    _name.dispose();
    _address.dispose();
    _dns.dispose();
    _splitAllowedIps.dispose();
    _endpointHost.dispose();
    _endpointPort.dispose();
    _keepalive.dispose();
    _presharedKey.dispose();
    _listenPort.dispose();
    super.dispose();
  }

  String? _errorName(BuildContext context) {
    if (_name.text.trim().isEmpty) {
      return context.l10n.wireGuardClientNameRequired;
    }
    return null;
  }

  String? _errorAddress(BuildContext context) {
    final invalid = invalidCidrIn(_address.text);
    if (invalid != null) return context.l10n.wireGuardInvalidCidr(invalid);
    if (_address.text.trim().isEmpty) {
      return context.l10n.wireGuardAddressRequired;
    }
    return null;
  }

  String? _errorDns(BuildContext context) {
    final raw = _dns.text.trim();
    if (raw.isEmpty) return null;
    for (final entry in parseWireGuardDnsList(raw)) {
      if (!isValidWireGuardDnsEntry(entry)) {
        return context.l10n.wireGuardInvalidHost;
      }
    }
    return null;
  }

  String? _errorSplit(BuildContext context) {
    if (_allowedIpsMode != _AllowedIpsMode.split) return null;
    final entries = parseCidrList(_splitAllowedIps.text);
    if (entries.isEmpty) return context.l10n.wireGuardAddressRequired;
    for (final entry in entries) {
      final slash = entry.indexOf('/');
      final host = slash <= 0 ? entry : entry.substring(0, slash).trim();
      if (!isValidCidr(entry)) return context.l10n.wireGuardInvalidCidr(entry);
      // A client AllowedIPs prefix belongs on the network, not the router's
      // host address (wg-quick rejects host bits set).
      if (isIpv6(host)) continue;
      final parts = host.split('.');
      if (parts.length != 4) continue;
      final prefix = int.tryParse(entry.substring(slash + 1));
      if (prefix == null || prefix >= 32) continue;
      final addr =
          (int.parse(parts[0]) << 24) |
          (int.parse(parts[1]) << 16) |
          (int.parse(parts[2]) << 8) |
          int.parse(parts[3]);
      final mask = prefix == 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF;
      if ((addr & mask) != addr) {
        return context.l10n.wireGuardInvalidCidr(entry);
      }
    }
    return null;
  }

  String? _errorEndpointHost(BuildContext context) {
    final text = _endpointHost.text.trim();
    if (text.isEmpty) {
      return context.l10n.wireGuardEndpointRequired;
    }
    // Accept a bracketed IPv6 literal as the endpoint host (the adapter
    // normalises the brackets away); a host:port must use the port field.
    final bare = text.startsWith('[') && text.endsWith(']')
        ? text.substring(1, text.length - 1).trim()
        : text;
    if (bare.contains(']') || bare.contains('[')) {
      return context.l10n.wireGuardInvalidHost;
    }
    return isValidEndpointHost(bare) ? null : context.l10n.wireGuardInvalidHost;
  }

  String? _errorEndpointPort(BuildContext context) =>
      isValidPort(_endpointPort.text) ? null : context.l10n.invalidPort;

  String? _errorKeepalive(BuildContext context) =>
      isValidKeepalive(_keepalive.text)
      ? null
      : context.l10n.wireGuardInvalidKeepalive;

  String? _errorPsk(BuildContext context) {
    final text = _presharedKey.text.trim();
    if (text.isEmpty) return null;
    return isValidWireGuardKey(text) ? null : context.l10n.wireGuardInvalidKey;
  }

  String? _errorListenPort(BuildContext context) {
    final text = _listenPort.text.trim();
    if (text.isEmpty) return null;
    return isValidPort(text) ? null : context.l10n.invalidPort;
  }

  bool get _valid =>
      _errorName(context) == null &&
      _errorAddress(context) == null &&
      _errorDns(context) == null &&
      _errorSplit(context) == null &&
      _errorEndpointHost(context) == null &&
      _errorEndpointPort(context) == null &&
      _errorKeepalive(context) == null &&
      _errorPsk(context) == null &&
      _errorListenPort(context) == null;

  List<String> get _clientAllowedIps => _allowedIpsMode == _AllowedIpsMode.full
      ? wireGuardFullTunnelAllowedIps
      : parseCidrList(_splitAllowedIps.text);

  void _save() {
    if (!_valid) return;
    final keepaliveText = _keepalive.text.trim().toLowerCase();
    final clientKeepalive = keepaliveText.isEmpty || keepaliveText == 'off'
        ? 0
        : int.tryParse(keepaliveText) ?? 0;
    final psk = _presharedKey.text.trim();
    final address = parseCidrList(_address.text);
    final listenText = _listenPort.text.trim();
    final listenPort = listenText.isEmpty ? null : int.tryParse(listenText);
    final plan = WireGuardAddClientPlan(
      client: WireGuardNewClient(
        description: _name.text.trim(),
        allowedIps: address,
        // The public endpoint below is the server endpoint for the client
        // config/QR only; the server-side peer is not given an endpoint
        // option (that would be the roaming client's observed address).
        endpointHost: _endpointHost.text.trim(),
        endpointPort: int.tryParse(_endpointPort.text.trim()) ?? 51820,
        // Server-side peer keepalive is null/off; client keepalive is a
        // separate export setting below.
        keepalive: null,
        presharedKey: psk.isEmpty ? null : psk,
        keepPrivateKey: _keepPrivateKey,
      ),
      endpointHost: _endpointHost.text.trim(),
      endpointPort: int.tryParse(_endpointPort.text.trim()) ?? 51820,
      dns: _dns.text.trim(),
      clientAllowedIps: _clientAllowedIps,
      clientKeepalive: clientKeepalive == 0 ? null : clientKeepalive,
      clientListenPort: listenPort,
    );
    Navigator.of(context).pop(plan);
  }

  void _applyHint(String source, String host) {
    setState(() {
      _endpointSource = source;
      if (host.isNotEmpty) _endpointHost.text = host;
    });
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final hints = widget.endpointHints;
    return AdaptiveFormSheet(
      title: l10n.wireGuardAddClient,
      subtitle: widget.tunnel.name,
      cancelLabel: l10n.cancel,
      confirmLabel: l10n.wireGuardAddClient,
      onConfirm: _valid ? _save : null,
      grouped: true,
      child: AdaptiveForm(
        sections: [
          AdaptiveFormSection(
            header: l10n.wireGuardClient,
            children: [
              AdaptiveFormTextField(
                label: l10n.wireGuardClientName,
                controller: _name,
                placeholder: l10n.wireGuardClientNameHint,
                error: _name.text.isEmpty ? null : _errorName(context),
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormTextField(
                label: l10n.wireGuardTunnelAddress,
                controller: _address,
                placeholder: l10n.wireGuardTunnelAddressHint,
                helper: widget.suggestedAddress == null
                    ? l10n.wireGuardAddressesHelper
                    : l10n.wireGuardTunnelAddressHelper(
                        widget.suggestedAddress!,
                      ),
                error: _address.text.isEmpty ? null : _errorAddress(context),
                autocorrect: false,
                enableSuggestions: false,
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormTextField(
                label: l10n.dns,
                controller: _dns,
                placeholder: l10n.wireGuardDnsHint,
                helper: l10n.wireGuardDnsHelper,
                error: _errorDns(context),
                autocorrect: false,
                enableSuggestions: false,
                onChanged: (_) => setState(() {}),
              ),
            ],
          ),
          AdaptiveFormSection(
            header: l10n.wireGuardClientAllowedIps,
            children: [
              AdaptiveFormSwitch(
                label: l10n.wireGuardFullTunnel,
                value: _allowedIpsMode == _AllowedIpsMode.full,
                description: l10n.wireGuardFullTunnelHint,
                onChanged: (v) => setState(
                  () => _allowedIpsMode = v
                      ? _AllowedIpsMode.full
                      : _AllowedIpsMode.split,
                ),
              ),
              if (_allowedIpsMode == _AllowedIpsMode.split)
                AdaptiveFormTextField(
                  label: l10n.allowedIps,
                  controller: _splitAllowedIps,
                  placeholder: l10n.wireGuardAllowedIpsHint,
                  error: _errorSplit(context),
                  autocorrect: false,
                  enableSuggestions: false,
                  onChanged: (_) => setState(() {}),
                ),
            ],
          ),
          AdaptiveFormSection(
            header: l10n.wireGuardPublicEndpoint,
            footer: l10n.wireGuardPublicEndpointHint,
            children: [
              if (hints.isNotEmpty)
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
                            '${_sourceLabel(context, hint.source)}: ${hint.host}',
                        minSize: const Size(48, 48),
                        onPressed: () => _applyHint(hint.source, hint.host),
                      ),
                    AdaptiveButton(
                      label: l10n.wireGuardManualEndpoint,
                      style: _endpointSource == 'manual'
                          ? AdaptiveButtonStyle.filled
                          : AdaptiveButtonStyle.tinted,
                      size: AdaptiveButtonSize.small,
                      minSize: const Size(48, 48),
                      onPressed: () => _applyHint('manual', _endpointHost.text),
                    ),
                  ],
                ),
              AdaptiveFormTextField(
                label: l10n.endpoint,
                controller: _endpointHost,
                placeholder: l10n.wireGuardEndpointHostHint,
                error: _endpointHost.text.isEmpty
                    ? (_endpointSource == 'manual'
                          ? _errorEndpointHost(context)
                          : null)
                    : _errorEndpointHost(context),
                autocorrect: false,
                enableSuggestions: false,
                onChanged: (_) {
                  _endpointSource = 'manual';
                  setState(() {});
                },
              ),
              AdaptiveFormTextField(
                label: l10n.port,
                controller: _endpointPort,
                keyboardType: numericAddressKeyboard,
                error: _errorEndpointPort(context),
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormTextField(
                label: l10n.wireGuardClientKeepalive,
                controller: _keepalive,
                placeholder: l10n.wireGuardKeepaliveOffHint,
                keyboardType: numericAddressKeyboard,
                error: _errorKeepalive(context),
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormTextField(
                label: l10n.wireGuardClientListenPort,
                controller: _listenPort,
                placeholder: l10n.wireGuardOptional,
                helper: l10n.wireGuardClientListenPortHint,
                keyboardType: numericAddressKeyboard,
                error: _errorListenPort(context),
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormTextField(
                label: l10n.wireGuardPresharedKey,
                controller: _presharedKey,
                obscureText: _obscurePsk,
                placeholder: l10n.wireGuardOptional,
                error: _errorPsk(context),
                autocorrect: false,
                enableSuggestions: false,
                onChanged: (_) => setState(() {}),
                suffix: AdaptiveObscureToggle(
                  obscured: _obscurePsk,
                  onPressed: () => setState(() => _obscurePsk = !_obscurePsk),
                  semanticLabel: _obscurePsk
                      ? l10n.showPassword
                      : l10n.hidePassword,
                ),
              ),
            ],
          ),
          AdaptiveFormSection(
            header: l10n.wireGuardClientKey,
            footer: l10n.wireGuardKeepPrivateKeyHint,
            children: [
              AdaptiveFormSwitch(
                label: l10n.wireGuardKeepPrivateKey,
                value: _keepPrivateKey,
                description: l10n.wireGuardKeepPrivateKeyHint,
                onChanged: (v) => setState(() => _keepPrivateKey = v),
              ),
            ],
          ),
        ],
      ),
    );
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
}
