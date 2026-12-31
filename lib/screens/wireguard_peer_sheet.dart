import 'package:flutter/widgets.dart';

import 'package:luci_mobile/l10n/app_localizations.dart';
import 'package:luci_mobile/services/wireguard_validators.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/state/wireguard_ui.dart';
import 'package:luci_mobile/utils/keyboards.dart';
import 'package:luci_mobile/widgets/platform_ui/platform_ui.dart';
import 'package:luci_mobile/widgets/wireguard_widgets.dart';

/// What the peer editor decided: save an edit, remove the peer, or remove the
/// stored private key.
@immutable
class WireGuardPeerSheetResult {
  const WireGuardPeerSheetResult.edit(this.edit)
    : remove = false,
      removeKey = false;

  const WireGuardPeerSheetResult.remove()
    : remove = true,
      removeKey = false,
      edit = null;

  const WireGuardPeerSheetResult.removeStoredKey()
    : remove = false,
      removeKey = true,
      edit = null;

  final WireGuardPeerEdit? edit;
  final bool remove;
  final bool removeKey;
}

/// Edits one configured peer: description, public key, preshared key,
/// allowed IPs, endpoint, keepalive, route-allowed-IPs and disabled.
///
/// Key actions are explicit and mutually exclusive:
/// - a peer with a stored private key can "Remove stored key" (a dedicated
///   action result so the router's stored key is dropped without touching the
///   wire config) or replace its keys;
/// - a peer with no stored private key can enter the existing private key or
///   replace the keys (destructive warning; the caller generates the pair when
///   [WireGuardPeerEdit.replaceKeys] is set).
///
/// The server-side endpoint fields (`endpoint_host`/`endpoint_port`) describe
/// the peer's observed address on the router and are clearly labelled as such;
/// they are not the client's Endpoint.
class WireGuardPeerSheet extends StatefulWidget {
  const WireGuardPeerSheet({
    super.key,
    required this.peer,
    this.hasStoredPrivateKey = false,
  });

  final WireGuardPeerStatus peer;

  /// Whether the peer section currently stores its private key.
  final bool hasStoredPrivateKey;

  @override
  State<WireGuardPeerSheet> createState() => _WireGuardPeerSheetState();
}

class _WireGuardPeerSheetState extends State<WireGuardPeerSheet> {
  late final TextEditingController _description;
  late final TextEditingController _publicKey;
  late final TextEditingController _presharedKey;
  late final TextEditingController _allowedIps;
  late final TextEditingController _endpointHost;
  late final TextEditingController _endpointPort;
  late final TextEditingController _keepalive;
  late final TextEditingController _privateKey;

  late bool _routeAllowedIps;
  late bool _disabled;
  bool _obscurePsk = true;
  bool _obscurePrivate = true;
  bool _replaceKeys = false;
  bool _clearPsk = false;
  bool _removeStoredKey = false;
  bool _submitted = false;

  @override
  void initState() {
    super.initState();
    final p = widget.peer;
    _description = TextEditingController(text: p.description ?? '');
    _publicKey = TextEditingController(text: p.publicKey);
    _presharedKey = TextEditingController();
    _allowedIps = TextEditingController(text: p.allowedIps.join(', '));
    _endpointHost = TextEditingController(text: p.endpointHost ?? '');
    _endpointPort = TextEditingController(
      text: p.endpointPort == null ? '' : '${p.endpointPort}',
    );
    _keepalive = TextEditingController(
      text: p.persistentKeepalive == null ? '' : '${p.persistentKeepalive}',
    );
    _privateKey = TextEditingController();
    _routeAllowedIps = p.routeAllowedIps;
    _disabled = p.disabled;
  }

  @override
  void dispose() {
    // Never retain entered key material after the sheet closes.
    _presharedKey.clear();
    _privateKey.clear();
    _description.dispose();
    _publicKey.dispose();
    _presharedKey.dispose();
    _allowedIps.dispose();
    _endpointHost.dispose();
    _endpointPort.dispose();
    _keepalive.dispose();
    _privateKey.dispose();
    super.dispose();
  }

  AppLocalizations _l10nOf(BuildContext context) =>
      AppLocalizations.of(context) ??
      lookupAppLocalizations(const Locale('en'));

  /// The stored key is effectively present unless the user chose to remove or
  /// replace it in this session.
  bool get _hasStoredKey =>
      widget.hasStoredPrivateKey && !_replaceKeys && !_removeStoredKey;

  bool get _hasChanges {
    final p = widget.peer;
    return _description.text.trim() != (p.description ?? '') ||
        _publicKey.text.trim() != p.publicKey ||
        _presharedKey.text.trim().isNotEmpty ||
        _clearPsk ||
        _allowedIps.text.trim() != p.allowedIps.join(', ') ||
        _endpointHost.text.trim() != (p.endpointHost ?? '') ||
        _endpointPort.text.trim() !=
            (p.endpointPort == null ? '' : '${p.endpointPort}') ||
        _keepalive.text.trim() !=
            (p.persistentKeepalive == null ? '' : '${p.persistentKeepalive}') ||
        _routeAllowedIps != p.routeAllowedIps ||
        _disabled != p.disabled ||
        _privateKey.text.trim().isNotEmpty ||
        _replaceKeys ||
        _removeStoredKey;
  }

  // -------------------------------------------------------------- validation

  String? _errorPublicKey(BuildContext context) =>
      isValidWireGuardKey(_publicKey.text)
      ? null
      : _l10nOf(context).wireGuardInvalidKey;

  String? _errorPsk(BuildContext context) {
    final text = _presharedKey.text.trim();
    if (text.isEmpty || _clearPsk) return null;
    return isValidWireGuardKey(text)
        ? null
        : _l10nOf(context).wireGuardInvalidKey;
  }

  String? _errorAllowedIps(BuildContext context) {
    final invalid = invalidCidrIn(_allowedIps.text);
    if (invalid == null) return null;
    return _l10nOf(context).wireGuardInvalidCidr(invalid);
  }

  String? _errorEndpointHost(BuildContext context) {
    final text = _endpointHost.text.trim();
    if (text.isEmpty) {
      // A port without a host is incomplete.
      if (_endpointPort.text.trim().isNotEmpty) {
        return _l10nOf(context).wireGuardInvalidHost;
      }
      return null;
    }
    if (text.startsWith('[') || text.endsWith(']')) {
      return _l10nOf(context).wireGuardInvalidHost;
    }
    return isValidEndpointHost(text)
        ? null
        : _l10nOf(context).wireGuardInvalidHost;
  }

  String? _errorEndpointPort(BuildContext context) {
    final text = _endpointPort.text.trim();
    if (text.isEmpty) return null;
    return isValidPort(text) ? null : _l10nOf(context).invalidPort;
  }

  String? _errorKeepalive(BuildContext context) =>
      isValidKeepalive(_keepalive.text)
      ? null
      : _l10nOf(context).wireGuardInvalidKeepalive;

  String? _errorPrivateKey(BuildContext context) {
    final text = _privateKey.text.trim();
    if (text.isEmpty || _replaceKeys) return null;
    return isValidWireGuardKey(text)
        ? null
        : _l10nOf(context).wireGuardInvalidKey;
  }

  /// Fields are valid, and the key actions are mutually exclusive (a stored
  /// key being removed cannot also be replaced, and replacing keys disables
  /// entering another private key).
  bool get _valid {
    if (!_keyActionsConsistent) return false;
    return _errorPublicKey(context) == null &&
        _errorPsk(context) == null &&
        _errorAllowedIps(context) == null &&
        _errorEndpointHost(context) == null &&
        _errorEndpointPort(context) == null &&
        _errorKeepalive(context) == null &&
        _errorPrivateKey(context) == null;
  }

  /// `replaceKeys` and `removeStoredPrivateKey` never apply together;
  /// entering an existing private key excludes replacing the keys.
  bool get _keyActionsConsistent {
    if (_replaceKeys && _removeStoredKey) return false;
    if (_replaceKeys && _privateKey.text.trim().isNotEmpty) return false;
    if (_removeStoredKey && !widget.hasStoredPrivateKey) return false;
    return true;
  }

  WireGuardPeerEdit _buildEdit() {
    final p = widget.peer;
    final keepaliveText = _keepalive.text.trim().toLowerCase();
    final keepalive = keepaliveText.isEmpty || keepaliveText == 'off'
        ? null
        : int.tryParse(keepaliveText);
    final allowed = parseCidrList(_allowedIps.text);
    final pskText = _presharedKey.text.trim();
    final host = _endpointHost.text.trim();
    final portText = _endpointPort.text.trim();
    final port = portText.isEmpty ? null : int.tryParse(portText);
    final description = _description.text.trim();
    final publicKey = _publicKey.text.trim();
    final privateKey = _privateKey.text.trim();
    return WireGuardPeerEdit(
      description: description == (p.description ?? '') ? null : description,
      publicKey: publicKey == p.publicKey ? null : publicKey,
      presharedKey: _clearPsk ? null : (pskText.isEmpty ? null : pskText),
      presharedKeyUpdated: _clearPsk || pskText.isNotEmpty,
      clearPresharedKey: _clearPsk,
      allowedIps: _sameList(allowed, p.allowedIps) ? null : allowed,
      // Endpoint host/port are a pair on the server peer:
      // - both unchanged -> emit neither;
      // - both cleared -> emit the clears;
      // - host changed and port left unchanged/empty -> change the host only
      //   (the planner keeps the existing port unless it was cleared);
      // - port changed (with a host) -> emit the port.
      endpointHost: host == (p.endpointHost ?? '') ? null : host,
      endpointPort: port == p.endpointPort ? null : port,
      clearEndpoint:
          host.isEmpty &&
          (p.endpointHost != null && p.endpointHost!.isNotEmpty),
      keepalive: keepalive == p.persistentKeepalive ? null : keepalive,
      clearKeepalive: keepalive == null && p.persistentKeepalive != null,
      routeAllowedIps: _routeAllowedIps == p.routeAllowedIps
          ? null
          : _routeAllowedIps,
      disabled: _disabled == p.disabled ? null : _disabled,
      privateKey: privateKey.isEmpty ? null : privateKey,
      removeStoredPrivateKey:
          _removeStoredKey && !_replaceKeys && widget.hasStoredPrivateKey,
      replaceKeys: _replaceKeys,
    );
  }

  static bool _sameList(List<String> a, List<String> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  // ----------------------------------------------------------------- actions

  Future<void> _confirmRemove() async {
    final l10n = _l10nOf(context);
    final confirmed = await AdaptiveAlertDialog.confirm(
      context: context,
      title: l10n.wireGuardRemovePeerTitle,
      message: l10n.wireGuardRemovePeerDescription(widget.peer.displayName),
      confirmLabel: l10n.wireGuardRemovePeer,
      cancelLabel: l10n.cancel,
      destructive: true,
    );
    if (!confirmed || !mounted) return;
    Navigator.of(context).pop(const WireGuardPeerSheetResult.remove());
  }

  Future<void> _confirmReplaceKeys() async {
    final l10n = _l10nOf(context);
    final confirmed = await AdaptiveAlertDialog.confirm(
      context: context,
      title: l10n.wireGuardReplaceKeysTitle,
      message: l10n.wireGuardReplaceKeysWarning,
      confirmLabel: l10n.wireGuardReplaceKeys,
      cancelLabel: l10n.cancel,
      destructive: true,
    );
    if (!confirmed || !mounted) return;
    setState(() {
      _replaceKeys = true;
      // Mutually exclusive with entering a private key or removing the stored
      // key.
      _privateKey.clear();
      _removeStoredKey = false;
    });
  }

  Future<void> _confirmRemoveStoredKey() async {
    final l10n = _l10nOf(context);
    final confirmed = await AdaptiveAlertDialog.confirm(
      context: context,
      title: l10n.wireGuardRemoveStoredKeyTitle,
      message: l10n.wireGuardRemoveStoredKeyWarning,
      confirmLabel: l10n.remove,
      cancelLabel: l10n.cancel,
      destructive: true,
    );
    if (!confirmed || !mounted) return;
    // Dedicated action result: dropping the router's stored key leaves the
    // peer's wire configuration untouched.
    Navigator.of(context).pop(const WireGuardPeerSheetResult.removeStoredKey());
  }

  void _save() {
    if (!_valid || !_hasChanges) {
      setState(() => _submitted = true);
      return;
    }
    Navigator.of(context).pop(WireGuardPeerSheetResult.edit(_buildEdit()));
  }

  @override
  Widget build(BuildContext context) {
    final l10n = _l10nOf(context);
    final peer = widget.peer;
    final canSave = _valid && _hasChanges;
    return AdaptiveFormSheet(
      title: l10n.wireGuardEditPeer,
      subtitle: peer.peerTitle,
      cancelLabel: l10n.cancel,
      confirmLabel: l10n.saveAction,
      onConfirm: canSave ? _save : null,
      destructiveLabel: l10n.wireGuardRemovePeer,
      onDestructive: _confirmRemove,
      grouped: true,
      child: AdaptiveForm(
        sections: [
          AdaptiveFormSection(
            header: l10n.wireGuardPeerSettings,
            children: [
              AdaptiveFormTextField(
                label: l10n.wireGuardClientName,
                controller: _description,
                placeholder: l10n.wireGuardClientNameHint,
                helper: l10n.wireGuardPeerNameHelper,
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormTextField(
                label: l10n.publicKey,
                controller: _publicKey,
                error: (_publicKey.text.isEmpty && !_submitted)
                    ? null
                    : _errorPublicKey(context),
                helper: _publicKey.text.trim() != widget.peer.publicKey
                    ? l10n.wireGuardPublicKeyChangeWarning
                    : null,
                autocorrect: false,
                enableSuggestions: false,
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormTextField(
                label: l10n.wireGuardPresharedKey,
                controller: _presharedKey,
                obscureText: _obscurePsk,
                enabled: !_clearPsk,
                placeholder: peer.hasPresharedKey
                    ? l10n.wireGuardPresharedKeySet
                    : l10n.wireGuardOptional,
                error: _errorPsk(context),
                helper: _clearPsk
                    ? l10n.wireGuardPresharedKeyWillBeRemoved
                    : null,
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
              if (peer.hasPresharedKey && !_clearPsk)
                AdaptiveFormButtonRow(
                  label: l10n.wireGuardRemovePresharedKey,
                  destructive: true,
                  onPressed: () => setState(() {
                    _clearPsk = true;
                    _presharedKey.clear();
                  }),
                ),
              if (_clearPsk)
                AdaptiveFormButtonRow(
                  label: l10n.wireGuardKeepPresharedKey,
                  onPressed: () => setState(() => _clearPsk = false),
                ),
              AdaptiveFormTextField(
                label: l10n.allowedIps,
                controller: _allowedIps,
                placeholder: l10n.wireGuardAllowedIpsHint,
                helper: l10n.wireGuardAllowedIpsHelper,
                error: _errorAllowedIps(context),
                autocorrect: false,
                enableSuggestions: false,
                onChanged: (_) => setState(() {}),
              ),
            ],
          ),
          AdaptiveFormSection(
            header: l10n.wireGuardPeerEndpointSection,
            footer: l10n.wireGuardPeerEndpointHelper,
            children: [
              AdaptiveFormTextField(
                label: l10n.wireGuardPublicEndpointHost,
                controller: _endpointHost,
                placeholder: l10n.wireGuardOptional,
                error: _errorEndpointHost(context),
                autocorrect: false,
                enableSuggestions: false,
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormTextField(
                label: l10n.port,
                controller: _endpointPort,
                placeholder: l10n.wireGuardOptional,
                keyboardType: numericAddressKeyboard,
                error: _errorEndpointPort(context),
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormTextField(
                label: l10n.persistentKeepalive,
                controller: _keepalive,
                placeholder: l10n.wireGuardKeepaliveOffHint,
                keyboardType: numericAddressKeyboard,
                error: _errorKeepalive(context),
                onChanged: (_) => setState(() {}),
              ),
            ],
          ),
          AdaptiveFormSection(
            header: l10n.wireGuardRouting,
            children: [
              AdaptiveFormSwitch(
                label: l10n.wireGuardRouteAllowedIps,
                value: _routeAllowedIps,
                onChanged: (v) => setState(() => _routeAllowedIps = v),
              ),
              AdaptiveFormSwitch(
                label: l10n.disabled,
                value: _disabled,
                onChanged: (v) => setState(() => _disabled = v),
              ),
            ],
          ),
          AdaptiveFormSection(
            header: l10n.wireGuardClientKey,
            footer: _hasStoredKey ? null : l10n.wireGuardNoStoredKeyHint,
            children: [
              if (_hasStoredKey) ...[
                AdaptiveFormValueRow(
                  label: l10n.wireGuardClientKey,
                  value: l10n.wireGuardStoredOnRouter,
                ),
                AdaptiveFormButtonRow(
                  label: l10n.wireGuardRemoveStoredKey,
                  destructive: true,
                  onPressed: _confirmRemoveStoredKey,
                ),
                AdaptiveFormButtonRow(
                  label: l10n.wireGuardReplaceKeys,
                  destructive: true,
                  onPressed: _confirmReplaceKeys,
                ),
              ] else ...[
                if (_replaceKeys)
                  AdaptiveFormValueRow(
                    label: l10n.wireGuardClientKey,
                    value: l10n.wireGuardKeysWillBeReplaced,
                  ),
                if (_removeStoredKey)
                  AdaptiveFormValueRow(
                    label: l10n.wireGuardClientKey,
                    value: l10n.wireGuardStoredKeyWillBeRemoved,
                  ),
                if (!_replaceKeys) ...[
                  if (widget.hasStoredPrivateKey && _removeStoredKey)
                    AdaptiveFormButtonRow(
                      label: l10n.wireGuardKeepPresharedKey,
                      onPressed: () => setState(() => _removeStoredKey = false),
                    )
                  else ...[
                    AdaptiveFormTextField(
                      label: l10n.wireGuardExistingPrivateKey,
                      controller: _privateKey,
                      obscureText: _obscurePrivate,
                      placeholder: l10n.wireGuardPrivateKeyHint,
                      error: _errorPrivateKey(context),
                      helper: l10n.wireGuardExistingPrivateKeyHint,
                      autocorrect: false,
                      enableSuggestions: false,
                      onChanged: (_) => setState(() {}),
                      suffix: AdaptiveObscureToggle(
                        obscured: _obscurePrivate,
                        onPressed: () =>
                            setState(() => _obscurePrivate = !_obscurePrivate),
                        semanticLabel: _obscurePrivate
                            ? l10n.showPassword
                            : l10n.hidePassword,
                      ),
                    ),
                    AdaptiveFormButtonRow(
                      label: l10n.wireGuardReplaceKeys,
                      destructive: true,
                      onPressed: _confirmReplaceKeys,
                    ),
                  ],
                ] else
                  AdaptiveFormButtonRow(
                    label: l10n.wireGuardEnterPrivateKeyInstead,
                    onPressed: () => setState(() => _replaceKeys = false),
                  ),
              ],
            ],
          ),
        ],
      ),
    );
  }
}
