import 'package:flutter/widgets.dart';

import 'package:luci_mobile/l10n/luci_localizations.dart';
import 'package:luci_mobile/services/wireguard_validators.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/state/wireguard_ui.dart';
import 'package:luci_mobile/utils/keyboards.dart';
import 'package:luci_mobile/widgets/platform_ui/platform_ui.dart';

/// What the tunnel editor decided.
@immutable
class WireGuardTunnelSheetResult {
  const WireGuardTunnelSheetResult.edit(this.edit) : regenerateKeys = false;

  const WireGuardTunnelSheetResult.regenerateServerKeys()
    : regenerateKeys = true,
      edit = null;

  final WireGuardTunnelEdit? edit;
  final bool regenerateKeys;
}

/// Edits an existing tunnel's listen port, addresses, MTU, fwmark,
/// description and disabled flag. Only changed fields are emitted; Save stays
/// disabled until something changes and validates.
class WireGuardTunnelEditSheet extends StatefulWidget {
  const WireGuardTunnelEditSheet({super.key, required this.tunnel});

  final WireGuardTunnel tunnel;

  @override
  State<WireGuardTunnelEditSheet> createState() =>
      _WireGuardTunnelEditSheetState();
}

class _WireGuardTunnelEditSheetState extends State<WireGuardTunnelEditSheet> {
  late final TextEditingController _description;
  late final TextEditingController _listenPort;
  late final TextEditingController _addresses;
  late final TextEditingController _mtu;
  late final TextEditingController _fwmark;
  late bool _disabled;

  @override
  void initState() {
    super.initState();
    final t = widget.tunnel;
    _description = TextEditingController(text: t.description ?? '');
    _listenPort = TextEditingController(text: '${t.listenPort ?? ''}');
    _addresses = TextEditingController(text: t.addresses.join(', '));
    _mtu = TextEditingController(text: t.mtu == null ? '' : '${t.mtu}');
    _fwmark = TextEditingController(text: t.fwmark ?? '');
    _disabled = t.disabled;
  }

  @override
  void dispose() {
    _description.dispose();
    _listenPort.dispose();
    _addresses.dispose();
    _mtu.dispose();
    _fwmark.dispose();
    super.dispose();
  }

  String? _errorListenPort(BuildContext context) {
    final text = _listenPort.text.trim();
    if (text.isEmpty) return context.l10n.wireGuardListenPortRequired;
    return isValidPort(text) ? null : context.l10n.invalidPort;
  }

  String? _errorAddresses(BuildContext context) {
    final entries = parseCidrList(_addresses.text);
    if (entries.isEmpty) return context.l10n.wireGuardAddressesRequired;
    final invalid = invalidCidrIn(_addresses.text);
    return invalid == null ? null : context.l10n.wireGuardInvalidCidr(invalid);
  }

  String? _errorMtu(BuildContext context) =>
      isValidMtu(_mtu.text) ? null : context.l10n.wireGuardInvalidMtu;

  String? _errorFwmark(BuildContext context) =>
      isValidFwmark(_fwmark.text) ? null : context.l10n.wireGuardInvalidFwmark;

  bool get _valid =>
      _errorListenPort(context) == null &&
      _errorAddresses(context) == null &&
      _errorMtu(context) == null &&
      _errorFwmark(context) == null;

  bool get _dirty {
    final t = widget.tunnel;
    return _description.text.trim() != (t.description ?? '') ||
        _listenPort.text.trim() != '${t.listenPort ?? ''}' ||
        _addresses.text.trim() != t.addresses.join(', ') ||
        _mtu.text.trim() != (t.mtu == null ? '' : '${t.mtu}') ||
        _fwmark.text.trim() != (t.fwmark ?? '') ||
        _disabled != t.disabled;
  }

  WireGuardTunnelEdit _buildEdit() {
    final t = widget.tunnel;
    final description = _description.text.trim();
    final listenPort = int.tryParse(_listenPort.text.trim());
    final addresses = parseCidrList(_addresses.text);
    final mtu = int.tryParse(_mtu.text.trim());
    final fwmark = _fwmark.text.trim();
    return WireGuardTunnelEdit(
      description: description == (t.description ?? '') ? null : description,
      listenPort: listenPort == t.listenPort ? null : listenPort,
      addresses: _sameList(addresses, t.addresses) ? null : addresses,
      mtu: mtu == t.mtu ? null : mtu,
      clearMtu: mtu == null && t.mtu != null,
      fwmark: fwmark == (t.fwmark ?? '') ? null : fwmark,
      clearFwmark: fwmark.isEmpty && (t.fwmark?.isNotEmpty ?? false),
      disabled: _disabled == t.disabled ? null : _disabled,
    );
  }

  Future<void> _confirmRegenerate() async {
    final l10n = context.l10n;
    final confirmed = await AdaptiveAlertDialog.confirm(
      context: context,
      title: l10n.wireGuardRegenerateServerKeysTitle,
      message: l10n.wireGuardRegenerateServerKeysWarning,
      confirmLabel: l10n.wireGuardRegenerateServerKeys,
      cancelLabel: l10n.cancel,
      destructive: true,
    );
    if (!confirmed || !mounted) return;
    Navigator.of(context)
        .pop(const WireGuardTunnelSheetResult.regenerateServerKeys());
  }

  void _save() {
    if (!_valid || !_dirty) return;
    Navigator.of(context).pop(WireGuardTunnelSheetResult.edit(_buildEdit()));
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    return AdaptiveFormSheet(
      title: l10n.wireGuardEditTunnel,
      subtitle: widget.tunnel.name,
      cancelLabel: l10n.cancel,
      confirmLabel: l10n.saveAction,
      onConfirm: _valid && _dirty ? _save : null,
      grouped: true,
      child: AdaptiveForm(
        sections: [
          AdaptiveFormSection(
            header: l10n.wireGuardServerSettings,
            footer: l10n.wireGuardTunnelNameReadOnly,
            children: [
              // The interface name is part of the UCI section name and the
              // firewall zone membership, so it cannot be renamed here.
              AdaptiveFormValueRow(
                label: l10n.wireGuardTunnelInterfaceName,
                value: widget.tunnel.name,
              ),
              AdaptiveFormTextField(
                label: l10n.routerDescription,
                controller: _description,
                placeholder: l10n.wireGuardOptional,
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormTextField(
                label: l10n.listenPort,
                controller: _listenPort,
                keyboardType: numericAddressKeyboard,
                error: _errorListenPort(context),
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormTextField(
                label: l10n.addresses,
                controller: _addresses,
                placeholder: l10n.wireGuardAddressesHint,
                helper: l10n.wireGuardAddressesHelper,
                error: _errorAddresses(context),
                autocorrect: false,
                enableSuggestions: false,
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormTextField(
                label: l10n.mtu,
                controller: _mtu,
                placeholder: l10n.wireGuardMtuHint,
                keyboardType: numericAddressKeyboard,
                error: _errorMtu(context),
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormTextField(
                label: l10n.fwmark,
                controller: _fwmark,
                placeholder: l10n.wireGuardFwmarkHint,
                error: _errorFwmark(context),
                autocorrect: false,
                enableSuggestions: false,
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormSwitch(
                label: l10n.disabled,
                value: _disabled,
                onChanged: (v) => setState(() => _disabled = v),
              ),
            ],
          ),
          AdaptiveFormSection(
            header: l10n.wireGuardServerKeys,
            footer: l10n.wireGuardRegenerateServerKeysHint,
            children: [
              AdaptiveFormButtonRow(
                label: l10n.wireGuardRegenerateServerKeys,
                destructive: true,
                onPressed: _confirmRegenerate,
              ),
            ],
          ),
        ],
      ),
    );
  }

  static bool _sameList(List<String> a, List<String> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }
}
