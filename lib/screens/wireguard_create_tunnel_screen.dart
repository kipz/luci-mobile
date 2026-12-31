import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'package:luci_mobile/l10n/app_localizations.dart';
import 'package:luci_mobile/models/firewall_config.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/services/wireguard_keys.dart';
import 'package:luci_mobile/services/wireguard_planner.dart';
import 'package:luci_mobile/services/wireguard_validators.dart';
import 'package:luci_mobile/services/wireguard_zone_planner.dart';
import 'package:luci_mobile/state/wireguard_ui.dart';
import 'package:luci_mobile/utils/keyboards.dart';
import 'package:luci_mobile/widgets/platform_ui/platform_ui.dart';
import 'package:luci_mobile/widgets/wireguard_widgets.dart';

/// The firewall-zone choice values used by the create form's picker: either
/// [_wireGuardZoneExistingPrefix] followed by a zone section, or one of the
/// two sentinel values for a dedicated app-owned zone / no firewall change.
const String _wireGuardZoneOwnedValue = '__owned__';
const String _wireGuardZoneNoneValue = '__none__';
const String _wireGuardZoneExistingPrefix = 'zone:';

/// Create-tunnel form.
///
/// Collects the tunnel interface name, optional description, listen port,
/// server addresses, optional MTU, the locally generated server key pair
/// (public key shown, private key kept in the form) and the firewall-zone
/// choice (dedicated app-owned zone, an existing zone, or none with a clear
/// warning). Completes with [WireGuardCreateTunnelRequest]; the caller runs
/// the apply/activation and opens the tunnel on success.
///
/// Choosing an existing zone asks for an explicit destructive confirmation
/// (naming the zone and what it means), and a zone that faces the internet
/// (WAN-like) has a stronger warning. Zones created by this app are marked;
/// such zones also show the recommended MTU note and the UDP allow-rule and
/// forwarding requirements.
class WireGuardCreateTunnelSheet extends ConsumerStatefulWidget {
  const WireGuardCreateTunnelSheet({
    super.key,
    required this.contextData,
    this.zonesUnavailable = false,
  });

  final WireGuardCreateContext contextData;

  /// True when the firewall-zone list could not be read: the form then
  /// explains that existing zones are unknown instead of presenting "no
  /// zones" as the truth.
  final bool zonesUnavailable;

  @override
  ConsumerState<WireGuardCreateTunnelSheet> createState() =>
      _WireGuardCreateTunnelSheetState();
}

class _WireGuardCreateTunnelSheetState
    extends ConsumerState<WireGuardCreateTunnelSheet> {
  late final TextEditingController _name;
  late final TextEditingController _description;
  late final TextEditingController _listenPort;
  late final TextEditingController _addresses;
  late final TextEditingController _mtu;

  String _zoneValue = _wireGuardZoneOwnedValue;
  WireGuardKeyPair? _pair;
  bool _generating = false;
  bool _keygenFailed = false;

  /// A destructive confirmation was accepted for this exact request while the
  /// sheet is open; changing the selection requires confirming again.
  bool _zoneConfirmed = false;
  bool _ownMtuChosen = false;

  WireGuardCreateContext get _data => widget.contextData;

  AppLocalizations _l10nOf(BuildContext context) =>
      AppLocalizations.of(context) ??
      lookupAppLocalizations(const Locale('en'));

  @override
  void initState() {
    super.initState();
    _name = TextEditingController(text: _data.suggestedName);
    _description = TextEditingController();
    _listenPort = TextEditingController(text: '${_data.suggestedListenPort}');
    _addresses = TextEditingController(text: _data.suggestedAddress);
    _mtu = TextEditingController();
    WidgetsBinding.instance.addPostFrameCallback((_) => _generateKeys());
  }

  @override
  void dispose() {
    _name.dispose();
    _description.dispose();
    _listenPort.dispose();
    _addresses.dispose();
    _mtu.dispose();
    super.dispose();
  }

  Future<void> _generateKeys() async {
    if (_generating) return;
    setState(() {
      _generating = true;
    });
    try {
      final pair = await ref
          .read(wireGuardMutationsProvider)
          .generateServerKeyPair();
      if (!mounted) return;
      setState(() {
        _pair = pair;
        _generating = false;
        _keygenFailed = false;
      });
    } catch (_) {
      if (!mounted) return;
      setState(() {
        _generating = false;
        _keygenFailed = true;
      });
    }
  }

  // --------------------------------------------------------------- validation

  String? _errorName(BuildContext context) {
    final l10n = _l10nOf(context);
    final name = _name.text.trim();
    if (name.isEmpty) return l10n.wireGuardTunnelNameRequired;
    if (!WireGuardPlanner.isValidInterfaceName(name)) {
      return l10n.wireGuardTunnelNameInvalid;
    }
    final taken = <String>{
      ..._data.takenNetworkSections,
      for (final t in _data.config.tunnels) ...[
        t.name,
        ?t.section,
        if (t.device != null) t.device!.trim(),
      ],
    };
    if (taken.contains(name)) return l10n.wireGuardTunnelNameTaken(name);
    return null;
  }

  String? _errorDescription(BuildContext context) {
    final text = _description.text.trim();
    if (text.isEmpty) return null;
    return WireGuardPlanner.isValidDescription(text)
        ? null
        : _l10nOf(context).wireGuardInvalidDescription;
  }

  WireGuardTunnel? _portOwner(int port) {
    for (final tunnel in _data.config.tunnels) {
      if (tunnel.effectiveListenPort == port) return tunnel;
    }
    return null;
  }

  String? _errorListenPort(BuildContext context) {
    final l10n = _l10nOf(context);
    final text = _listenPort.text.trim();
    if (text.isEmpty) return l10n.wireGuardListenPortRequired;
    if (!isValidPort(text)) return l10n.invalidPort;
    final port = int.parse(text);
    final owner = _portOwner(port);
    if (owner != null) {
      return l10n.wireGuardListenPortTaken('$port', owner.name);
    }
    return null;
  }

  String? _errorAddresses(BuildContext context) {
    final entries = parseCidrList(_addresses.text);
    if (entries.isEmpty) return _l10nOf(context).wireGuardAddressesRequired;
    final invalid = invalidCidrIn(_addresses.text);
    if (invalid != null) return _l10nOf(context).wireGuardInvalidCidr(invalid);
    final seen = <String>{};
    for (final entry in entries) {
      if (!seen.add(entry)) {
        return _l10nOf(context).wireGuardDuplicateAddress(entry);
      }
    }
    return null;
  }

  String? _errorMtu(BuildContext context) {
    if (isValidMtu(_mtu.text.trim())) return null;
    return _l10nOf(context).wireGuardInvalidMtu;
  }

  bool get _valid =>
      _pair != null &&
      _errorName(context) == null &&
      _errorDescription(context) == null &&
      _errorListenPort(context) == null &&
      _errorAddresses(context) == null &&
      _errorMtu(context) == null;

  // ------------------------------------------------------------------ zone

  List<AdaptiveFormChoice<String>> _zoneChoices(BuildContext context) {
    final l10n = _l10nOf(context);
    return [
      AdaptiveFormChoice(_wireGuardZoneOwnedValue, l10n.wireGuardZoneDedicated),
      for (final zone in _data.zones)
        AdaptiveFormChoice(
          '$_wireGuardZoneExistingPrefix${zone.section}',
          zone.looksLikeWan
              ? l10n.wireGuardZoneFacesInternet(zone.name)
              : zone.name,
        ),
      AdaptiveFormChoice(_wireGuardZoneNoneValue, l10n.wireGuardZoneNone),
    ];
  }

  FirewallZone? _selectedExistingZone() {
    const prefix = _wireGuardZoneExistingPrefix;
    if (!_zoneValue.startsWith(prefix)) return null;
    final section = _zoneValue.substring(prefix.length);
    for (final zone in _data.zones) {
      if (zone.section == section || zone.name == section) return zone;
    }
    return null;
  }

  String _portText() => _listenPort.text.trim().isEmpty
      ? '$wireGuardDefaultListenPort'
      : _listenPort.text.trim();

  WireGuardZoneChoice _zoneChoice() {
    if (_zoneValue == _wireGuardZoneOwnedValue) {
      return const WireGuardZoneChoice.owned();
    }
    if (_zoneValue == _wireGuardZoneNoneValue) {
      return const WireGuardZoneChoice.none();
    }
    final zone = _selectedExistingZone();
    if (zone == null) return const WireGuardZoneChoice.owned();
    if (!_zoneConfirmed) return const WireGuardZoneChoice.owned();
    return WireGuardZoneChoice.existingConfirmed(zone.section);
  }

  String _dedicatedZoneName() {
    final taken = <String>{
      ..._data.takenFirewallSections,
      for (final z in _data.zones) z.name,
    };
    final (_, zoneName) = WireGuardZonePlanner.uniqueWireGuardZoneName(
      _name.text.trim().isEmpty ? 'wg' : _name.text.trim(),
      taken,
    );
    return zoneName;
  }

  Future<bool> _confirmExistingZone(FirewallZone zone) async {
    final l10n = _l10nOf(context);
    final port = _portText();
    final wan = zone.looksLikeWan;
    return AdaptiveAlertDialog.confirm(
      context: context,
      title: wan
          ? l10n.wireGuardZoneWanConfirmTitle(zone.name)
          : l10n.wireGuardZoneConfirmTitle(zone.name),
      message: wan
          ? l10n.wireGuardZoneWanConfirmBody(zone.name)
          : l10n.wireGuardZoneConfirmBody(zone.name, port),
      confirmLabel: wan
          ? l10n.wireGuardZoneWanConfirmLabel
          : l10n.wireGuardZoneConfirmLabel,
      cancelLabel: l10n.cancel,
      destructive: true,
    );
  }

  Future<void> _save() async {
    if (!_valid) return;
    final existing = _selectedExistingZone();
    if (existing != null && !_zoneConfirmed) {
      final confirmed = await _confirmExistingZone(existing);
      if (!confirmed || !mounted) return;
      setState(() => _zoneConfirmed = true);
    }
    if (!mounted) return;
    final pair = _pair!;
    final mtuText = _mtu.text.trim();
    Navigator.of(context).pop(
      WireGuardCreateTunnelRequest(
        name: _name.text.trim(),
        description: _description.text.trim().isEmpty
            ? null
            : _description.text.trim(),
        listenPort: int.parse(_listenPort.text.trim()),
        addresses: parseCidrList(_addresses.text),
        mtu: mtuText.isEmpty ? null : int.parse(mtuText),
        privateKey: pair.privateKey,
        publicKey: pair.publicKey,
        zone: _zoneChoice(),
      ),
    );
  }

  void _selectZone(String? value) {
    setState(() {
      _zoneValue = value ?? _wireGuardZoneOwnedValue;
      // Any selection change invalidates a previous confirmation; choosing
      // another zone asks again.
      _zoneConfirmed = false;
    });
  }

  void _applyRecommendedMtu() {
    setState(() {
      _mtu.text = '1280';
      _ownMtuChosen = true;
    });
  }

  @override
  Widget build(BuildContext context) {
    final l10n = _l10nOf(context);
    final zoneValue = _zoneChoices(context).any((c) => c.value == _zoneValue)
        ? _zoneValue
        : _wireGuardZoneOwnedValue;
    return AdaptiveFormSheet(
      title: l10n.wireGuardCreateTunnel,
      cancelLabel: l10n.cancel,
      confirmLabel: l10n.wireGuardCreateTunnel,
      onConfirm: _valid ? _save : null,
      grouped: true,
      child: AdaptiveForm(
        sections: [
          AdaptiveFormSection(
            header: l10n.wireGuardTunnel,
            children: [
              AdaptiveFormTextField(
                label: l10n.wireGuardTunnelInterfaceName,
                controller: _name,
                placeholder: l10n.wireGuardTunnelInterfaceNameHint,
                helper: l10n.wireGuardTunnelInterfaceNameHelper,
                error: _errorName(context),
                autocorrect: false,
                enableSuggestions: false,
                onChanged: (_) => setState(() {}),
              ),
              AdaptiveFormTextField(
                label: l10n.routerDescription,
                controller: _description,
                placeholder: l10n.wireGuardOptional,
                maxLength: 64,
                error: _errorDescription(context),
                onChanged: (_) => setState(() {}),
              ),
            ],
          ),
          AdaptiveFormSection(
            header: l10n.wireGuardServerSettings,
            children: [
              ..._keyRows(context),
              AdaptiveFormTextField(
                label: l10n.listenPort,
                controller: _listenPort,
                keyboardType: numericAddressKeyboard,
                helper: l10n.wireGuardListenPortHelper,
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
                onChanged: (_) {
                  _ownMtuChosen = true;
                  setState(() {});
                },
              ),
            ],
          ),
          AdaptiveFormSection(
            header: l10n.wireGuardFirewallZone,
            children: [
              if (widget.zonesUnavailable)
                WireGuardNotice(
                  key: const ValueKey('wireguard-zones-unavailable'),
                  text: l10n.wireGuardZonesUnavailable,
                  kind: WireGuardNoticeKind.warning,
                ),
              AdaptiveFormPicker<String>(
                label: l10n.wireGuardFirewallZone,
                value: zoneValue,
                choices: _zoneChoices(context),
                onChanged: _selectZone,
              ),
              ..._zoneNotices(context),
            ],
          ),
        ],
      ),
    );
  }

  List<Widget> _keyRows(BuildContext context) {
    final l10n = _l10nOf(context);
    final pair = _pair;
    return [
      if (pair != null)
        AdaptiveFormValueRow(
          label: l10n.publicKey,
          value: pair.publicKey,
          selectable: true,
        )
      else if (_generating)
        WireGuardNotice(text: l10n.wireGuardGeneratingKeys)
      else if (_keygenFailed)
        WireGuardNotice(
          text: l10n.wireGuardClientKeygenFailed,
          kind: WireGuardNoticeKind.error,
        ),
      if (_keygenFailed)
        AdaptiveFormButtonRow(
          label: l10n.retry,
          onPressed: _generating ? null : _generateKeys,
        ),
      if (pair != null)
        WireGuardNotice(text: l10n.wireGuardServerPublicKeyHint),
      AdaptiveFormButtonRow(
        label: l10n.wireGuardRegenerateKeyPair,
        onPressed: _generating ? null : _generateKeys,
      ),
    ];
  }

  List<Widget> _zoneNotices(BuildContext context) {
    final l10n = _l10nOf(context);
    final notices = <Widget>[];
    final existing = _selectedExistingZone();
    final portText = _portText();
    if (_zoneValue == _wireGuardZoneOwnedValue) {
      final zoneName = _dedicatedZoneName();
      notices.add(
        WireGuardNotice(text: l10n.wireGuardZoneDedicatedHint(zoneName)),
      );
      notices.add(
        WireGuardNotice(
          text: l10n.wireGuardZoneUdpAllowNote(portText),
          kind: WireGuardNoticeKind.warning,
        ),
      );
      notices.add(
        WireGuardNotice(text: l10n.wireGuardZoneForwardNote(zoneName)),
      );
    } else if (existing != null) {
      notices.add(
        WireGuardNotice(text: l10n.wireGuardZoneExistingHint(existing.name)),
      );
      if (WireGuardZonePlanner.isAppOwnedZone(existing)) {
        notices.add(WireGuardNotice(text: l10n.wireGuardZoneOwnedMarker));
      }
      if (existing.looksLikeWan) {
        notices.add(
          WireGuardNotice(
            text: l10n.wireGuardZoneWanWarning,
            kind: WireGuardNoticeKind.warning,
          ),
        );
        notices.add(
          WireGuardNotice(
            text: l10n.wireGuardZoneMtuFixNote,
            kind: WireGuardNoticeKind.info,
          ),
        );
        if (_mtu.text.trim() != '1280' && !_ownMtuChosen) {
          notices.add(
            AdaptiveFormButtonRow(
              label: l10n.wireGuardMtuUseRecommended,
              onPressed: _applyRecommendedMtu,
            ),
          );
        }
        notices.add(
          WireGuardNotice(
            text: l10n.wireGuardZoneUdpAllowNote(portText),
            kind: WireGuardNoticeKind.warning,
          ),
        );
      }
      if (existing.forward != 'ACCEPT') {
        notices.add(
          WireGuardNotice(
            text: l10n.wireGuardZoneForwardPolicyNote(existing.name),
            kind: WireGuardNoticeKind.warning,
          ),
        );
      } else {
        notices.add(
          WireGuardNotice(text: l10n.wireGuardZoneForwardNote(existing.name)),
        );
      }
    } else if (_zoneValue == _wireGuardZoneNoneValue) {
      notices.add(
        WireGuardNotice(
          text: l10n.wireGuardZoneNoneWarning(portText),
          kind: WireGuardNoticeKind.warning,
        ),
      );
    }
    notices.add(
      WireGuardNotice(
        text: l10n.wireGuardFirewallWarning(portText),
        kind: _zoneValue == _wireGuardZoneNoneValue
            ? WireGuardNoticeKind.warning
            : WireGuardNoticeKind.info,
      ),
    );
    return notices;
  }
}
