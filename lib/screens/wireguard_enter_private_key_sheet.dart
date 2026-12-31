import 'package:flutter/widgets.dart';

import 'package:luci_mobile/l10n/luci_localizations.dart';
import 'package:luci_mobile/services/wireguard_validators.dart';
import 'package:luci_mobile/widgets/platform_ui/platform_ui.dart';

/// Sheet used to enter an existing client private key without leaving the
/// config screen (when the stored key is missing or mismatched).
class WireGuardEnterPrivateKeySheet extends StatefulWidget {
  const WireGuardEnterPrivateKeySheet({super.key});

  @override
  State<WireGuardEnterPrivateKeySheet> createState() =>
      _EnterPrivateKeySheetState();
}

class _EnterPrivateKeySheetState extends State<WireGuardEnterPrivateKeySheet> {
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
