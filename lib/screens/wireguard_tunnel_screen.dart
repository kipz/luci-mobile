import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'package:luci_mobile/design/luci_design_system.dart';
import 'package:luci_mobile/l10n/failure_text.dart';
import 'package:luci_mobile/l10n/luci_localizations.dart';
import 'package:luci_mobile/models/uci_change.dart';
import 'package:luci_mobile/screens/wireguard_add_client_screen.dart';
import 'package:luci_mobile/screens/wireguard_client_config_screen.dart';
import 'package:luci_mobile/screens/wireguard_peer_sheet.dart';
import 'package:luci_mobile/screens/wireguard_tunnel_edit_sheet.dart';
import 'package:luci_mobile/services/uci_changeset_service.dart';
import 'package:luci_mobile/services/wireguard_planner.dart';
import 'package:luci_mobile/services/wireguard_validators.dart';
import 'package:luci_mobile/state/wireguard_notifier.dart';
import 'package:luci_mobile/models/wireguard_config.dart';
import 'package:luci_mobile/state/wireguard_ui.dart';
import 'package:luci_mobile/utils/format_bytes.dart';
import 'package:luci_mobile/widgets/luci_app_bar.dart';
import 'package:luci_mobile/widgets/luci_apply_progress.dart';
import 'package:luci_mobile/widgets/luci_loading_states.dart';
import 'package:luci_mobile/widgets/platform_ui/platform_ui.dart';
import 'package:luci_mobile/widgets/platform_ui/vocabulary.dart';
import 'package:luci_mobile/widgets/wireguard_widgets.dart';

/// One resolved detail field: its label, display value, and whether the
/// value should be selectable/copyable (keys and addresses).
typedef _Field = ({String label, String value, bool selectable});

/// Detail for one WireGuard tunnel: server settings and every peer with its
/// configured and live fields. When the login may manage WireGuard, offers
/// Add client, edit tunnel, regenerate server keys, enable/disable, delete
/// tunnel and per-peer edit/delete (via the peer sheet) and Show config/QR.
class WireGuardTunnelScreen extends ConsumerStatefulWidget {
  const WireGuardTunnelScreen({
    super.key,
    required this.tunnelName,
    this.initialActivationError,
  });

  final String tunnelName;

  /// Activation failure handed over right after creating this tunnel. Seeded
  /// into the saved-but-inactive banner so the user can retry activation.
  final Object? initialActivationError;

  @override
  ConsumerState<WireGuardTunnelScreen> createState() =>
      _WireGuardTunnelScreenState();
}

class _WireGuardTunnelScreenState extends ConsumerState<WireGuardTunnelScreen> {
  bool _busy = false;

  /// A failed activation after a confirmed apply: the config is saved on the
  /// router but the kernel may still run the previous state. Shown as a
  /// banner with Retry activation until retried or dismissed.
  WireGuardMutationResult? _inactive;

  @override
  void initState() {
    super.initState();
    final error = widget.initialActivationError;
    if (error != null) {
      _inactive = WireGuardMutationResult(
        outcome: const ApplyOutcome(
          phase: ApplyPhase.confirmed,
          applied: UciChangeSet.empty(),
        ),
        activated: false,
        activationError: error,
      );
      // Persist immediately so leaving/returning keeps the banner/retry.
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted) return;
        final stored = ref
            .read(wireGuardInactiveProvider)
            .containsKey(widget.tunnelName);
        if (!stored) {
          ref
              .read(wireGuardInactiveProvider.notifier)
              .mark(widget.tunnelName, error);
        }
      });
    }
  }

  Future<void> _refresh() async {
    invalidateWireGuard(ref);
    try {
      await ref.read(wireguardTunnelsProvider.future);
    } catch (_) {
      // Rendered by the provider's AsyncValue; a refresh gesture should
      // finish without an unhandled future error.
    }
  }

  Future<void> _runMutation(
    BuildContext context,
    Future<WireGuardMutationResult> Function(ApplyProgress progress) work, {
    bool showSnackBar = true,
    String Function(WireGuardMutationResult result)? successMessage,
  }) async {
    if (_busy) return;
    setState(() => _busy = true);
    _lastMutationResult = null;
    try {
      await runApply(
        context,
        messageBuilder: (ctx, outcome) {
          final mutation = _lastMutationResult;
          if (mutation != null && showSnackBar) {
            if (mutation.unverified) {
              return ctx.l10n.wireGuardActivationUnverified;
            }
            if (mutation.savedButInactive) {
              return ctx.l10n.wireGuardSavedNotActive;
            }
            if (mutation.failed) {
              return mutation.message != null
                  ? apiErrorText(ctx, mutation.message!)
                  : applyOutcomeMessage(ctx, outcome);
            }
            if (mutation.ready && successMessage != null) {
              return successMessage(mutation);
            }
          }
          if (mutation != null && !showSnackBar) return '';
          return applyOutcomeMessage(ctx, outcome);
        },
        typeBuilder: (outcome) {
          final mutation = _lastMutationResult;
          if (mutation != null && mutation.savedButInactive) {
            return AdaptiveSnackBarType.warning;
          }
          if (mutation != null && mutation.failed) {
            return AdaptiveSnackBarType.error;
          }
          return applyOutcomeType(outcome);
        },
        work: (progress) async {
          final mutation = await work(progress);
          _lastMutationResult = mutation;
          return mutation.outcome;
        },
      );
      if (!mounted) return;
      final mutation = _lastMutationResult;
      invalidateAfterWireGuardChange(ref);
      if (mutation == null) return;
      if (mutation.ready || mutation.failed) {
        if (_inactive != null) {
          setState(() => _inactive = null);
        }
        ref.read(wireGuardInactiveProvider.notifier).clear(widget.tunnelName);
      }
      if (!mounted) return;
      if (mutation.savedButInactive) {
        final error =
            mutation.activationError ??
            (mutation.unverified
                ? 'WireGuard interface activation could not be verified'
                : 'WireGuard interface did not activate');
        setState(() => _inactive = mutation);
        if (mutation.unverified) {
          ref
              .read(wireGuardInactiveProvider.notifier)
              .markUnverified(widget.tunnelName, error);
        } else {
          ref
              .read(wireGuardInactiveProvider.notifier)
              .mark(widget.tunnelName, error);
        }
      } else if (mutation.failed) {
        // runApply already showed the error snackbar (single notice).
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  WireGuardMutationResult? _lastMutationResult;

  Future<void> _addClient(WireGuardTunnel tunnel, BuildContext context) async {
    if (_busy) return;
    final mutations = ref.read(wireGuardMutationsProvider);
    setState(() => _busy = true);
    final rawTunnel = ref.read(wireGuardRawTunnelProvider(tunnel.name)).value;
    final peerAllowed = [for (final peer in tunnel.peers) peer.allowedIps];
    // Prefer the backend allocator (handles IPv4 and IPv6 subnets and skips
    // the router's own addresses); fall back to the UI helper.
    final next = rawTunnel == null
        ? null
        : WireGuardPlanner.nextAddresses(rawTunnel);
    final suggestedAddress =
        next?.ipv4 ??
        suggestNextClientAddress(
          tunnelAddresses: tunnel.addresses,
          existingPeerAllowedIps: peerAllowed,
        );
    var hints = const <({String source, String host})>[];
    try {
      hints = await mutations.endpointHints(tunnel: tunnel);
    } catch (_) {
      // Hints are best-effort.
    } finally {
      if (mounted) setState(() => _busy = false);
    }
    if (!context.mounted) return;
    final plan = await showAdaptiveFormSheet<WireGuardAddClientPlan>(
      context: context,
      material: const AdaptiveFormMaterialPresentation.bottomSheet(),
      builder: (_) => WireGuardAddClientSheet(
        tunnel: tunnel,
        endpointHints: hints,
        suggestedAddress: suggestedAddress,
        suggestedDns: _defaultDnsFor(tunnel, hints),
      ),
    );
    if (plan == null || !context.mounted) return;
    // Keep raw tunnel unused warning-free.
    assert(rawTunnel == null || rawTunnel.name == tunnel.name);
    await _runMutation(
      context,
      (progress) => mutations.addClient(
        tunnel,
        plan,
        onPhase: progress.update,
        context: context,
      ),
      successMessage: (m) => context.l10n.wireGuardClientSuccess,
    );
    // Once activation fails after a confirmed apply, the banner's retry
    // activation is the recovery path; do not open the config/QR screen.
    final result = _lastMutationResult;
    if (!context.mounted) return;
    if (result != null && result.ready) {
      final oneTime = !plan.client.keepPrivateKey;
      if (oneTime &&
          (result.clientConfig == null || result.clientConfig!.isEmpty)) {
        // With keep-private-key OFF the key only exists in memory; without
        // the one-time config from the adapter there is nothing to reveal.
        // Say so instead of opening an empty screen.
        return;
      }
      // Only after confirmed apply + successful activation (verified live):
      // open the client config/QR screen. Never show QR on failure/rollback/
      // inactive/unverified. The config screen keeps the QR/config hidden
      // behind the reveal gate; keep-off configs are one-time only.
      final peerIdentity = _peerIdentityFor(
        result,
        plan.client.description,
        tunnel,
      );
      await pushAdaptivePage<void>(
        context,
        (_) => WireGuardClientConfigScreen(
          tunnelName: tunnel.name,
          peerIdentity: peerIdentity,
          initialConfig: result.clientConfig,
          peerPublicKey: result.peerPublicKey,
          justAdded: true,
          oneTimeConfig: oneTime,
        ),
      );
    }
  }

  String _peerIdentityFor(
    WireGuardMutationResult result,
    String description,
    WireGuardTunnel tunnel,
  ) {
    if (result.peerSection != null && result.peerSection!.isNotEmpty) {
      return result.peerSection!;
    }
    // Fall back to the refreshed tunnel (the pre-add view does not contain
    // the new peer); the config screen only shows keys if the section stores
    // them.
    final refreshed = ref
        .read(wireGuardOverviewProvider)
        .value
        ?.byName(tunnel.name);
    for (final p in refreshed?.peers ?? tunnel.peers) {
      if ((p.description ?? '') == description && p.section != null) {
        return p.section!;
      }
    }
    return description;
  }

  String _defaultDnsFor(
    WireGuardTunnel tunnel,
    List<({String source, String host})> hints,
  ) {
    final lan = ref.read(wireGuardLanIpv4Provider).value;
    if (lan != null && lan.isNotEmpty) return lan;
    for (final cidr in tunnel.addresses) {
      final ip = cidr.split('/').first;
      if (!ip.contains(':') && ip.isNotEmpty) return ip;
    }
    return '';
  }

  Future<void> _deleteTunnel(
    WireGuardTunnel tunnel,
    BuildContext context,
  ) async {
    if (_busy) return;
    final l10n = context.l10n;
    final confirmed = await AdaptiveAlertDialog.confirm(
      context: context,
      title: l10n.wireGuardDeleteTunnelTitle(tunnel.name),
      message: l10n.wireGuardDeleteTunnelWarning(tunnel.name),
      confirmLabel: l10n.wireGuardDelete,
      cancelLabel: l10n.cancel,
      destructive: true,
    );
    if (!confirmed || !context.mounted) return;
    final mutations = ref.read(wireGuardMutationsProvider);
    await _runMutation(
      context,
      (progress) => mutations.deleteTunnel(
        tunnel,
        onPhase: progress.update,
        context: context,
      ),
      successMessage: (_) => l10n.wireGuardTunnelDeleted,
    );
    final result = _lastMutationResult;
    if (!context.mounted) return;
    if (result != null && result.applied) {
      ref.read(wireGuardInactiveProvider.notifier).clear(tunnel.name);
      // The delete is saved; the kernel may still list the interface until
      // the router reloads it. Pass the pending notice to the list, which
      // shows it (and the refreshed list marks the tunnel if it is still
      // reported live).
      Navigator.of(context).maybePop('deleted');
    }
  }

  Future<void> _setTunnelEnabled(
    WireGuardTunnel tunnel,
    bool enabled,
    BuildContext context,
  ) async {
    if (_busy) return;
    final mutations = ref.read(wireGuardMutationsProvider);
    await _runMutation(
      context,
      (progress) => mutations.setTunnelEnabled(
        tunnel,
        enabled,
        onPhase: progress.update,
        context: context,
      ),
      successMessage: (_) => enabled
          ? context.l10n.wireGuardTunnelEnabled
          : context.l10n.wireGuardTunnelDisabled,
    );
  }

  Future<void> _regenerateServerKeys(
    WireGuardTunnel tunnel,
    BuildContext context,
  ) async {
    if (_busy) return;
    final l10n = context.l10n;
    final confirmed = await AdaptiveAlertDialog.confirm(
      context: context,
      title: l10n.wireGuardRegenerateServerKeysTitle,
      message:
          '${l10n.wireGuardRegenerateServerKeysWarning}\n\n'
          '${l10n.wireGuardRegenerateServerKeysConfirmHint}',
      confirmLabel: l10n.wireGuardRegenerateServerKeys,
      cancelLabel: l10n.cancel,
      destructive: true,
    );
    if (!confirmed || !context.mounted) return;
    final mutations = ref.read(wireGuardMutationsProvider);
    await _runMutation(
      context,
      (progress) => mutations.regenerateServerKeys(
        tunnel,
        onPhase: progress.update,
        context: context,
      ),
    );
  }

  Future<void> _editTunnel(WireGuardTunnel tunnel, BuildContext context) async {
    if (_busy) return;
    final mutations = ref.read(wireGuardMutationsProvider);
    final result = await showAdaptiveFormSheet<WireGuardTunnelSheetResult>(
      context: context,
      material: const AdaptiveFormMaterialPresentation.bottomSheet(),
      builder: (_) => WireGuardTunnelEditSheet(tunnel: tunnel),
    );
    if (result == null || !context.mounted) return;
    if (result.regenerateKeys) {
      await _runMutation(
        context,
        (progress) => mutations.regenerateServerKeys(
          tunnel,
          onPhase: progress.update,
          context: context,
        ),
      );
      return;
    }
    final edit = result.edit;
    if (edit == null) return;
    await _runMutation(
      context,
      (progress) => mutations.updateTunnel(
        tunnel,
        edit,
        onPhase: progress.update,
        context: context,
      ),
    );
  }

  Future<void> _editPeer(
    WireGuardTunnel tunnel,
    WireGuardPeerStatus peer,
    BuildContext context,
  ) async {
    if (_busy) return;
    final mutations = ref.read(wireGuardMutationsProvider);
    final result = await showAdaptiveFormSheet<WireGuardPeerSheetResult>(
      context: context,
      material: const AdaptiveFormMaterialPresentation.bottomSheet(),
      builder: (_) => WireGuardPeerSheet(
        peer: peer,
        hasStoredPrivateKey: peer.hasPrivateKey,
      ),
    );
    if (result == null || !context.mounted) return;
    // Removing a key is a local UCI option change only; the peer's wire
    // configuration is unchanged, so it is not applied through the router.
    // (The button is hidden while the tunnel is disabled.)
    if (result.remove) {
      await _runMutation(
        context,
        (progress) => mutations.deletePeer(
          tunnel,
          peer,
          onPhase: progress.update,
          context: context,
        ),
      );
      return;
    }
    if (result.removeKey) {
      await _runMutation(
        context,
        (progress) => mutations.removeStoredClientKey(
          tunnel,
          peer,
          onPhase: progress.update,
          context: context,
        ),
      );
      return;
    }
    final edit = result.edit;
    if (edit == null) return;
    await _runMutation(
      context,
      (progress) => mutations.updatePeer(
        tunnel,
        peer,
        edit,
        onPhase: progress.update,
        context: context,
      ),
    );
  }

  Future<void> _showClientConfig(
    WireGuardTunnel tunnel,
    WireGuardPeerStatus peer,
    BuildContext context,
  ) async {
    await pushAdaptivePage<void>(
      context,
      (_) => WireGuardClientConfigScreen(
        tunnelName: tunnel.name,
        peerIdentity: peer.identity,
      ),
    );
  }

  Future<void> _retryActivation(
    WireGuardTunnel tunnel,
    BuildContext context,
  ) async {
    if (_busy) return;
    final mutations = ref.read(wireGuardMutationsProvider);
    setState(() => _busy = true);
    try {
      final result = await mutations.retryActivation(tunnel, context: context);
      if (!mounted) return;
      invalidateAfterWireGuardChange(ref);
      if (result.ready) {
        setState(() => _inactive = null);
        ref.read(wireGuardInactiveProvider.notifier).clear(widget.tunnelName);
        if (context.mounted) {
          AdaptiveSnackBar.show(
            context,
            message: context.l10n.wireGuardActivationRetried,
            type: AdaptiveSnackBarType.success,
          );
        }
      } else if (context.mounted) {
        setState(() => _inactive = result);
        final error =
            result.activationError ??
            (result.unverified
                ? 'WireGuard interface activation could not be verified'
                : 'WireGuard interface did not activate');
        if (result.unverified) {
          ref
              .read(wireGuardInactiveProvider.notifier)
              .markUnverified(widget.tunnelName, error);
        } else {
          ref
              .read(wireGuardInactiveProvider.notifier)
              .mark(widget.tunnelName, error);
        }
        final detail = result.activationError == null
            ? null
            : apiErrorText(context, result.activationError!);
        AdaptiveSnackBar.show(
          context,
          message: result.unverified
              ? context.l10n.wireGuardActivationUnverified
              : detail == null
              ? context.l10n.wireGuardStillNotActive
              : '${context.l10n.wireGuardStillNotActive}: $detail',
          type: AdaptiveSnackBarType.error,
        );
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final manage = ref.watch(wireGuardManageProvider);
    final async = ref.watch(wireGuardTunnelProvider(widget.tunnelName));
    final overview = ref.watch(wireGuardOverviewProvider).value;
    final nowSeconds = ref.watch(wireGuardNowSecondsProvider)();
    final readOnly = !manage.available;

    final grouped = PlatformUiCapabilities.isIOS
        ? CupertinoColors.systemGroupedBackground.resolveFrom(context)
        : null;

    return AdaptiveLuciScaffold(
      backgroundColor: grouped,
      appBar: LuciAppBar(
        title: widget.tunnelName,
        showBack: true,
        backgroundColor: grouped?.withValues(alpha: 0.94),
        actions: [
          if (_busy)
            const Center(
              child: Padding(
                padding: EdgeInsets.symmetric(horizontal: LuciSpacing.xs),
                child: SizedBox.square(
                  dimension: 18,
                  child: AdaptiveProgressIndicator(strokeWidth: 2),
                ),
              ),
            ),
          if (!readOnly)
            LuciAppBarAction(
              sfSymbol: 'plus',
              materialIcon: Icons.add,
              tooltip: l10n.wireGuardAddClient,
              onPressed: _busy
                  ? null
                  : () {
                      final tunnel = async.value;
                      if (tunnel != null) _addClient(tunnel, context);
                    },
            ),
          if (!readOnly)
            LuciAppBarAction(
              sfSymbol: 'pencil',
              materialIcon: Icons.edit_outlined,
              tooltip: l10n.wireGuardEditTunnel,
              onPressed: _busy
                  ? null
                  : () {
                      final tunnel = async.value;
                      if (tunnel != null) _editTunnel(tunnel, context);
                    },
            ),
          if (!readOnly)
            LuciAppBarAction(
              sfSymbol: 'trash',
              materialIcon: Icons.delete_outline,
              tooltip: l10n.wireGuardDeleteTunnel,
              onPressed: _busy
                  ? null
                  : () {
                      final tunnel = async.value;
                      if (tunnel != null) _deleteTunnel(tunnel, context);
                    },
            ),
        ],
      ),
      body: AdaptiveRefreshIndicator(
        onRefresh: _refresh,
        child: async.when(
          loading: () => ListView(
            physics: const AlwaysScrollableScrollPhysics(),
            padding: const EdgeInsets.all(LuciSpacing.md),
            children: const [LuciCardSkeleton(contentLines: 6)],
          ),
          error: (error, _) => LuciMessageState(
            icon: Icons.error_outline,
            title: l10n.wireGuardLoadFailed,
            message: apiErrorText(context, error),
            action: l10n.retry,
            onAction: () => invalidateWireGuard(ref),
          ),
          data: (tunnel) {
            if (tunnel == null) {
              return LuciMessageState(
                icon: Icons.vpn_lock_outlined,
                title: l10n.wireGuardTunnelNotFound(widget.tunnelName),
                message: l10n.wireGuardNoTunnels,
                action: l10n.retry,
                onAction: () => invalidateWireGuard(ref),
              );
            }
            return _detail(
              context,
              tunnel,
              readOnly: readOnly,
              liveUnavailable: overview?.liveStatusUnavailable ?? false,
              nowSeconds: nowSeconds,
            );
          },
        ),
      ),
    );
  }

  Widget _detail(
    BuildContext context,
    WireGuardTunnel tunnel, {
    required bool readOnly,
    required bool liveUnavailable,
    required int nowSeconds,
  }) {
    final l10n = context.l10n;
    ref.watch(wireGuardInactiveProvider);
    final storedInactive = ref.read(
      wireGuardInactiveProvider,
    )[widget.tunnelName];
    final storedUnverified =
        storedInactive != null &&
        ref
            .read(wireGuardInactiveProvider.notifier)
            .isUnverified(widget.tunnelName);
    final inactive =
        _inactive ??
        (storedInactive == null
            ? null
            : WireGuardMutationResult(
                outcome: const ApplyOutcome(
                  phase: ApplyPhase.confirmed,
                  applied: UciChangeSet.empty(),
                ),
                activated: false,
                activationUnverified: storedUnverified,
                activationError: storedUnverified ? null : storedInactive,
              ));
    final notices = <Widget>[
      if (readOnly) const WireGuardReadOnlyBanner(),
      if (inactive != null)
        WireGuardInactiveBanner(
          unverified: inactive.unverified,
          detail: inactive.activationError == null
              ? null
              : apiErrorText(context, inactive.activationError!),
          busy: _busy,
          onRetry: () => _retryActivation(tunnel, context),
          onDismiss: () {
            setState(() => _inactive = null);
            ref
                .read(wireGuardInactiveProvider.notifier)
                .clear(widget.tunnelName);
          },
        ),
      if (liveUnavailable && !tunnel.statusKnown)
        Padding(
          padding: const EdgeInsets.fromLTRB(
            LuciSpacing.md,
            LuciSpacing.sm,
            LuciSpacing.md,
            0,
          ),
          child: Text(
            l10n.wireGuardStatusUnavailableHint,
            style: LuciTextStyles.cardSubtitle(context),
          ),
        ),
    ];
    if (PlatformUiCapabilities.isIOS) {
      return ListView(
        physics: const AlwaysScrollableScrollPhysics(),
        padding: const EdgeInsets.only(
          top: LuciSpacing.sm,
          bottom: LuciSpacing.xl,
        ),
        children: [
          ...notices,
          AdaptiveFormSection(
            header: l10n.wireGuardServer,
            children: [
              for (final field in _serverFields(context, tunnel, nowSeconds))
                AdaptiveFormValueRow(
                  label: field.label,
                  value: field.value,
                  selectable: field.selectable,
                ),
              if (!readOnly) ...[
                AdaptiveFormButtonRow(
                  label: tunnel.disabled
                      ? l10n.wireGuardEnableTunnel
                      : l10n.wireGuardDisableTunnel,
                  onPressed: _busy
                      ? null
                      : () =>
                            _setTunnelEnabled(tunnel, tunnel.disabled, context),
                ),
                AdaptiveFormButtonRow(
                  label: l10n.wireGuardEditTunnel,
                  onPressed: _busy ? null : () => _editTunnel(tunnel, context),
                ),
                AdaptiveFormButtonRow(
                  label: l10n.wireGuardRegenerateServerKeys,
                  destructive: true,
                  onPressed: _busy
                      ? null
                      : () => _regenerateServerKeys(tunnel, context),
                ),
              ],
            ],
          ),
          if (!readOnly)
            AdaptiveFormSection(
              children: [
                AdaptiveFormButtonRow(
                  label: l10n.wireGuardDeleteTunnel,
                  destructive: true,
                  onPressed: _busy
                      ? null
                      : () => _deleteTunnel(tunnel, context),
                ),
              ],
            ),
          for (final peer in tunnel.peers)
            AdaptiveFormSection(
              header: peer.peerTitle,
              children: [
                for (final field in _peerFields(
                  context,
                  peer,
                  tunnel.statusKnown,
                  nowSeconds,
                ))
                  AdaptiveFormValueRow(
                    label: field.label,
                    value: field.value,
                    selectable: field.selectable,
                  ),
                if (peer.hasPrivateKey)
                  AdaptiveFormButtonRow(
                    label: l10n.wireGuardShowClientConfig,
                    onPressed: _busy
                        ? null
                        : () => _showClientConfig(tunnel, peer, context),
                  ),
                if (!readOnly) ...[
                  if (!peer.hasPrivateKey)
                    AdaptiveFormButtonRow(
                      label: l10n.wireGuardSetupClientConfig,
                      onPressed: _busy
                          ? null
                          : () => _showClientConfig(tunnel, peer, context),
                    ),
                  AdaptiveFormButtonRow(
                    label: l10n.edit,
                    onPressed: _busy
                        ? null
                        : () => _editPeer(tunnel, peer, context),
                  ),
                ],
              ],
            ),
          if (tunnel.peers.isEmpty)
            Padding(
              padding: const EdgeInsets.all(LuciSpacing.md),
              child: Text(
                l10n.wireGuardNoPeers,
                style: LuciTextStyles.cardSubtitle(context),
              ),
            ),
        ],
      );
    }
    return ListView(
      physics: const AlwaysScrollableScrollPhysics(),
      padding: const EdgeInsets.only(bottom: LuciSpacing.xl),
      children: [
        ...notices,
        _androidCard(
          context,
          header: l10n.wireGuardServer,
          fields: _serverFields(context, tunnel, nowSeconds),
          footer: readOnly
              ? null
              : Wrap(
                  spacing: LuciSpacing.sm,
                  runSpacing: LuciSpacing.xs,
                  children: [
                    AdaptiveButton(
                      onPressed: _busy
                          ? null
                          : () => _addClient(tunnel, context),
                      label: l10n.wireGuardAddClient,
                      materialIcon: Icons.person_add_alt_1,
                      sfSymbol: const SFSymbol('person.badge.plus'),
                      style: AdaptiveButtonStyle.filled,
                      size: AdaptiveButtonSize.small,
                      minSize: const Size(48, 48),
                    ),
                    AdaptiveButton(
                      onPressed: _busy
                          ? null
                          : () => _editTunnel(tunnel, context),
                      label: l10n.wireGuardEditTunnel,
                      style: AdaptiveButtonStyle.plain,
                      size: AdaptiveButtonSize.small,
                      minSize: const Size(48, 48),
                    ),
                    AdaptiveButton(
                      onPressed: _busy
                          ? null
                          : () => _setTunnelEnabled(
                              tunnel,
                              tunnel.disabled,
                              context,
                            ),
                      label: tunnel.disabled
                          ? l10n.wireGuardEnableTunnel
                          : l10n.wireGuardDisableTunnel,
                      style: AdaptiveButtonStyle.plain,
                      size: AdaptiveButtonSize.small,
                      minSize: const Size(48, 48),
                    ),
                    AdaptiveButton(
                      onPressed: _busy
                          ? null
                          : () => _deleteTunnel(tunnel, context),
                      label: l10n.wireGuardDeleteTunnel,
                      style: AdaptiveButtonStyle.plain,
                      color: Theme.of(context).colorScheme.error,
                      size: AdaptiveButtonSize.small,
                      minSize: const Size(48, 48),
                    ),
                  ],
                ),
        ),
        if (tunnel.peers.isEmpty)
          Padding(
            padding: const EdgeInsets.all(LuciSpacing.md),
            child: Text(
              l10n.wireGuardNoPeers,
              style: LuciTextStyles.cardSubtitle(context),
            ),
          )
        else
          for (final peer in tunnel.peers)
            _androidCard(
              context,
              header: peer.peerTitle,
              fields: _peerFields(
                context,
                peer,
                tunnel.statusKnown,
                nowSeconds,
              ),
              trailing: WireGuardStatusPill(
                label: _peerStatusText(
                  context,
                  peer,
                  tunnel.statusKnown,
                  nowSeconds,
                ),
                active:
                    tunnel.statusKnown &&
                    peer.isConnectedAt(nowSeconds) &&
                    !peer.disabled,
              ),
              footer: (readOnly && !peer.hasPrivateKey)
                  ? null
                  : Wrap(
                      spacing: LuciSpacing.sm,
                      runSpacing: LuciSpacing.xs,
                      children: [
                        if (peer.hasPrivateKey || !readOnly)
                          AdaptiveButton(
                            onPressed: _busy
                                ? null
                                : () =>
                                      _showClientConfig(tunnel, peer, context),
                            label: peer.hasPrivateKey
                                ? l10n.wireGuardShowConfig
                                : l10n.wireGuardSetupConfig,
                            style: AdaptiveButtonStyle.plain,
                            size: AdaptiveButtonSize.small,
                            minSize: const Size(48, 48),
                          ),
                        if (!readOnly)
                          AdaptiveButton(
                            onPressed: _busy
                                ? null
                                : () => _editPeer(tunnel, peer, context),
                            label: l10n.edit,
                            style: AdaptiveButtonStyle.plain,
                            size: AdaptiveButtonSize.small,
                            minSize: const Size(48, 48),
                          ),
                      ],
                    ),
            ),
      ],
    );
  }

  List<_Field> _serverFields(
    BuildContext context,
    WireGuardTunnel tunnel,
    int nowSeconds,
  ) {
    final l10n = context.l10n;
    return [
      (
        label: l10n.statusLabel,
        value: tunnel.statusText(context),
        selectable: false,
      ),
      if (tunnel.effectivePublicKey != null)
        (
          label: l10n.publicKey,
          value: tunnel.effectivePublicKey!,
          selectable: true,
        ),
      if (tunnel.listenPortKnown)
        (
          label: l10n.listenPort,
          value: '${tunnel.effectiveListenPort}',
          selectable: false,
        ),
      if (tunnel.addresses.isNotEmpty)
        (
          label: l10n.addresses,
          value: tunnel.addresses.join(', '),
          selectable: true,
        ),
      if (tunnel.mtu != null)
        (label: l10n.mtu, value: '${tunnel.mtu}', selectable: false),
      if (tunnel.displayedFwmark != null && tunnel.displayedFwmark!.isNotEmpty)
        (label: l10n.fwmark, value: tunnel.displayedFwmark!, selectable: true),
      (
        label: l10n.peers,
        value: tunnel.peerSummaryText(context, nowSeconds),
        selectable: false,
      ),
    ];
  }

  static String _peerStatusText(
    BuildContext context,
    WireGuardPeerStatus peer,
    bool tunnelStatusKnown,
    int nowSeconds,
  ) {
    final l10n = context.l10n;
    if (peer.disabled) return l10n.disabled;
    if (!tunnelStatusKnown) return l10n.statusUnavailable;
    return peer.isConnectedAt(nowSeconds) ? l10n.connected : l10n.disconnected;
  }

  List<_Field> _peerFields(
    BuildContext context,
    WireGuardPeerStatus peer,
    bool tunnelStatusKnown,
    int nowSeconds,
  ) {
    final l10n = context.l10n;
    final endpoint = peer.effectiveEndpoint;
    final status = _peerStatusText(
      context,
      peer,
      tunnelStatusKnown,
      nowSeconds,
    );
    return [
      (label: l10n.statusLabel, value: status, selectable: false),
      (label: l10n.publicKey, value: peer.publicKey, selectable: true),
      if (peer.allowedIps.isNotEmpty)
        (
          label: l10n.allowedIps,
          value: peer.allowedIps.join(', '),
          selectable: true,
        ),
      (
        label: l10n.endpoint,
        value: endpoint ?? l10n.none,
        selectable: endpoint != null && endpoint.isNotEmpty,
      ),
      (
        label: l10n.lastHandshake,
        value: tunnelStatusKnown
            ? formatHandshake(context, peer.lastHandshakeTime)
            : l10n.statusUnavailable,
        selectable: false,
      ),
      (
        label: l10n.received,
        value: peer.transferRx == null
            ? l10n.statusUnavailable
            : formatBytes(peer.transferRx!, decimals: 2),
        selectable: false,
      ),
      (
        label: l10n.transmitted,
        value: peer.transferTx == null
            ? l10n.statusUnavailable
            : formatBytes(peer.transferTx!, decimals: 2),
        selectable: false,
      ),
      (
        label: l10n.persistentKeepalive,
        value: formatKeepalive(context, peer.effectivePersistentKeepalive),
        selectable: false,
      ),
    ];
  }

  Widget _androidCard(
    BuildContext context, {
    required String header,
    required List<_Field> fields,
    Widget? trailing,
    Widget? footer,
  }) {
    return AdaptiveCard(
      margin: const EdgeInsets.fromLTRB(
        LuciSpacing.md,
        LuciSpacing.sm,
        LuciSpacing.md,
        LuciSpacing.xs,
      ),
      child: Padding(
        padding: const EdgeInsets.all(LuciSpacing.md),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    header,
                    style: LuciTextStyles.cardTitle(context),
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                ?trailing,
              ],
            ),
            const SizedBox(height: LuciSpacing.sm),
            for (final field in fields)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 3),
                child: WireGuardCopyRow(
                  label: field.label,
                  value: field.value,
                  copyLabel: field.label,
                  monospace: field.selectable,
                  copyable: field.selectable,
                ),
              ),
            if (footer != null) ...[
              const SizedBox(height: LuciSpacing.sm),
              footer,
            ],
          ],
        ),
      ),
    );
  }
}
