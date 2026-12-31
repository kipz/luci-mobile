import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'package:luci_mobile/design/luci_design_system.dart';
import 'package:luci_mobile/l10n/failure_text.dart';
import 'package:luci_mobile/l10n/luci_localizations.dart';
import 'package:luci_mobile/models/router_capabilities.dart';
import 'package:luci_mobile/screens/wireguard_create_tunnel_screen.dart';
import 'package:luci_mobile/screens/wireguard_tunnel_screen.dart';
import 'package:luci_mobile/state/feature_providers.dart';
import 'package:luci_mobile/state/wireguard_notifier.dart';
import 'package:luci_mobile/state/wireguard_ui.dart';
import 'package:luci_mobile/widgets/luci_app_bar.dart';
import 'package:luci_mobile/widgets/luci_apply_progress.dart';
import 'package:luci_mobile/widgets/luci_feature_gate.dart';
import 'package:luci_mobile/widgets/luci_loading_states.dart';
import 'package:luci_mobile/widgets/package_install_action.dart';
import 'package:luci_mobile/widgets/platform_ui/platform_ui.dart';
import 'package:luci_mobile/widgets/platform_ui/vocabulary.dart';
import 'package:luci_mobile/widgets/wireguard_widgets.dart';

/// WireGuard tunnels and their peers.
///
/// The list comes from `uci.get network`, enriched with live kernel status
/// from `luci.wireguard.getWgInstances`. A live-status failure degrades to
/// configuration-only rows instead of failing the screen.
///
/// When the login may manage WireGuard ([wireGuardManageProvider]), offers
/// adding a tunnel (navigation action and empty-state button) which opens
/// the create-tunnel form, applies the network + firewall batch and opens
/// the new tunnel on success.
class WireGuardScreen extends ConsumerStatefulWidget {
  const WireGuardScreen({super.key});

  @override
  ConsumerState<WireGuardScreen> createState() => _WireGuardScreenState();
}

class _WireGuardScreenState extends ConsumerState<WireGuardScreen> {
  bool _busy = false;
  bool _loadingHints = false;
  String? _pendingNotice;

  Future<void> _refresh() async {
    invalidateWireGuard(ref);
    try {
      await ref.read(wireguardTunnelsProvider.future);
    } catch (_) {
      // The error is rendered by the provider's AsyncValue (retry state);
      // let the refresh gesture complete instead of throwing an unhandled
      // future error.
    }
  }

  Future<void> _createTunnel() async {
    if (_busy) return;
    // Show a busy affordance while the endpoint/zone context loads; the
    // provider is normally fast, but a slow router must not look frozen.
    setState(() {
      _busy = true;
      _loadingHints = true;
    });
    WireGuardCreateContext data;
    var contextFailed = false;
    try {
      data = await ref.read(wireGuardCreateContextProvider.future);
    } catch (_) {
      // The zone/context read failed: do not present "no zones" as the
      // truth; the form explains that the zones could not be read.
      data = const WireGuardCreateContext();
      contextFailed = true;
    } finally {
      if (mounted) {
        setState(() {
          _loadingHints = false;
        });
      }
    }
    if (!mounted) return;
    final request = await showAdaptiveFormSheet<WireGuardCreateTunnelRequest>(
      context: context,
      material: const AdaptiveFormMaterialPresentation.bottomSheet(),
      builder: (_) => WireGuardCreateTunnelSheet(
        contextData: data,
        zonesUnavailable: contextFailed || data.zonesUnavailable,
      ),
    );
    if (!mounted) return;
    setState(() => _busy = false);
    if (request == null) return;
    await _runCreate(request);
  }

  Future<void> _runCreate(WireGuardCreateTunnelRequest request) async {
    if (_busy) return;
    setState(() => _busy = true);
    final mutations = ref.read(wireGuardMutationsProvider);
    WireGuardMutationResult? mutation;
    try {
      await runApply(
        context,
        messageBuilder: (ctx, outcome) {
          final m = mutation;
          if (m != null) {
            if (m.unverified) return ctx.l10n.wireGuardActivationUnverified;
            if (m.savedButInactive) return ctx.l10n.wireGuardSavedNotActive;
            if (m.failed) {
              return m.message != null
                  ? apiErrorText(ctx, m.message!)
                  : applyOutcomeMessage(ctx, outcome);
            }
          }
          if (m?.ready ?? false) return ctx.l10n.wireGuardTunnelCreated;
          return applyOutcomeMessage(ctx, outcome);
        },
        typeBuilder: (outcome) {
          final m = mutation;
          if (m != null) {
            if (m.savedButInactive) return AdaptiveSnackBarType.warning;
            if (m.failed) return AdaptiveSnackBarType.error;
          }
          if (m?.ready ?? false) return AdaptiveSnackBarType.success;
          return applyOutcomeType(outcome);
        },
        work: (progress) async {
          final m = await mutations.createTunnel(
            request,
            onPhase: progress.update,
            context: context,
          );
          mutation = m;
          return m.outcome;
        },
      );
      if (!mounted) return;
      invalidateAfterWireGuardChange(ref);
      final m = mutation;
      if (m == null) return;
      final planWarnings = m.planWarnings;
      if (m.ready && planWarnings.isNotEmpty) {
        final warning = planWarnings.join(' ');
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (!mounted) return;
          setState(() {
            _pendingNotice = context.l10n.wireGuardPlanFirewallWarning(warning);
          });
        });
      }
      if (m.savedButInactive) {
        final error =
            m.activationError ??
            (m.unverified
                ? 'WireGuard interface activation could not be verified'
                : 'WireGuard interface did not activate');
        // Persist so the detail banner and list affordance survive navigation.
        final notifier = ref.read(wireGuardInactiveProvider.notifier);
        if (m.unverified) {
          notifier.markUnverified(request.name, error);
        } else {
          notifier.mark(request.name, error);
        }
        // The config is saved but the kernel has not picked it up: open the
        // tunnel's detail so its inactive banner can retry activation.
        await pushAdaptivePage<void>(
          context,
          (_) => WireGuardTunnelScreen(
            tunnelName: request.name,
            initialActivationError: error,
          ),
        );
        return;
      }
      if (m.failed) return;
      await pushAdaptivePage<void>(
        context,
        (_) => WireGuardTunnelScreen(tunnelName: request.name),
      );
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final gate = ref.watch(wireGuardInspectProvider);
    final manage = ref.watch(wireGuardManageProvider);
    final async = ref.watch(wireGuardOverviewProvider);
    final inactive = ref.watch(wireGuardInactiveProvider);

    final grouped = PlatformUiCapabilities.isIOS
        ? CupertinoColors.systemGroupedBackground.resolveFrom(context)
        : null;

    return AdaptiveLuciScaffold(
      backgroundColor: grouped,
      appBar: LuciAppBar(
        title: l10n.wireGuardVpn,
        showBack: true,
        backgroundColor: grouped?.withValues(alpha: 0.94),
        actions: [
          if (gate.available && manage.available) ...[
            if (_loadingHints)
              const Padding(
                padding: EdgeInsets.symmetric(horizontal: LuciSpacing.xs),
                child: SizedBox.square(
                  dimension: 18,
                  child: AdaptiveProgressIndicator(strokeWidth: 2),
                ),
              ),
            LuciAppBarAction(
              sfSymbol: 'plus',
              materialIcon: Icons.add,
              tooltip: l10n.wireGuardAddTunnel,
              onPressed: _busy ? null : _createTunnel,
            ),
          ],
        ],
      ),
      body: AdaptiveRefreshIndicator(
        onRefresh: _refresh,
        child: _body(context, gate, manage, async, inactive),
      ),
    );
  }

  Widget _body(
    BuildContext context,
    FeatureAvailability gate,
    FeatureAvailability manage,
    AsyncValue<WireGuardOverview> async,
    Map<String, Object> inactive,
  ) {
    final l10n = context.l10n;
    if (!gate.available) {
      return _GateBody(gate: gate);
    }
    return async.when(
      loading: () => ListView(
        physics: const AlwaysScrollableScrollPhysics(),
        padding: const EdgeInsets.all(LuciSpacing.md),
        children: const [
          LuciCardSkeleton(contentLines: 4),
          SizedBox(height: LuciSpacing.md),
          LuciCardSkeleton(contentLines: 4),
        ],
      ),
      error: (error, _) => LuciMessageState(
        icon: Icons.error_outline,
        title: l10n.wireGuardLoadFailed,
        message: apiErrorText(context, error),
        action: l10n.retry,
        onAction: () => invalidateWireGuard(ref),
      ),
      data: (overview) {
        final pendingNotice = _pendingNotice;
        if (overview.tunnels.isEmpty) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (!manage.available) const WireGuardReadOnlyBanner(),
              Expanded(
                child: _EmptyBody(
                  onCreate: manage.available ? _createTunnel : null,
                ),
              ),
            ],
          );
        }
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (!manage.available) const WireGuardReadOnlyBanner(),
            if (overview.liveStatusUnavailable)
              WireGuardLiveStatusBanner(
                detail: overview.liveStatusError == null
                    ? null
                    : apiErrorText(context, overview.liveStatusError!),
                onRetry: () => invalidateWireGuard(ref),
              ),
            if (pendingNotice != null)
              Padding(
                padding: const EdgeInsets.fromLTRB(
                  LuciSpacing.md,
                  LuciSpacing.sm,
                  LuciSpacing.md,
                  0,
                ),
                child: WireGuardNotice(
                  key: const ValueKey('wireguard-pending-notice'),
                  text: pendingNotice,
                ),
              ),
            Expanded(
              child: PlatformUiCapabilities.isIOS
                  ? _iosList(context, overview, inactive)
                  : _androidList(context, overview, inactive),
            ),
          ],
        );
      },
    );
  }

  Widget _iosList(
    BuildContext context,
    WireGuardOverview overview,
    Map<String, Object> inactive,
  ) {
    return AdaptiveGroupedListView(
      physics: const AlwaysScrollableScrollPhysics(),
      separatorIndent: 16,
      itemCount: overview.tunnels.length,
      itemBuilder: (context, i) {
        final tunnel = overview.tunnels[i];
        final activationError = inactive[tunnel.name];
        final unverified =
            activationError != null &&
            ref
                .read(wireGuardInactiveProvider.notifier)
                .isUnverified(tunnel.name);
        return _TunnelRow(
          tunnel: tunnel,
          notActive: activationError != null,
          unverified: unverified,
          onTap: () => _open(tunnel, activationError: activationError),
          onRetry: activationError == null
              ? null
              : () => _retryFromList(tunnel, activationError),
        );
      },
    );
  }

  Widget _androidList(
    BuildContext context,
    WireGuardOverview overview,
    Map<String, Object> inactive,
  ) {
    return ListView.separated(
      physics: const AlwaysScrollableScrollPhysics(),
      padding: const EdgeInsets.symmetric(vertical: LuciSpacing.sm),
      itemCount: overview.tunnels.length,
      separatorBuilder: (_, _) => const SizedBox(height: LuciSpacing.xs),
      itemBuilder: (context, i) {
        final tunnel = overview.tunnels[i];
        final activationError = inactive[tunnel.name];
        final unverified =
            activationError != null &&
            ref
                .read(wireGuardInactiveProvider.notifier)
                .isUnverified(tunnel.name);
        return _TunnelCard(
          tunnel: tunnel,
          notActive: activationError != null,
          unverified: unverified,
          onTap: () => _open(tunnel, activationError: activationError),
          onRetry: activationError == null
              ? null
              : () => _retryFromList(tunnel, activationError),
        );
      },
    );
  }

  Future<void> _open(
    WireGuardTunnelView tunnel, {
    Object? activationError,
  }) async {
    final result = await pushAdaptivePage<Object?>(
      context,
      (_) => WireGuardTunnelScreen(
        tunnelName: tunnel.name,
        initialActivationError: activationError,
      ),
    );
    // The detail screen may mark the tunnel deleted; show its snackbar from
    // the list route so it is not attached to the popping detail route.
    if (!mounted) return;
    final notice = _pendingNotice;
    if (notice != null) {
      setState(() => _pendingNotice = null);
      AdaptiveSnackBar.show(
        context,
        message: notice,
        type: AdaptiveSnackBarType.success,
      );
      return;
    }
    if (result == 'deleted') {
      final deletedName = tunnel.name;
      // The delete is saved; reload the list and check whether the router's
      // live status still reports the interface (runtime pending). Only then
      // show the pending notice; otherwise the tunnel is simply gone.
      invalidateWireGuard(ref);
      try {
        await ref.read(wireguardTunnelsProvider.future);
      } catch (_) {
        // The list's error state covers a failed refresh.
      }
      if (!mounted) return;
      final stillLive =
          ref
              .read(wireGuardOverviewProvider)
              .value
              ?.byName(deletedName)
              ?.liveStatusAvailable ??
          false;
      if (stillLive) {
        setState(() => _pendingNotice = context.l10n.wireGuardDeletePending);
      }
      AdaptiveSnackBar.show(
        context,
        message: context.l10n.wireGuardTunnelDeleted,
        type: AdaptiveSnackBarType.success,
      );
    }
  }

  Future<void> _retryFromList(
    WireGuardTunnelView tunnel,
    Object activationError,
  ) async {
    if (_busy) return;
    setState(() => _busy = true);
    final mutations = ref.read(wireGuardMutationsProvider);
    try {
      final result = await mutations.retryActivation(
        tunnel,
        context: mounted ? context : null,
      );
      if (!mounted) return;
      invalidateAfterWireGuardChange(ref);
      if (result.ready) {
        ref.read(wireGuardInactiveProvider.notifier).clear(tunnel.name);
        AdaptiveSnackBar.show(
          context,
          message: context.l10n.wireGuardActivationRetried,
          type: AdaptiveSnackBarType.success,
        );
      } else {
        final error =
            result.activationError ??
            (result.unverified
                ? 'WireGuard interface activation could not be verified'
                : 'WireGuard interface did not activate');
        final notifier = ref.read(wireGuardInactiveProvider.notifier);
        if (result.unverified) {
          notifier.markUnverified(tunnel.name, error);
        } else {
          notifier.mark(tunnel.name, error);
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
}

/// Shown when the WireGuard module is not available on this router/login.
class _GateBody extends ConsumerWidget {
  const _GateBody({required this.gate});

  final FeatureAvailability gate;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l10n = context.l10n;
    final missing = gate.reason == UnavailableReason.missingPackage;
    final package = gate.requiredPackage ?? wireGuardRequiredPackage;
    return ListView(
      physics: const AlwaysScrollableScrollPhysics(),
      padding: const EdgeInsets.all(LuciSpacing.xl),
      children: [
        Semantics(
          container: true,
          child: Column(
            children: [
              Icon(
                Icons.vpn_lock_outlined,
                size: 48,
                color: Theme.of(context).colorScheme.outline,
              ),
              const SizedBox(height: LuciSpacing.md),
              Text(
                l10n.wireGuardUnavailableTitle,
                textAlign: TextAlign.center,
                style: LuciTextStyles.cardTitle(context),
              ),
              const SizedBox(height: LuciSpacing.sm),
              Text(
                gate.explain(context) ?? l10n.capabilityCheckFailed,
                textAlign: TextAlign.center,
                style: LuciTextStyles.cardSubtitle(context),
              ),
              if (missing) ...[
                const SizedBox(height: LuciSpacing.md),
                PackageInstallAction(
                  package: package,
                  onInstalled: () {
                    ref.invalidate(capabilitiesProvider);
                    invalidateWireGuard(ref);
                  },
                  onCheckAgain: () {
                    ref.invalidate(capabilitiesProvider);
                    invalidateWireGuard(ref);
                  },
                ),
              ],
              const SizedBox(height: LuciSpacing.md),
              AdaptiveButton(
                onPressed: () {
                  ref.invalidate(capabilitiesProvider);
                  invalidateWireGuard(ref);
                },
                label: l10n.recheck,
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

class _EmptyBody extends StatelessWidget {
  const _EmptyBody({this.onCreate});

  /// Opens the create-tunnel form; null hides the CTA (read-only login).
  final VoidCallback? onCreate;

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    return LuciMessageState(
      icon: Icons.vpn_lock_outlined,
      title: l10n.wireGuardNoTunnelsTitle,
      message: l10n.wireGuardNoTunnels,
      action: onCreate == null ? null : l10n.wireGuardAddTunnel,
      onAction: onCreate,
    );
  }
}

/// A tunnel in the iOS grouped list.
class _TunnelRow extends StatelessWidget {
  const _TunnelRow({
    required this.tunnel,
    required this.onTap,
    this.notActive = false,
    this.unverified = false,
    this.onRetry,
  });

  final WireGuardTunnelView tunnel;
  final VoidCallback onTap;
  final bool notActive;
  final bool unverified;
  final VoidCallback? onRetry;

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final subtitle = _summary(context, tunnel);
    final hasDescription =
        tunnel.description != null && tunnel.description!.trim().isNotEmpty;
    final statusLabel = notActive
        ? (unverified
              ? l10n.wireGuardActivationUnverifiedShort
              : l10n.wireGuardNotActiveRetry)
        : tunnel.statusText(context);
    return AdaptiveListRow(
      title: hasDescription ? tunnel.description!.trim() : tunnel.name,
      subtitle: hasDescription ? '${tunnel.name} · $subtitle' : subtitle,
      showChevron: true,
      onTap: onTap,
      leading: Icon(
        tunnel.up && !tunnel.disabled
            ? Icons.vpn_lock
            : Icons.vpn_lock_outlined,
        color: tunnel.up && !tunnel.disabled
            ? Theme.of(context).colorScheme.primary
            : CupertinoColors.tertiaryLabel.resolveFrom(context),
      ),
      trailing: WireGuardStatusPill(
        label: statusLabel,
        active: !notActive && tunnel.up && !tunnel.disabled,
      ),
      below: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (tunnel.publicKey != null)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: AdaptiveSelectableText(
                l10n.publicKeyValue(tunnel.publicKey!),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: LuciTextStyles.cardSubtitle(context),
              ),
            ),
          if (notActive && onRetry != null)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: AdaptiveButton(
                onPressed: onRetry,
                label: l10n.wireGuardRetryActivation,
                style: AdaptiveButtonStyle.plain,
                size: AdaptiveButtonSize.small,
                minSize: const Size(48, 48),
              ),
            ),
        ],
      ),
    );
  }

  static String _summary(BuildContext context, WireGuardTunnelView tunnel) {
    final parts = <String>[];
    if (tunnel.addresses.isNotEmpty) parts.add(tunnel.addresses.join(', '));
    if (tunnel.listenPort != null) {
      parts.add('${context.l10n.port} ${tunnel.listenPort}');
    }
    parts.add(tunnel.peerSummaryText(context));
    return parts.join(' · ');
  }
}

/// A tunnel card in the Android list.
class _TunnelCard extends StatelessWidget {
  const _TunnelCard({
    required this.tunnel,
    required this.onTap,
    this.notActive = false,
    this.unverified = false,
    this.onRetry,
  });

  final WireGuardTunnelView tunnel;
  final VoidCallback onTap;
  final bool notActive;
  final bool unverified;
  final VoidCallback? onRetry;

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final scheme = Theme.of(context).colorScheme;
    final hasDescription =
        tunnel.description != null && tunnel.description!.trim().isNotEmpty;
    final statusLabel = notActive
        ? (unverified
              ? l10n.wireGuardActivationUnverifiedShort
              : l10n.wireGuardNotActiveRetry)
        : tunnel.statusText(context);
    return AdaptiveCard(
      margin: const EdgeInsets.symmetric(horizontal: LuciSpacing.md),
      child: AdaptivePressable(
        borderRadius: LuciCardStyles.standardRadius,
        onTap: onTap,
        child: Padding(
          padding: const EdgeInsets.all(LuciSpacing.md),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Icon(
                    tunnel.up && !tunnel.disabled
                        ? Icons.vpn_lock
                        : Icons.vpn_lock_outlined,
                    color: tunnel.up && !tunnel.disabled
                        ? scheme.primary
                        : scheme.outline,
                  ),
                  const SizedBox(width: LuciSpacing.sm),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          hasDescription
                              ? tunnel.description!.trim()
                              : tunnel.name,
                          style: LuciTextStyles.cardTitle(context),
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                        ),
                        if (hasDescription)
                          Text(
                            tunnel.name,
                            style: LuciTextStyles.detailLabel(context),
                          ),
                      ],
                    ),
                  ),
                  const SizedBox(width: LuciSpacing.sm),
                  WireGuardStatusPill(
                    label: statusLabel,
                    active: !notActive && tunnel.up && !tunnel.disabled,
                  ),
                ],
              ),
              const SizedBox(height: LuciSpacing.sm),
              Text(
                _TunnelRow._summary(context, tunnel),
                style: LuciTextStyles.cardSubtitle(context),
              ),
              if (tunnel.publicKey != null) ...[
                const SizedBox(height: LuciSpacing.xs),
                AdaptiveSelectableText(
                  l10n.publicKeyValue(tunnel.publicKey!),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: LuciTextStyles.cardSubtitle(context)
                      .copyWith(fontFamily: 'monospace'),
                ),
              ],
              if (notActive && onRetry != null) ...[
                const SizedBox(height: LuciSpacing.xs),
                AdaptiveButton(
                  onPressed: onRetry,
                  label: l10n.wireGuardRetryActivation,
                  style: AdaptiveButtonStyle.plain,
                  size: AdaptiveButtonSize.small,
                  minSize: const Size(48, 48),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}
