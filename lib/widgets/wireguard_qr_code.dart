import 'package:flutter/widgets.dart';
import 'package:qr/qr.dart';

/// A QR code rendered locally as black modules on a white card with a quiet
/// zone, independent of the app's light/dark theme.
///
/// The QR format requires dark modules on a light background with a 4-module
/// quiet zone for reliable scanning; a dark-mode surface behind the code
/// would invert the contrast and break scanners. The card therefore keeps
/// its own white background and black modules, with a subtle border so the
/// card still reads as a surface on a dark page.
class WireGuardQrCode extends StatelessWidget {
  const WireGuardQrCode({
    super.key,
    required this.data,
    this.size = 240,
    this.quietZoneModules = 4,
    this.semanticLabel,
  });

  /// Text encoded into the QR code (the `wg-quick` configuration).
  final String data;

  /// Side length of the painted QR square (excluding card padding).
  final double size;

  /// Quiet zone width in modules. The QR spec requires at least 4.
  final int quietZoneModules;

  /// Accessibility label; the QR itself is excluded from semantics and this
  /// label is announced instead.
  final String? semanticLabel;

  @override
  Widget build(BuildContext context) {
    // Error correction level M (15% recovery) keeps the module count low
    // enough to scan reliably from a phone screen at 240 px.
    final code = QrCode(
      payload: QrPayload.fromString(data),
      errorCorrectLevel: QrErrorCorrectLevel.medium,
    );
    final image = QrImage(code);
    final cardPadding = size * 0.06;
    return Semantics(
      container: true,
      image: true,
      label: semanticLabel,
      excludeSemantics: true,
      child: DecoratedBox(
        key: const ValueKey('wireguard-qr-card'),
        decoration: BoxDecoration(
          // Always white with black modules, whatever the theme.
          color: const Color(0xFFFFFFFF),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: const Color(0xFFE0E0E0), width: 1),
        ),
        child: Padding(
          padding: EdgeInsets.all(cardPadding),
          child: SizedBox.square(
            dimension: size,
            child: RepaintBoundary(
              child: CustomPaint(
                key: const ValueKey('wireguard-qr-canvas'),
                painter: _WireGuardQrPainter(
                  image: image,
                  quietZoneModules: quietZoneModules,
                  foreground: const Color(0xFF000000),
                  background: const Color(0xFFFFFFFF),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _WireGuardQrPainter extends CustomPainter {
  _WireGuardQrPainter({
    required this.image,
    required this.quietZoneModules,
    required this.foreground,
    required this.background,
  });

  final QrImage image;
  final int quietZoneModules;
  final Color foreground;
  final Color background;

  @override
  void paint(Canvas canvas, Size size) {
    // White background including the quiet zone, painted explicitly so the
    // code cannot pick up a dark surface from behind it.
    canvas.drawRect(
      Offset.zero & size,
      Paint()
        ..color = background
        ..style = PaintingStyle.fill,
    );
    final totalModules = image.moduleCount + quietZoneModules * 2;
    if (totalModules <= 0 || size.width <= 0 || size.height <= 0) return;
    final moduleSize = size.width / totalModules;
    final paint = Paint()
      ..color = foreground
      ..style = PaintingStyle.fill
      ..isAntiAlias = false;
    for (var row = 0; row < image.moduleCount; row++) {
      for (var col = 0; col < image.moduleCount; col++) {
        if (!image.isDark(row, col)) continue;
        final left = (col + quietZoneModules) * moduleSize;
        final top = (row + quietZoneModules) * moduleSize;
        // Slight overlap avoids hairline seams from fractional module sizes;
        // square edges keep the code scannable.
        canvas.drawRect(
          Rect.fromLTWH(left, top, moduleSize + 0.2, moduleSize + 0.2),
          paint,
        );
      }
    }
  }

  @override
  bool shouldRepaint(covariant _WireGuardQrPainter oldDelegate) =>
      oldDelegate.image != image ||
      oldDelegate.quietZoneModules != quietZoneModules ||
      oldDelegate.foreground != foreground ||
      oldDelegate.background != background;
}
