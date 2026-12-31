/// WireGuard key utilities: validation, Base64 helpers, RFC 7748 clamping and
/// X25519 public-key derivation.
///
/// WireGuard keys are 32 raw bytes, Base64-encoded to 44 characters ending in
/// one `=`. A private key is clamped per Curve25519/RFC 7748 before use:
/// `key[0] &= 248; key[31] = (key[31] & 127) | 64`.
///
/// Derivation goes through an injectable [X25519] implementation so the
/// service works with deterministic test hooks and without any external
/// crypto dependency. The default backend is [PureDartX25519], a pure-Dart
/// RFC 7748 X25519 that matches `wg pubkey`, so no platform plugin is needed.
library;

import 'dart:convert';
import 'dart:math';

import 'package:flutter/foundation.dart';

/// Length of a raw WireGuard key.
const int wireGuardKeyLength = 32;

/// Length of a Base64 WireGuard key (32 bytes -> 44 chars with padding).
const int wireGuardKeyBase64Length = 44;

final RegExp _keyPattern = RegExp(r'^[A-Za-z0-9+/]{43}=$');

/// Whether [key] is a well-formed canonical 44-character Base64 WireGuard
/// key (32 bytes; the final character must encode zero padding bits).
bool isValidWireGuardKey(String key) {
  if (key.length != wireGuardKeyBase64Length || !_keyPattern.hasMatch(key)) {
    return false;
  }
  try {
    final decoded = base64Decode(key);
    return decoded.length == wireGuardKeyLength && base64Encode(decoded) == key;
  } on FormatException {
    return false;
  }
}

/// Whether [key] is a well-formed optional key: null or blank means unset.
bool isValidOptionalWireGuardKey(String? key) =>
    key == null || key.trim().isEmpty || isValidWireGuardKey(key.trim());

/// Decodes a 44-char Base64 key to 32 bytes. Throws [FormatException] for an
/// invalid key or a non-canonical encoding (decoding and re-encoding must
/// reproduce the exact input; stray non-zero padding bits are rejected).
Uint8List wireGuardKeyBytes(String key) {
  if (!isValidWireGuardKey(key)) {
    throw const FormatException('Not a 44-character Base64 WireGuard key');
  }
  final bytes = base64Decode(key);
  if (bytes.length != wireGuardKeyLength) {
    throw const FormatException('WireGuard key is not 32 bytes');
  }
  if (base64Encode(bytes) != key) {
    throw const FormatException('WireGuard key is not canonical Base64');
  }
  return bytes;
}

/// Encodes 32 raw bytes as a 44-character Base64 key.
String encodeWireGuardKey(List<int> bytes) {
  if (bytes.length != wireGuardKeyLength) {
    throw ArgumentError.value(bytes.length, 'bytes', 'must be 32 bytes');
  }
  return base64Encode(bytes);
}

/// Applies RFC 7748 clamping compatible with `wg genkey`:
/// clear the low 3 bits of the first byte; clear the top bit and set the
/// second-highest bit of the last byte.
Uint8List clampWireGuardPrivateKey(List<int> bytes) {
  if (bytes.length != wireGuardKeyLength) {
    throw ArgumentError.value(bytes.length, 'bytes', 'must be 32 bytes');
  }
  final out = Uint8List.fromList(bytes);
  out[0] &= 248;
  out[31] = (out[31] & 127) | 64;
  return out;
}

/// Clamps a Base64 private key string and returns the clamped Base64 key.
String clampWireGuardPrivateKeyBase64(String key) =>
    encodeWireGuardKey(clampWireGuardPrivateKey(wireGuardKeyBytes(key)));

/// X25519 key agreement abstraction. The production implementation is
/// [PureDartX25519] (no external crypto package); tests inject deterministic
/// implementations.
abstract class X25519 {
  /// Derives the 32-byte public key for a 32-byte raw private key.
  Future<Uint8List> publicKey(Uint8List privateKey);

  /// Computes the 32-byte shared secret.
  Future<Uint8List> sharedSecret(Uint8List privateKey, Uint8List publicKey);
}

/// Pure-Dart RFC 7748 X25519 implementation (Montgomery ladder over
/// `2^255 - 19`) with no external dependency. Low-order public keys that
/// would produce an all-zero shared secret are rejected, as RFC 7748 §6.1 and
/// WireGuard require.
///
/// Used as the default backend so WireGuard key generation and derivation
/// work everywhere without a platform plugin or package addition. `wg pubkey`
/// computes `X25519(privateKey, basepoint)` with the private key clamped, so
/// [publicKey] matches `wg genkey | wg pubkey`.
class PureDartX25519 implements X25519 {
  const PureDartX25519();

  @override
  Future<Uint8List> publicKey(Uint8List privateKey) async {
    if (privateKey.length != wireGuardKeyLength) {
      throw const WireGuardKeyException(
        WireGuardKeyError.invalidKey,
        'Private key must be 32 bytes',
      );
    }
    return x25519(privateKey, _basePoint);
  }

  @override
  Future<Uint8List> sharedSecret(
    Uint8List privateKey,
    Uint8List publicKey,
  ) async {
    if (privateKey.length != wireGuardKeyLength ||
        publicKey.length != wireGuardKeyLength) {
      throw const WireGuardKeyException(
        WireGuardKeyError.invalidKey,
        'X25519 keys must be 32 bytes',
      );
    }
    final secret = x25519(privateKey, Uint8List.fromList(publicKey));
    if (_isAllZero(secret)) {
      throw const WireGuardKeyException(
        WireGuardKeyError.invalidKey,
        'X25519 shared secret is all-zero (low-order public key)',
      );
    }
    return secret;
  }
}

bool _isAllZero(Uint8List bytes) {
  for (final b in bytes) {
    if (b != 0) return false;
  }
  return true;
}

final Uint8List _basePoint = Uint8List(32)..[0] = 9;

/// RFC 7748 X25519 scalar multiplication: clamps `scalar`, masks the high bit
/// of `u`, runs the fixed-length Montgomery ladder and returns the LE
/// u-coordinate. Public for tests/vectors.
Uint8List x25519(Uint8List scalar, Uint8List u) {
  final k = clampWireGuardPrivateKey(scalar);
  final uBytes = Uint8List.fromList(u);
  if (uBytes.length != wireGuardKeyLength) {
    throw ArgumentError('X25519 u-coordinate must be 32 bytes');
  }
  uBytes[31] &= 127;
  final p = BigInt.parse(
    '7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed',
    radix: 16,
  );
  final a24 = BigInt.from(121665);
  final x1 = _fromLittleEndian(uBytes) % p;
  BigInt mod(BigInt v) {
    final r = v % p;
    return r < BigInt.zero ? r + p : r;
  }

  final bits = _fromLittleEndian(k);
  var x2 = BigInt.one;
  var z2 = BigInt.zero;
  var x3 = x1;
  var z3 = BigInt.one;
  var swap = false;
  for (var t = 254; t >= 0; t--) {
    final kt = (bits >> t).isOdd;
    if (swap != kt) {
      final tx = x2;
      x2 = x3;
      x3 = tx;
      final tz = z2;
      z2 = z3;
      z3 = tz;
    }
    swap = kt;
    final a = mod(x2 + z2);
    final aa = mod(a * a);
    final b = mod(x2 + p - z2);
    final bb = mod(b * b);
    final e = mod(aa + p - bb);
    final c = mod(x3 + z3);
    final d = mod(x3 + p - z3);
    final da = mod(d * a);
    final cb = mod(c * b);
    final daplus = mod(da + cb);
    final daminus = mod(da + p - cb);
    final nx3 = mod(daplus * daplus);
    final nz3 = mod(x1 * mod(daminus * daminus));
    final nx2 = mod(aa * bb);
    final nz2 = mod(e * mod(aa + a24 * e));
    x2 = nx2;
    z2 = nz2;
    x3 = nx3;
    z3 = nz3;
  }
  if (swap) {
    final tx = x2;
    x2 = x3;
    x3 = tx;
    final tz = z2;
    z2 = z3;
    z3 = tz;
  }
  final result = mod(x2 * _modPow(z2, p - BigInt.two, p));
  return _toLittleEndian(result);
}

BigInt _fromLittleEndian(List<int> bytes) {
  var value = BigInt.zero;
  for (var i = bytes.length - 1; i >= 0; i--) {
    value = (value << 8) | BigInt.from(bytes[i] & 0xff);
  }
  return value;
}

Uint8List _toLittleEndian(BigInt value) {
  final out = Uint8List(wireGuardKeyLength);
  var v = value;
  for (var i = 0; i < wireGuardKeyLength; i++) {
    out[i] = (v & BigInt.from(0xff)).toInt();
    v >>= 8;
  }
  return out;
}

BigInt _modPow(BigInt base, BigInt exponent, BigInt modulus) {
  var result = BigInt.one;
  var b = base % modulus;
  if (b < BigInt.zero) b += modulus;
  var e = exponent;
  while (e > BigInt.zero) {
    if (e.isOdd) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= 1;
  }
  return result;
}

/// X25519 backend that reports the crypto backend as unavailable (kept for
/// callers that want to disable derivation for tests).
class UnavailableX25519 implements X25519 {
  const UnavailableX25519();

  @override
  Future<Uint8List> publicKey(Uint8List privateKey) async {
    throw const WireGuardKeyException(
      WireGuardKeyError.cryptoUnavailable,
      'X25519 implementation is not configured',
    );
  }

  @override
  Future<Uint8List> sharedSecret(
    Uint8List privateKey,
    Uint8List publicKey,
  ) async {
    throw const WireGuardKeyException(
      WireGuardKeyError.cryptoUnavailable,
      'X25519 implementation is not configured',
    );
  }
}

/// What went wrong in a key operation.
enum WireGuardKeyError {
  /// The X25519 backend is not configured in this build.
  cryptoUnavailable,

  /// A key was malformed.
  invalidKey,

  /// A public key did not match the private key.
  keyMismatch,
}

/// Typed failure from a key operation. Never carries key material.
class WireGuardKeyException implements Exception {
  const WireGuardKeyException(this.kind, this.message);

  final WireGuardKeyError kind;
  final String message;

  @override
  String toString() => 'WireGuardKeyException(${kind.name}): $message';
}

/// A generated WireGuard keypair. [privateKey] is secret; [toString] redacts
/// it.
@immutable
class WireGuardKeyPair {
  const WireGuardKeyPair({required this.privateKey, required this.publicKey});

  /// Base64 44-char private key (clamped).
  final String privateKey;

  /// Base64 44-char public key derived from [privateKey].
  final String publicKey;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is WireGuardKeyPair &&
          other.privateKey == privateKey &&
          other.publicKey == publicKey;

  @override
  int get hashCode => Object.hash(privateKey, publicKey);

  @override
  String toString() =>
      'WireGuardKeyPair(publicKey: $publicKey, privateKey: <redacted>)';
}

/// Generates, derives and validates WireGuard keys.
///
/// The injectable X25519 and random source keep tests deterministic. The
/// service never logs key material; models' [toString] redacts secrets.
class WireGuardKeyService {
  WireGuardKeyService({X25519? x25519, Random? random})
    : _x25519 = x25519 ?? const PureDartX25519(),
      _random = random ?? Random.secure();

  /// Process-wide service; construct per-test instances with injectable
  /// hooks instead of mutating this.
  static final WireGuardKeyService instance = WireGuardKeyService();

  final X25519 _x25519;
  final Random _random;

  /// Generates a fresh clamped private key (32 CSPRNG bytes) and derives its
  /// public key.
  Future<WireGuardKeyPair> generateKeyPair() async {
    final raw = Uint8List(wireGuardKeyLength);
    for (var i = 0; i < wireGuardKeyLength; i++) {
      raw[i] = _random.nextInt(256);
    }
    final clamped = clampWireGuardPrivateKey(raw);
    final pub = await _derivePublic(clamped);
    return WireGuardKeyPair(
      privateKey: encodeWireGuardKey(clamped),
      publicKey: encodeWireGuardKey(pub),
    );
  }

  /// Generates a random 32-byte preshared key (any 32 bytes) as Base64.
  String generatePresharedKey() {
    final raw = Uint8List(wireGuardKeyLength);
    for (var i = 0; i < wireGuardKeyLength; i++) {
      raw[i] = _random.nextInt(256);
    }
    return encodeWireGuardKey(raw);
  }

  /// Clamps [privateKey] and derives its public key.
  Future<WireGuardKeyPair> keyPairFromPrivateKey(String privateKey) async {
    if (!isValidWireGuardKey(privateKey)) {
      throw const WireGuardKeyException(
        WireGuardKeyError.invalidKey,
        'Private key is not a 44-character Base64 WireGuard key',
      );
    }
    final clamped = clampWireGuardPrivateKey(wireGuardKeyBytes(privateKey));
    final pub = await _derivePublic(clamped);
    return WireGuardKeyPair(
      privateKey: encodeWireGuardKey(clamped),
      publicKey: encodeWireGuardKey(pub),
    );
  }

  /// Derives the Base64 public key for a Base64 private key.
  Future<String> derivePublicKey(String privateKey) async =>
      (await keyPairFromPrivateKey(privateKey)).publicKey;

  /// Whether [privateKey] derives [publicKey]. Throws for a malformed key.
  Future<bool> keysPaired({
    required String privateKey,
    required String publicKey,
  }) async {
    if (!isValidWireGuardKey(publicKey)) {
      throw const WireGuardKeyException(
        WireGuardKeyError.invalidKey,
        'Public key is not a 44-character Base64 WireGuard key',
      );
    }
    final derived = await derivePublicKey(privateKey);
    return derived == publicKey;
  }

  /// Validates that [publicKey] is paired with [privateKey], throwing a
  /// [WireGuardKeyException] with [WireGuardKeyError.keyMismatch] when not.
  Future<void> validateKeyPair({
    required String privateKey,
    required String publicKey,
  }) async {
    if (!await keysPaired(privateKey: privateKey, publicKey: publicKey)) {
      throw const WireGuardKeyException(
        WireGuardKeyError.keyMismatch,
        'The public key does not match the private key',
      );
    }
  }

  Future<Uint8List> _derivePublic(Uint8List privateKey) async {
    final pub = await _x25519.publicKey(privateKey);
    if (pub.length != wireGuardKeyLength) {
      throw const WireGuardKeyException(
        WireGuardKeyError.cryptoUnavailable,
        'X25519 backend returned an invalid public key',
      );
    }
    return pub;
  }
}

/// Clamps a Base64 private key to its canonical form: trims and applies
/// RFC 7748 clamping.
String normalizeWireGuardPrivateKey(String key) =>
    clampWireGuardPrivateKeyBase64(key.trim());

final RegExp _base64KeyLike = RegExp(
  r'(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])',
);
// Case-insensitive secret fields (`private_key`, `preshared_key`,
// `privatekey`, `presharedkey`, and camelCase variants). Group 1 is the field
// name, group 2 the separator (`=`/`:` if present), group 3 the value — up to
// the next whitespace, comma/semicolon or quote/bracket punctuation (or a
// quoted value) or end of string. Any punctuation-delimited value is redacted
// wholesale so truncated/non-canonical tokens never leak.
final RegExp _secretField = RegExp(
  r'(private_?key|preshared_?key)([ \t]*[=:]?[ \t]*)'
  r"""("[^"]*"|'[^']*'|[^\s,;)\]}>"'`]+)?""",
  caseSensitive: false,
);

/// Strips long Base64-looking key material and `private_key`/`preshared_key`
/// field values from [text] so router errors, exception messages and
/// diagnostics never display key material. Non-secret text is preserved.
String redactWireGuardSecrets(String text) {
  var out = text.replaceAllMapped(_secretField, (m) {
    final name = m.group(1)!;
    final sep = m.group(2)!;
    final value = m.group(3) ?? '';
    if (value.isEmpty) return '$name$sep';
    return '$name$sep<redacted>';
  });
  out = out.replaceAll(_base64KeyLike, '<redacted>');
  return out;
}
