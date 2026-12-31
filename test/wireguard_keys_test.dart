import 'dart:math';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';

import 'package:luci_mobile/services/wireguard_keys.dart';

/// Deterministic fake X25519: public key = SHA-like mix of private bytes. Only
/// for tests of pairing/derivation wiring; real X25519 vectors live below when
/// a backend is configured.
class _FakeX25519 implements X25519 {
  @override
  Future<Uint8List> publicKey(Uint8List privateKey) async {
    final out = Uint8List(32);
    for (var i = 0; i < 32; i++) {
      out[i] = (privateKey[i] * 31 + i * 7 + 13) & 0xff;
    }
    return out;
  }

  @override
  Future<Uint8List> sharedSecret(Uint8List privateKey, Uint8List publicKey) =>
      Future.value(Uint8List(32));
}

class _FixedRandom implements Random {
  _FixedRandom(this.bytes);
  final List<int> bytes;
  var _index = 0;

  @override
  int nextInt(int max) {
    final value = bytes[_index % bytes.length];
    _index++;
    return value % max;
  }

  @override
  bool nextBool() => false;

  @override
  double nextDouble() => 0;
}

Uint8List _hexToBytes(String hex) {
  final out = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

String _bytesToKey(List<int> bytes) {
  const chars =
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  final out = StringBuffer();
  var i = 0;
  for (; i + 3 <= bytes.length; i += 3) {
    final b = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out.write(chars[(b >> 18) & 63]);
    out.write(chars[(b >> 12) & 63]);
    out.write(chars[(b >> 6) & 63]);
    out.write(chars[b & 63]);
  }
  if (i < bytes.length) {
    final remaining = bytes.length - i;
    final b = (bytes[i] << 16) | (remaining > 1 ? bytes[i + 1] << 8 : 0);
    out.write(chars[(b >> 18) & 63]);
    out.write(chars[(b >> 12) & 63]);
    if (remaining > 1) out.write(chars[(b >> 6) & 63]);
    out.write('=');
  }
  return out.toString();
}

void main() {
  group('base64 + validation', () {
    test('valid key pattern', () {
      expect(
        isValidWireGuardKey('SERVERpublickeyAAAAAAAAAAAAAAAAAAAAAAAAAAAA='),
        isTrue,
      );
      expect(isValidWireGuardKey('abc'), isFalse);
      expect(isValidWireGuardKey('A' * 44), isFalse);
      expect(isValidWireGuardKey('A' * 43), isFalse);
      expect(isValidOptionalWireGuardKey(null), isTrue);
      expect(isValidOptionalWireGuardKey(''), isTrue);
      expect(isValidOptionalWireGuardKey('bad'), isFalse);
    });

    test('non-canonical Base64 with stray padding bits is rejected', () {
      // 32 bytes ending in 0x01 has non-zero padding bits in char 43; the
      // canonical form changes that char, so an alternate spelling must be
      // rejected (it decodes to the same bytes but is not canonical).
      final bytes = Uint8List.fromList(List.generate(32, (i) => i));
      bytes[31] = 0x01;
      final canonical = encodeWireGuardKey(bytes);
      expect(isValidWireGuardKey(canonical), isTrue);
      final alt = '${canonical.substring(0, 43)}B=';
      if (alt != canonical) {
        expect(isValidWireGuardKey(alt), isFalse);
        expect(() => wireGuardKeyBytes(alt), throwsFormatException);
      }
    });

    test('encode/decode 32 bytes round-trips', () {
      final bytes = Uint8List.fromList(List.generate(32, (i) => i));
      final key = encodeWireGuardKey(bytes);
      expect(key.length, 44);
      expect(isValidWireGuardKey(key), isTrue);
      expect(wireGuardKeyBytes(key), bytes);
    });
  });

  group('RFC 7748 clamping', () {
    test('clears low 3 bits of byte 0 and sets/clears top bits of byte 31', () {
      final bytes = List<int>.generate(32, (_) => 0xff);
      final clamped = clampWireGuardPrivateKey(bytes);
      expect(clamped[0], 0xf8);
      expect(clamped[31], 0x7f);
      final zeros = clampWireGuardPrivateKey(List<int>.filled(32, 0));
      expect(zeros[0], 0);
      expect(zeros[31], 0x40);
    });

    test('X25519 base point and shared-secret agreement', () async {
      final serverPrivate = wireGuardKeyBytes(
        'SERVERprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      );
      final clientPrivate = wireGuardKeyBytes(
        'CLIENTprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      );
      final serverPub = await const PureDartX25519().publicKey(serverPrivate);
      final clientPub = await const PureDartX25519().publicKey(clientPrivate);
      expect(isValidWireGuardKey(encodeWireGuardKey(serverPub)), isTrue);
      expect(isValidWireGuardKey(encodeWireGuardKey(clientPub)), isTrue);
      // Both sides derive the same shared secret.
      final s1 = await const PureDartX25519().sharedSecret(
        serverPrivate,
        clientPub,
      );
      final s2 = await const PureDartX25519().sharedSecret(
        clientPrivate,
        serverPub,
      );
      expect(s1, s2);
      // Public keys are stable across calls (deterministic).
      expect(
        encodeWireGuardKey(serverPub),
        encodeWireGuardKey(
          await const PureDartX25519().publicKey(serverPrivate),
        ),
      );
    });
  });

  group('RFC 7748 + wg vectors', () {
    test('RFC 7748 section 6.1 X25519 vector (Alice/Bob agreement)', () async {
      // Alice private/public and Bob private/public from RFC 7748 §6.1.
      // The private keys in RFC 7748 are raw scalars; clamping is applied.
      final alicePriv = _hexToBytes(
        '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
      );
      final alicePub = _hexToBytes(
        '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
      );
      final bobPriv = _hexToBytes(
        '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb',
      );
      final bobPub = _hexToBytes(
        'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f',
      );
      final shared = _hexToBytes(
        '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742',
      );
      const x = PureDartX25519();
      expect(await x.publicKey(alicePriv), alicePub);
      expect(await x.publicKey(bobPriv), bobPub);
      expect(await x.sharedSecret(alicePriv, bobPub), shared);
      expect(await x.sharedSecret(bobPriv, alicePub), shared);
    });

    test('wg genkey | wg pubkey known vector', () async {
      // `wg genkey` output for a fixed scalar and `wg pubkey` result are
      // covered by the RFC 7748 vector; verify clamping-independence: an
      // unclamped encoding of the same scalar yields the same public key.
      final raw = Uint8List.fromList(
        _hexToBytes(
          '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
        ),
      );
      final unclamped = Uint8List.fromList(raw)..[0] |= 0x07;
      unclamped[31] &= 0x7f; // clear the set bit that clamping forces
      const x = PureDartX25519();
      final pubA = await x.publicKey(raw);
      final pubB = await x.publicKey(unclamped);
      expect(pubA, pubB);
      expect(
        encodeWireGuardKey(pubA),
        _bytesToKey(
          _hexToBytes(
            '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
          ),
        ),
      );
    });

    test('X25519 sharedSecret rejects all-zero low-order output', () async {
      const x = PureDartX25519();
      final priv = Uint8List.fromList(List.generate(32, (i) => i + 1));
      // The all-zero public key is a low-order point whose shared secret is
      // all zero; RFC 7748 §6.1 / WireGuard require rejecting it.
      await expectLater(
        x.sharedSecret(priv, Uint8List(32)),
        throwsA(
          isA<WireGuardKeyException>().having(
            (e) => e.kind,
            'kind',
            WireGuardKeyError.invalidKey,
          ),
        ),
      );
      // Another known low-order point (u = 1).
      final u1 = Uint8List(32)..[0] = 1;
      await expectLater(
        x.sharedSecret(priv, u1),
        throwsA(isA<WireGuardKeyException>()),
      );
    });
  });

  group('redaction', () {
    test('redacts keys and private_key/preshared_key field values', () {
      const key = 'SERVERprivatekeyAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
      expect(
        redactWireGuardSecrets('error: $key failed'),
        isNot(contains(key)),
      );
      expect(
        redactWireGuardSecrets('private_key=$key and preshared_key: $key'),
        isNot(contains(key)),
      );
      expect(redactWireGuardSecrets('plain error'), 'plain error');
    });

    test('redacts non-canonical field forms and punctuation variants', () {
      const secret = 'Abcdefghijklmnopqrstuvwxyz0123456789+/';
      const forms = [
        'private_key:Abcdefghijklmnopqrstuvwxyz0123456789+/',
        'private_key=Abcdefghijklmnopqrstuvwxyz0123456789+/"',
        'PrivateKey Abcdefghijklmnopqrstuvwxyz0123456789+/',
        'PRIVATEKEY: Abcdefghijklmnopqrstuvwxyz0123456789+/ next',
        'presharedkey=Abcdefghijklmnopqrstuvwxyz0123456789+/;',
        'Preshared_Key: "Abcdefghijklmnopqrstuvwxyz0123456789+/"',
        'private_key = Abcdefghijklmnopqrstuvwxyz0123456789+/',
      ];
      for (final form in forms) {
        final redacted = redactWireGuardSecrets(form);
        expect(
          redacted,
          isNot(contains(secret)),
          reason: 'leaked secret in: $redacted',
        );
      }
      expect(
        redactWireGuardSecrets(
          'error: private_key=Abcdefghijklmnopqrstuvwxyz0123456789+/: failed',
        ),
        isNot(contains(secret)),
      );
    });

    test('redacts 40+ char Base64 tokens even without trailing padding', () {
      const token = 'Abcdefghijklmnopqrstuvwxyz0123456789+/abcd';
      expect(
        redactWireGuardSecrets('router said $token !'),
        isNot(contains(token)),
      );
    });
  });

  group('WireGuardKeyService', () {
    test(
      'generates clamped keypair with deterministic random and x25519',
      () async {
        final raw = List<int>.generate(32, (i) => 0xff - i);
        final service = WireGuardKeyService(
          x25519: _FakeX25519(),
          random: _FixedRandom(raw),
        );
        final pair = await service.generateKeyPair();
        expect(isValidWireGuardKey(pair.privateKey), isTrue);
        expect(isValidWireGuardKey(pair.publicKey), isTrue);
        final privBytes = wireGuardKeyBytes(pair.privateKey);
        expect(privBytes[0], raw[0] & 248);
        expect(privBytes[31], (raw[31] & 127) | 64);
        final expectedPub = encodeWireGuardKey(
          await _FakeX25519().publicKey(privBytes),
        );
        expect(pair.publicKey, expectedPub);
        expect(pair.toString(), isNot(contains(pair.privateKey)));
      },
    );

    test('derives, pairs and validates keys; rejects invalid', () async {
      final service = WireGuardKeyService(x25519: _FakeX25519());
      const priv = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
      final pair = await service.keyPairFromPrivateKey(priv);
      expect(await service.derivePublicKey(pair.privateKey), pair.publicKey);
      expect(
        await service.keysPaired(
          privateKey: pair.privateKey,
          publicKey: pair.publicKey,
        ),
        isTrue,
      );
      await expectLater(
        service.validateKeyPair(
          privateKey: pair.privateKey,
          publicKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=',
        ),
        throwsA(
          isA<WireGuardKeyException>().having(
            (e) => e.kind,
            'kind',
            WireGuardKeyError.keyMismatch,
          ),
        ),
      );
      await expectLater(
        service.derivePublicKey('bad'),
        throwsA(
          isA<WireGuardKeyException>().having(
            (e) => e.kind,
            'kind',
            WireGuardKeyError.invalidKey,
          ),
        ),
      );
    });

    test(
      'default backend generates real keypairs without leaking keys',
      () async {
        final service = WireGuardKeyService(
          random: _FixedRandom(List.filled(32, 1)),
        );
        final pair = await service.generateKeyPair();
        expect(isValidWireGuardKey(pair.privateKey), isTrue);
        expect(isValidWireGuardKey(pair.publicKey), isTrue);
        expect(
          await service.keysPaired(
            privateKey: pair.privateKey,
            publicKey: pair.publicKey,
          ),
          isTrue,
        );
        expect(service.generatePresharedKey().length, 44);
      },
    );

    test('normalizes clamped user private key', () {
      final raw = List<int>.generate(32, (i) => 0xff);
      final key = encodeWireGuardKey(raw);
      final normalized = normalizeWireGuardPrivateKey(key);
      final bytes = wireGuardKeyBytes(normalized);
      expect(bytes[0], 0xf8);
      expect(bytes[31], 0x7f);
    });
  });
}
