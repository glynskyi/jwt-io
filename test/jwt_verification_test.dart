import 'dart:convert';

import 'package:jwt_io/jwt_io.dart';
import 'package:jwt_io/src/signature.dart';
import 'package:test/test.dart';

import 'utils.dart';

/// The examples of signed tokens from RFC 7515, appendices A.1 to A.3, with the
/// keys that they are signed with.
const _rfcPayload =
    'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ';
const _rfcExamples = [
  (
    {'kty': 'oct', 'k': rfcSecret},
    'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.$_rfcPayload.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
  ),
  (
    {
      'kty': 'RSA',
      'n': 'ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ',
      'e': 'AQAB',
    },
    'eyJhbGciOiJSUzI1NiJ9.$_rfcPayload.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw',
  ),
  (
    {
      'kty': 'EC',
      'crv': 'P-256',
      'x': 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
      'y': 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
    },
    'eyJhbGciOiJFUzI1NiJ9.$_rfcPayload.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q',
  ),
];

Matcher _throwsSignatureException({String? mentioning}) => throwsA(
  isA<JwtSignatureException>().having(
    (exception) => exception.message,
    'message',
    contains(mentioning ?? ''),
  ),
);

Matcher _throwsClaimException(String claim) => throwsA(
  isA<JwtClaimException>()
      .having((exception) => exception.claim, 'claim', claim)
      .having(
        (exception) => exception.message,
        'message',
        contains('"$claim"'),
      ),
);

void main() {
  final secret = utf8.encode('a-secret-of-at-least-256-bits-!!');
  final key = JwtKey.hs256(secret);
  final rsaKey = JwtKey.fromJwk(rsaJwk);
  final ecKey = JwtKey.fromJwk(ecJwk);
  final noon = DateTime.utc(2026, 1, 1, 12);

  bool isSigned(String token, JwtKey key) => Jwt.parse(token).isSignedBy(key);

  group('isSignedBy', () {
    test('accepts the tokens of RFC 7515 with their own key only', () {
      final keys = [for (final (jwk, _) in _rfcExamples) JwtKey.fromJwk(jwk)];

      for (final (index, (_, token)) in _rfcExamples.indexed) {
        expect(
          [for (final key in keys) isSigned(token, key)],
          [for (var other = 0; other < keys.length; other++) other == index],
        );
      }
    });

    test('accepts the tokens that another implementation signed', () {
      expect(isSigned(rsaToken, rsaKey), isTrue);
      expect(isSigned(ecToken, ecKey), isTrue);
    });

    test('accepts a token that is signed with the secret', () {
      final token = signedTokenWith({'sub': 'jane'}, secret);

      expect(isSigned(token, key), isTrue);
      expect(isSigned(token, JwtKey.hs256(List.filled(32, 1))), isFalse);
    });

    test('gives the same answer every time', () {
      for (final (token, key) in [(rsaToken, rsaKey), (ecToken, ecKey)]) {
        final jwt = Jwt.parse(token);

        expect(
          [for (var i = 0; i < 3; i++) jwt.isSignedBy(key)],
          [true, true, true],
        );
      }
    });

    final signed = [
      ('RS256', rsaToken, rsaKey),
      ('ES256', ecToken, ecKey),
      ('HS256', signedTokenWith(const {'sub': 'jane'}, secret), key),
    ];

    for (final (algorithm, token, key) in signed) {
      final [header, payload, signature] = token.split('.');

      test('rejects a changed $algorithm token', () {
        final forgedPayload = segment({'sub': 'admin'});
        final forgedHeader = segment({'alg': algorithm, 'kid': 'other'});

        expect(isSigned('$header.$forgedPayload.$signature', key), isFalse);
        expect(isSigned('$forgedHeader.$payload.$signature', key), isFalse);
      });

      test('rejects a changed $algorithm signature', () {
        final bytes = Jwt.parse(token).signatureBytes;

        for (final forged in [
          <int>[],
          [0],
          List.filled(bytes.length, 0),
          List.filled(bytes.length, 0xff),
          bytes.sublist(1),
          bytes.sublist(0, bytes.length - 1),
          [0, ...bytes],
          [...bytes, 0],
          [...bytes, ...bytes],
          bytes.reversed.toList(),
          for (final index in [0, bytes.length ~/ 2, bytes.length - 1])
            [...bytes]..[index] ^= 1,
        ]) {
          final segment = segmentOfBytes(forged);

          expect(
            isSigned('$header.$payload.$segment', key),
            isFalse,
            reason: '$forged',
          );
        }
      });

      test('rejects an $algorithm signature that is spelled differently', () {
        // All of these decode to the bytes of the signature.
        final spellings = [
          base64Url.encode(Jwt.parse(token).signatureBytes),
          signature.replaceAll('-', '+').replaceAll('_', '/'),
        ].where((spelling) => spelling != signature);

        for (final spelling in spellings) {
          final jwt = Jwt.parse('$header.$payload.$spelling');

          expect(jwt.signatureBytes, Jwt.parse(token).signatureBytes);
          expect(jwt.isSignedBy(key), isFalse, reason: spelling);
        }
        expect(isSigned('$header.$payload.not base64!', key), isFalse);
      });
    }

    test('rejects an ES256 signature without the zeros it starts with', () {
      final [header, payload, _] = ecToken.split('.');
      final bytes = Jwt.parse(ecToken).signatureBytes;
      final shorter = segmentOfBytes([
        ...bytes.sublist(0, 32),
        ...bytes.sublist(33),
      ]);

      expect(bytes[32], 0);
      expect(isSigned('$header.$payload.$shorter', ecKey), isFalse);
    });

    test('rejects an RS256 signature to which the modulus was added', () {
      final [header, payload, _] = rsaToken.split('.');
      final modulus = base64Url.decode(
        base64Url.normalize(rsaJwk['n']! as String),
      );
      final sum =
          toBigInt(Jwt.parse(rsaToken).signatureBytes) + toBigInt(modulus);
      final digits = sum.toRadixString(16);
      final bytes = [
        for (var i = 0; i < digits.length; i += 2)
          int.parse(digits.substring(i, i + 2), radix: 16),
      ];

      // It has the right length, and is the same number modulo the modulus.
      expect(bytes, hasLength(modulus.length));
      expect(
        isSigned('$header.$payload.${segmentOfBytes(bytes)}', rsaKey),
        isFalse,
      );
    });

    test('rejects a token that names another algorithm', () {
      for (final algorithm in [
        'none',
        'None',
        'HS512',
        'RS256',
        'hs256',
        '',
        null,
        1,
        ['HS256'],
      ]) {
        final token = signedTokenWith(
          const {'sub': 'jane'},
          secret,
          header: {'alg': algorithm, 'typ': 'JWT'},
        );

        expect(isSigned(token, key), isFalse, reason: '$algorithm');
      }
    });

    test('rejects a token without a signature', () {
      for (final algorithm in ['none', 'HS256', 'RS256', 'ES256']) {
        final token = tokenWith(
          const {'sub': 'admin'},
          header: {'alg': algorithm},
          signature: '',
        );

        for (final key in [key, rsaKey, ecKey]) {
          expect(isSigned(token, key), isFalse);
        }
      }
    });

    test('does not take a public key for a secret', () {
      // Whoever knows the public key, which is everyone, can make such a token.
      for (final publicKey in [
        utf8.encode(rsaJwk['n']! as String),
        utf8.encode(json.encode(rsaJwk)),
        base64Url.decode(base64Url.normalize(rsaJwk['n']! as String)),
      ]) {
        final token = signedTokenWith(
          const {'sub': 'admin'},
          publicKey,
          header: const {'alg': 'HS256', 'kid': 'rsa-1'},
        );

        expect(isSigned(token, rsaKey), isFalse);
      }
    });

    test('rejects a token with critical header parameters', () {
      for (final critical in [
        ['b64'],
        <String>[],
        null,
      ]) {
        final token = signedTokenWith(
          const {'sub': 'jane'},
          secret,
          header: {'alg': 'HS256', 'b64': true, 'crit': critical},
        );

        expect(isSigned(token, key), isFalse);
      }
    });

    test('says nothing about the claims', () {
      final expired = signedTokenWith(const {'exp': 1}, secret);

      expect(Jwt.parse(expired).isExpired(), isTrue);
      expect(isSigned(expired, key), isTrue);
    });
  });

  group('validateClaims', () {
    final jwt = Jwt.parse(
      tokenWith({
        'iss': 'https://auth.example.com',
        'aud': ['orders', 'billing'],
        'nbf': secondsSinceEpoch(noon),
        'exp': secondsSinceEpoch(noon.add(const Duration(hours: 1))),
      }),
    );
    const second = Duration(seconds: 1);
    const hour = Duration(hours: 1);

    void validateAt(DateTime now, {Duration leeway = .zero}) =>
        jwt.validateClaims(audience: 'orders', now: now, leeway: leeway);

    test('accepts a token whose claims are as expected', () {
      for (final audience in ['orders', 'billing']) {
        jwt.validateClaims(
          issuer: 'https://auth.example.com',
          audience: audience,
          now: noon,
        );
      }
    });

    test('accepts a token with no claims when nothing is expected', () {
      Jwt.parse(tokenWith(const {})).validateClaims();
    });

    test('checks the issuer only when one is expected', () {
      jwt.validateClaims(audience: 'orders', now: noon);

      for (final issuer in [
        'https://auth.example.com/',
        'https://AUTH.example.com',
        'https://example.com',
        '',
      ]) {
        expect(
          () =>
              jwt.validateClaims(issuer: issuer, audience: 'orders', now: noon),
          _throwsClaimException('iss'),
        );
      }
    });

    test('rejects a token that is meant for another audience', () {
      for (final audience in ['order', 'orders,billing', 'Orders', '']) {
        expect(
          () => jwt.validateClaims(audience: audience, now: noon),
          _throwsClaimException('aud'),
        );
      }

      final single = Jwt.parse(tokenWith(const {'aud': 'orders'}))
        ..validateClaims(audience: 'orders');
      expect(
        () => single.validateClaims(audience: 'ord'),
        _throwsClaimException('aud'),
      );
    });

    test('rejects a token with an audience when none is expected', () {
      for (final audience in [
        'orders',
        ['orders', 'billing'],
        <String>[],
        '',
        1,
        null,
      ]) {
        final jwt = Jwt.parse(tokenWith({'aud': audience}));

        expect(
          jwt.validateClaims,
          _throwsClaimException('aud'),
          reason: '$audience',
        );
      }
    });

    test('rejects a token without the claims that are expected', () {
      for (final payload in [
        const <String, Object?>{},
        const {'iss': null, 'aud': null},
        const {
          'iss': ['issuer'],
          'aud': {'orders': true},
        },
      ]) {
        final jwt = Jwt.parse(tokenWith(payload));

        expect(
          () => jwt.validateClaims(issuer: 'issuer'),
          _throwsClaimException('iss'),
        );
        expect(
          () => jwt.validateClaims(audience: 'orders'),
          _throwsClaimException('aud'),
        );
      }
    });

    test('rejects a token before its "not before" time', () {
      expect(
        () => validateAt(noon.subtract(second)),
        throwsA(
          isA<JwtNotYetValidException>().having(
            (exception) => exception.notBefore,
            'notBefore',
            noon,
          ),
        ),
      );
    });

    test('rejects a token from its expiration time on', () {
      validateAt(noon.add(hour - second));

      for (final now in [noon.add(hour), noon.add(hour * 2)]) {
        expect(
          () => validateAt(now),
          throwsA(
            isA<JwtExpiredException>().having(
              (exception) => exception.expiresAt,
              'expiresAt',
              noon.add(hour),
            ),
          ),
        );
      }
    });

    test('makes up for clocks that are not in sync with a leeway', () {
      const leeway = Duration(seconds: 30);

      validateAt(noon.subtract(leeway), leeway: leeway);
      validateAt(noon.add(hour + leeway - second), leeway: leeway);
      expect(
        () => validateAt(noon.subtract(leeway + second), leeway: leeway),
        throwsA(isA<JwtNotYetValidException>()),
      );
      expect(
        () => validateAt(noon.add(hour + leeway), leeway: leeway),
        throwsA(isA<JwtExpiredException>()),
      );
    });

    test('uses the current time by default', () {
      final now = secondsSinceEpoch(DateTime.now());

      Jwt.parse(tokenWith({'nbf': now - 60, 'exp': now + 60})).validateClaims();
      expect(
        Jwt.parse(tokenWith({'exp': now - 60})).validateClaims,
        throwsA(isA<JwtExpiredException>()),
      );
      expect(
        Jwt.parse(tokenWith({'nbf': now + 60})).validateClaims,
        throwsA(isA<JwtNotYetValidException>()),
      );
    });

    test('rejects a time that cannot be read', () {
      for (final claim in ['exp', 'nbf']) {
        for (final value in [null, 'never', true, <Object>[], 1e300]) {
          final jwt = Jwt.parse(tokenWith({claim: value}));

          expect(
            jwt.validateClaims,
            _throwsClaimException(claim),
            reason: '$value',
          );
        }
      }
    });

    test('reports that the token has expired after everything else', () {
      final jwt = Jwt.parse(
        tokenWith(const {'iss': 'issuer', 'aud': 'orders', 'exp': 1}),
      );

      expect(
        () => jwt.validateClaims(issuer: 'other', audience: 'orders'),
        _throwsClaimException('iss'),
      );
      expect(
        () => jwt.validateClaims(issuer: 'issuer', audience: 'other'),
        _throwsClaimException('aud'),
      );
      expect(
        () => jwt.validateClaims(issuer: 'issuer'),
        _throwsClaimException('aud'),
      );
      expect(
        () => jwt.validateClaims(issuer: 'issuer', audience: 'orders'),
        throwsA(isA<JwtExpiredException>()),
      );
    });
  });

  group('verify', () {
    test('accepts a token with the right signature and claims', () {
      for (final (token, key) in [(rsaToken, rsaKey), (ecToken, ecKey)]) {
        Jwt.parse(token).verify(
          key,
          issuer: 'https://auth.example.com',
          audience: 'orders',
          now: noon,
        );
      }
    });

    test('says why the signature is not accepted', () {
      final jwt = Jwt.parse(rsaToken);
      final otherKey = JwtKey.fromJwk(_rfcExamples[1].$1);
      final critical = signedTokenWith(
        const {},
        secret,
        header: const {'alg': 'HS256', 'crit': <String>[]},
      );

      expect(
        () => jwt.verify(ecKey),
        _throwsSignatureException(mentioning: 'ES256'),
      );
      expect(
        () => jwt.verify(otherKey),
        _throwsSignatureException(mentioning: 'does not match'),
      );
      expect(
        () => Jwt.parse(critical).verify(key),
        _throwsSignatureException(mentioning: 'critical'),
      );
    });

    test('checks the signature before the claims', () {
      final forged = Jwt.parse(tokenWith(const {'iss': 'other', 'exp': 1}));

      expect(
        () => forged.verify(key, issuer: 'issuer'),
        _throwsSignatureException(),
      );
    });

    test('checks the claims the way validateClaims does', () {
      final jwt = Jwt.parse(
        signedTokenWith({
          'iss': 'issuer',
          'aud': 'orders',
          'nbf': secondsSinceEpoch(noon),
          'exp': secondsSinceEpoch(noon) + 60,
        }, secret),
      );
      const leeway = Duration(seconds: 10);
      final late = noon.add(const Duration(seconds: 65));

      jwt
        ..verify(key, issuer: 'issuer', audience: 'orders', now: noon)
        ..verify(key, audience: 'orders', now: late, leeway: leeway);
      expect(
        () => jwt.verify(key, issuer: 'other', audience: 'orders', now: noon),
        _throwsClaimException('iss'),
      );
      expect(
        () => jwt.verify(key, audience: 'other', now: noon),
        _throwsClaimException('aud'),
      );
      expect(
        () => jwt.verify(key, issuer: 'issuer', now: noon),
        _throwsClaimException('aud'),
      );
      expect(
        () => jwt.verify(key, audience: 'orders', now: noon.subtract(leeway)),
        throwsA(isA<JwtNotYetValidException>()),
      );
      expect(
        () => jwt.verify(key, audience: 'orders', now: late),
        throwsA(isA<JwtExpiredException>()),
      );
    });

    test('uses the current time by default', () {
      expect(
        () => Jwt.parse(signedTokenWith(const {'exp': 1}, secret)).verify(key),
        throwsA(isA<JwtExpiredException>()),
      );
    });

    test('works with the keys of an issuer, as the README shows', () {
      final keys = JwtKeySet.parse(
        json.encode({
          'keys': [rsaJwk, ecJwk],
        }),
      );

      for (final token in [rsaToken, ecToken]) {
        final jwt = Jwt.fromAuthorizationHeader('Bearer $token');
        final key = keys.keyFor(jwt);

        expect(key, isNotNull);
        jwt.verify(
          key!,
          issuer: 'https://auth.example.com',
          audience: 'orders',
          leeway: const Duration(seconds: 30),
        );
      }
    });
  });

  group('a JwtException', () {
    test('has a message without the content of the token', () {
      final jwt = Jwt.parse(
        signedTokenWith(const {
          'iss': 'https://secret.example.com',
          'aud': 'secret-audience',
          'exp': 'secret-time',
        }, secret),
      );

      for (final check in [
        () => jwt.verify(rsaKey),
        () => jwt.verify(key, issuer: 'issuer'),
        () => jwt.verify(key, audience: 'orders'),
        () => jwt.verify(key),
        () => jwt.verify(key, audience: 'secret-audience'),
      ]) {
        expect(
          check,
          throwsA(
            isA<JwtException>().having(
              (exception) => '$exception',
              'toString()',
              allOf(startsWith('JwtException: '), isNot(contains('secret'))),
            ),
          ),
        );
      }
    });

    test('can be told apart with a switch', () {
      String describe(JwtException exception) => switch (exception) {
        JwtExpiredException() => 'expired',
        JwtNotYetValidException() => 'not yet valid',
        JwtClaimException(:final claim) => 'claim $claim',
        JwtSignatureException() => 'signature',
        _ => 'another reason',
      };

      expect(
        [
          JwtExpiredException(noon),
          JwtNotYetValidException(noon),
          const JwtClaimException('aud', 'The "aud" claim is wrong.'),
          const JwtSignatureException('The signature is wrong.'),
        ].map(describe),
        ['expired', 'not yet valid', 'claim aud', 'signature'],
      );
    });
  });
}
