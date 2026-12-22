import 'dart:convert';

import 'package:jwt_io/jwt_io.dart';
import 'package:test/test.dart';

import 'utils.dart';

/// The JWK that [json] describes, in which `null` leaves a member out.
Map<String, dynamic> _changed(
  Map<String, dynamic> jwk,
  Map<String, Object?> changes,
) => {...jwk, ...changes}..removeWhere((_, value) => value == null);

Matcher _throwsFormatException({String? mentioning}) => throwsA(
  isA<FormatException>()
      .having((error) => error.source, 'source', isNull)
      .having((error) => error.message, 'message', contains(mentioning ?? '')),
);

void main() {
  group('JwtKey.fromJwk', () {
    test('reads a key of every supported type', () {
      final rsa = JwtKey.fromJwk(rsaJwk);
      final ec = JwtKey.fromJwk(ecJwk);
      final secret = JwtKey.fromJwk({'kty': 'oct', 'k': rfcSecret});

      expect((rsa.algorithm, rsa.keyId), ('RS256', 'rsa-1'));
      expect((ec.algorithm, ec.keyId), ('ES256', 'ec-1'));
      expect((secret.algorithm, secret.keyId), ('HS256', null));
    });

    test('does not need the members that are optional', () {
      const optional = {'alg': null, 'use': null, 'kid': null};

      for (final jwk in [rsaJwk, ecJwk]) {
        final key = JwtKey.fromJwk(_changed(jwk, optional));

        expect(key.keyId, isNull);
        expect(key.algorithm, jwk['alg']);
      }
    });

    test('reads a key that names the operation it is for', () {
      final jwk = _changed(rsaJwk, {
        'use': null,
        'key_ops': ['verify'],
      });

      expect(JwtKey.fromJwk(jwk).algorithm, 'RS256');
    });

    test('ignores a name that is not a string', () {
      expect(JwtKey.fromJwk(_changed(ecJwk, {'kid': 1})).keyId, isNull);
    });

    for (final (description, jwk) in <(String, Map<String, dynamic>)>[
      ('no type', _changed(rsaJwk, {'kty': null})),
      ('an unknown type', _changed(rsaJwk, {'kty': 'OKP'})),
      ('another curve', _changed(ecJwk, {'crv': 'P-384'})),
      ('no curve', _changed(ecJwk, {'crv': null})),
      ('another RSA algorithm', _changed(rsaJwk, {'alg': 'PS256'})),
      ('another hash function', _changed(rsaJwk, {'alg': 'RS512'})),
      ('an algorithm of another type', _changed(ecJwk, {'alg': 'RS256'})),
      ('another HMAC', {'kty': 'oct', 'k': rfcSecret, 'alg': 'HS512'}),
    ]) {
      test('throws a FormatException for a key with $description', () {
        expect(
          () => JwtKey.fromJwk(jwk),
          _throwsFormatException(mentioning: 'not supported'),
        );
      });
    }

    for (final (description, changes) in <(String, Map<String, Object?>)>[
      ('encryption', {'use': 'enc'}),
      ('a use that is not a string', {'use': 1}),
      (
        'signing',
        {
          'use': null,
          'key_ops': ['sign'],
        },
      ),
      ('operations that are not a list', {'key_ops': 'verify'}),
    ]) {
      test('throws a FormatException for a key that is for $description', () {
        for (final jwk in [rsaJwk, ecJwk]) {
          expect(
            () => JwtKey.fromJwk(_changed(jwk, changes)),
            _throwsFormatException(mentioning: 'not for verifying signatures'),
          );
        }
      });
    }

    test('throws a FormatException for a member that is not valid', () {
      for (final (jwk, name) in [
        (rsaJwk, 'n'),
        (rsaJwk, 'e'),
        (ecJwk, 'x'),
        (ecJwk, 'y'),
        ({'kty': 'oct', 'k': rfcSecret}, 'k'),
      ]) {
        for (final value in [null, '', 1, 'not base64!', 'abcde']) {
          expect(
            () => JwtKey.fromJwk(_changed(jwk, {name: value})),
            _throwsFormatException(mentioning: '"$name"'),
            reason: '$name is $value',
          );
        }
      }
    });

    test('throws a FormatException for an RSA key that is too short', () {
      final modulus = segmentOfBytes([0xff, ...List.filled(126, 0), 1]);

      expect(
        () => JwtKey.fromJwk(_changed(rsaJwk, {'n': modulus})),
        _throwsFormatException(mentioning: '2048 bits'),
      );
    });

    test('throws a FormatException for an RSA key that is too large', () {
      String modulusOf({required int bytes}) =>
          segmentOfBytes([0xff, ...List.filled(bytes - 2, 0), 1]);

      expect(
        JwtKey.fromJwk(
          _changed(rsaJwk, {
            'n': modulusOf(bytes: 2048),
            'e': segmentOfBytes(List.filled(8, 0xff)),
          }),
        ).algorithm,
        'RS256',
      );
      for (final changes in [
        {'n': modulusOf(bytes: 2049)},
        {
          'e': segmentOfBytes([1, ...List.filled(8, 0xff)]),
        },
        {'e': rsaJwk['n']},
      ]) {
        expect(
          () => JwtKey.fromJwk(_changed(rsaJwk, changes)),
          _throwsFormatException(mentioning: 'too large'),
        );
      }
    });

    test('throws a FormatException for an RSA key that is not one', () {
      final even = segmentOfBytes([0xff, ...List.filled(255, 0)]);

      for (final changes in [
        {'n': even},
        for (final exponent in [0, 1, 2, 4])
          {
            'e': segmentOfBytes([exponent]),
          },
      ]) {
        expect(
          () => JwtKey.fromJwk(_changed(rsaJwk, changes)),
          _throwsFormatException(mentioning: 'RSA'),
        );
      }
    });

    test('throws a FormatException for a point that is not on the curve', () {
      final zero = segmentOfBytes(List.filled(32, 0));
      final tooLarge = segmentOfBytes(List.filled(32, 0xff));

      for (final changes in [
        {'x': ecJwk['y'], 'y': ecJwk['x']},
        {'x': zero, 'y': zero},
        {'x': tooLarge},
        {'y': tooLarge},
      ]) {
        expect(
          () => JwtKey.fromJwk(_changed(ecJwk, changes)),
          _throwsFormatException(mentioning: 'P-256'),
        );
      }
    });

    test('throws a FormatException for a coordinate beyond the prime', () {
      // The point with x = 0 is on the curve. Its x is written here as the
      // prime of the curve, which is the same number modulo that prime.
      const jwk = {
        'kty': 'EC',
        'crv': 'P-256',
        'x': '_____wAAAAEAAAAAAAAAAAAAAAD_______________8',
        'y': 'ZkhceA4vg9ckM71dhKBrtlQcKvMdrocXKL-FahdPk_Q',
      };

      expect(
        () => JwtKey.fromJwk(jwk),
        _throwsFormatException(mentioning: 'P-256'),
      );
      expect(
        JwtKey.fromJwk({
          ...jwk,
          'x': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        }).algorithm,
        'ES256',
      );
    });

    test('throws a FormatException for a coordinate of another length', () {
      final x = base64Url.decode(base64Url.normalize(ecJwk['x']! as String));

      for (final bytes in [
        [0, ...x],
        x.sublist(1),
      ]) {
        expect(
          () => JwtKey.fromJwk(_changed(ecJwk, {'x': segmentOfBytes(bytes)})),
          _throwsFormatException(mentioning: '"x"'),
        );
      }
    });

    test('throws a FormatException for a secret that is too short', () {
      expect(
        () => JwtKey.fromJwk({
          'kty': 'oct',
          'k': segmentOfBytes(List.filled(31, 1)),
        }),
        _throwsFormatException(mentioning: '256 bits'),
      );
    });

    test('keeps a secret out of the errors it throws', () {
      const secret = 'correct horse battery staple';

      expect(
        () => JwtKey.fromJwk({'kty': 'oct', 'k': secret}),
        throwsA(
          isA<FormatException>().having(
            (error) => '$error',
            'toString()',
            isNot(contains('horse')),
          ),
        ),
      );
    });
  });

  group('JwtKey.hs256', () {
    final secret = List.filled(32, 201);

    test('makes a key of a secret', () {
      final key = JwtKey.hs256(secret, keyId: 'main');

      expect((key.algorithm, key.keyId), ('HS256', 'main'));
      expect(JwtKey.hs256(secret).keyId, isNull);
    });

    test('throws an ArgumentError for a secret that is too short', () {
      for (final secret in [<int>[], secret.sublist(1)]) {
        expect(
          () => JwtKey.hs256(secret),
          throwsA(
            isA<ArgumentError>().having(
              (error) => '$error',
              'toString()',
              allOf(contains('32 bytes'), isNot(contains('201'))),
            ),
          ),
        );
      }
    });
  });

  test('a JwtKey describes itself without its secret', () {
    final key = JwtKey.hs256(List.filled(32, 201), keyId: 'main');

    expect('$key', 'JwtKey(algorithm: HS256, keyId: main)');
  });

  group('JwtKeySet', () {
    final jwks = {
      'keys': [
        rsaJwk,
        {'kty': 'OKP', 'crv': 'Ed25519', 'x': 'AAAA', 'kid': 'ed-1'},
        ecJwk,
        _changed(rsaJwk, {'use': 'enc', 'kid': 'encryption'}),
        _changed(rsaJwk, {'n': 'AQAB', 'kid': 'too-short'}),
        'not a key',
        null,
      ],
    };

    test('leaves out the keys that cannot be used', () {
      final keys = JwtKeySet.fromJwks(jwks).keys;

      expect(keys.map((key) => key.keyId), ['rsa-1', 'ec-1']);
      expect(JwtKeySet.fromJwks({'keys': <Object?>[]}).keys, isEmpty);
    });

    test('leaves out shared secrets, because a published one is no secret', () {
      final secret = base64Url.decode(base64Url.normalize(rfcSecret));
      final keys = JwtKeySet.fromJwks({
        'keys': [
          rsaJwk,
          {'kty': 'oct', 'kid': 'shared', 'alg': 'HS256', 'k': rfcSecret},
        ],
      });
      final forged = Jwt.parse(
        signedTokenWith(
          const {'sub': 'admin'},
          secret,
          header: const {'alg': 'HS256', 'kid': 'shared'},
        ),
      );

      expect(keys.keys.map((key) => key.algorithm), ['RS256']);
      expect(keys.keyFor(forged), isNull);
    });

    test('has a list of keys that cannot be modified', () {
      final keys = JwtKeySet.fromJwks(jwks).keys;

      expect(keys.clear, throwsUnsupportedError);
    });

    test('is parsed from JSON text', () {
      final keys = JwtKeySet.parse(json.encode(jwks)).keys;

      expect(keys.map((key) => key.algorithm), ['RS256', 'ES256']);
    });

    test('throws a FormatException when it has no array of keys', () {
      for (final jwks in <Map<String, dynamic>>[
        {},
        {'keys': null},
        {'keys': rsaJwk},
        rsaJwk,
      ]) {
        final error = _throwsFormatException(mentioning: '"keys"');

        expect(() => JwtKeySet.fromJwks(jwks), error);
        expect(() => JwtKeySet.parse(json.encode(jwks)), error);
      }
    });

    test('throws a FormatException for text that is not a JSON object', () {
      for (final source in [
        '',
        '<html>',
        '[]',
        'null',
        '{"keys": [}',
        '{"keys":${'[' * 100000}${']' * 100000}}',
      ]) {
        expect(
          () => JwtKeySet.parse(source),
          _throwsFormatException(mentioning: 'JWK Set'),
        );
      }
    });

    test('describes itself', () {
      expect(
        '${JwtKeySet.fromJwks(jwks)}',
        'JwtKeySet([JwtKey(algorithm: RS256, keyId: rsa-1), '
            'JwtKey(algorithm: ES256, keyId: ec-1)])',
      );
    });
  });

  group('JwtKeySet.keyFor', () {
    Jwt tokenOf(String? algorithm, [Object? keyId]) => Jwt.parse(
      tokenWith(const {}, header: {'alg': algorithm, 'kid': ?keyId}),
    );

    String? keyIdFor(List<Map<String, dynamic>> jwks, Jwt jwt) =>
        JwtKeySet.fromJwks({'keys': jwks}).keyFor(jwt)?.keyId;

    test('finds the key that the token names', () {
      final keys = [
        rsaJwk,
        _changed(rsaJwk, {'kid': 'rsa-2'}),
        ecJwk,
      ];

      expect(keyIdFor(keys, tokenOf('RS256', 'rsa-1')), 'rsa-1');
      expect(keyIdFor(keys, tokenOf('RS256', 'rsa-2')), 'rsa-2');
      expect(keyIdFor(keys, tokenOf('ES256', 'ec-1')), 'ec-1');
      expect(keyIdFor(keys, Jwt.parse(rsaToken)), 'rsa-1');
    });

    test('is null when the set does not have the key', () {
      expect(keyIdFor([rsaJwk], tokenOf('RS256', 'rsa-2')), isNull);
      expect(keyIdFor([], tokenOf('RS256', 'rsa-1')), isNull);
      expect(keyIdFor([], tokenOf('RS256')), isNull);
    });

    test('is null when the key is for another algorithm', () {
      for (final algorithm in ['ES256', 'HS256', 'RS512', 'none', null]) {
        expect(keyIdFor([rsaJwk], tokenOf(algorithm, 'rsa-1')), isNull);
        expect(keyIdFor([rsaJwk], tokenOf(algorithm)), isNull);
      }
    });

    test('tells keys with the same name apart by their algorithm', () {
      final keys = JwtKeySet.fromJwks({
        'keys': [
          rsaJwk,
          _changed(ecJwk, {'kid': 'rsa-1'}),
        ],
      });

      expect(keys.keyFor(tokenOf('ES256', 'rsa-1'))?.algorithm, 'ES256');
    });

    test('finds the only key for a token that does not name one', () {
      final other = _changed(rsaJwk, {'kid': 'rsa-2'});

      expect(keyIdFor([rsaJwk, ecJwk], tokenOf('RS256')), 'rsa-1');
      expect(keyIdFor([rsaJwk, other], tokenOf('RS256')), isNull);
    });
  });
}
