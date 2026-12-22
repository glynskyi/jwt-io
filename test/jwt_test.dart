import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:jwt_io/jwt_io.dart';
import 'package:test/test.dart';

import 'utils.dart';

const _header = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9';
const _payload =
    'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6Ikd1c3Rhdm8iLCJpYXQiOjE1MTYyMzkwMjIsImV4cCI6NDczNDYxNTg1OH0';
const _signature = 'hh-TTBPS8z-UxdmfXWn7AwW2y_Lq3aPnlIQdqV2KEC4';

/// Header `{"alg":"HS256","typ":"JWT"}` and payload
/// `{"sub":"1234567890","name":"Gustavo","iat":1516239022,"exp":4734615858}`.
const _token = '$_header.$_payload.$_signature';

const _second = Duration(seconds: 1);
const _minute = Duration(minutes: 1);

/// The example of a token signed with HMAC SHA-256 from RFC 7515, appendix
/// A.1, and the key it is signed with.
const _rfcToken =
    'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const _rfcKey =
    'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow';

/// The signature check that the README shows, kept the same as it is there
/// so that these tests cover what the README promises.
bool _isSignedWith(String token, List<int> secret) {
  try {
    final jwt = Jwt.parse(token);

    // Accept only the algorithm you expect, never the one the token names.
    if (jwt.algorithm != 'HS256') return false;

    final expected = Hmac(sha256, secret).convert(jwt.signingInputBytes);

    // Digests are compared in constant time, as a signature check must be.
    return expected == Digest(jwt.signatureBytes);
  } on FormatException {
    // Not a JWT, or its signature is not base64url-encoded.
    return false;
  }
}

/// Signs [payload] with [secret] using HMAC SHA-256, and returns the token.
String _signedToken(
  Map<String, Object?> payload,
  List<int> secret, {
  Map<String, Object?> header = const {'alg': 'HS256', 'typ': 'JWT'},
}) {
  final signingInput = '${segment(header)}.${segment(payload)}';
  final signature = Hmac(sha256, secret).convert(utf8.encode(signingInput));

  return '$signingInput.${segmentOfBytes(signature.bytes)}';
}

void main() {
  final noon = DateTime.utc(2026, 1, 1, 12);

  group('Jwt.parse', () {
    test('decodes the three parts of a token', () {
      final jwt = Jwt.parse(_token);

      expect(jwt.token, _token);
      expect(jwt.header, {'alg': 'HS256', 'typ': 'JWT'});
      expect(jwt.payload, {
        'sub': '1234567890',
        'name': 'Gustavo',
        'iat': 1516239022,
        'exp': 4734615858,
      });
      expect(jwt.signature, _signature);
      expect(jwt.signingInput, '$_header.$_payload');
    });

    test('decodes claims that are not ASCII', () {
      final jwt = Jwt.parse(tokenWith({'name': 'Zoë Ødegård 🚀'}));

      expect(jwt.payload['name'], 'Zoë Ødegård 🚀');
    });

    test('decodes segments of every base64 length, padded or not', () {
      for (final value in ['', '1', '12', '123']) {
        final unpadded = segment({'a': value});
        final padded = unpadded.padRight((unpadded.length + 3) ~/ 4 * 4, '=');

        expect(Jwt.parse('$_header.$unpadded.').payload, {'a': value});
        expect(Jwt.parse('$_header.$padded.').payload, {'a': value});
      }
    });

    test('does not inspect the signature', () {
      expect(Jwt.parse('$_header.$_payload.').signature, isEmpty);
      expect(
        Jwt.parse('$_header.$_payload.not base64!').signature,
        'not base64!',
      );
    });

    test('returns a header and a payload that cannot be modified', () {
      final jwt = Jwt.parse(_token);

      expect(() => jwt.header['alg'] = 'none', throwsUnsupportedError);
      expect(() => jwt.payload['exp'] = 0, throwsUnsupportedError);
      expect(() => jwt.payload.remove('exp'), throwsUnsupportedError);
    });

    final malformed = {
      'an empty string': '',
      'a string without dots': 'abc',
      'two segments': '$_header.$_payload',
      'four segments': '$_header.$_payload.$_signature.$_signature',
      'a "Bearer" prefix': 'Bearer $_token',
      'an empty header': '.$_payload.$_signature',
      'an empty payload': '$_header..$_signature',
      'a header that is not base64url': '!!!!.$_payload.$_signature',
      'a payload that is not base64url': '$_header.!!!!.$_signature',
      'a payload of an impossible length': '$_header.abcde.$_signature',
      'a payload that is not UTF-8':
          '$_header.${segmentOfBytes([0xff, 0xfe])}.$_signature',
      'a payload that is not JSON': tokenWithJson('not json'),
      'a payload that is truncated JSON': tokenWithJson('{"sub":'),
      'a payload that is a JSON array': tokenWithJson('[1,2,3]'),
      'a payload that is a JSON string': tokenWithJson('"hello"'),
      'a payload that is JSON null': tokenWithJson('null'),
      'a header that is a JSON array': '${segment([1, 2, 3])}.$_payload.',
    };

    for (final MapEntry(key: description, value: token) in malformed.entries) {
      test('throws a FormatException for $description', () {
        expect(() => Jwt.parse(token), throwsFormatException);
        expect(Jwt.tryParse(token), isNull);
      });
    }

    test('explains that an encrypted token cannot be decoded', () {
      expect(
        () => Jwt.parse('$_header.a.b.c.d'),
        throwsA(
          isA<FormatException>().having(
            (error) => error.message,
            'message',
            contains('JWE'),
          ),
        ),
      );
    });

    test('keeps the token out of the errors it throws', () {
      // JSON that is broken at a place that makes parsers quote what is
      // around it in their own error message.
      const json = '{"sub":"alice@example.com","password":hunter2}';
      final segment = segmentOfText(json);

      for (final (token, part) in [
        ('$_header.$segment.$_signature', 'payload'),
        ('$segment.$_payload.$_signature', 'header'),
      ]) {
        expect(
          () => Jwt.parse(token),
          throwsA(
            isA<FormatException>()
                .having((error) => error.source, 'source', isNull)
                .having((error) => '$error', 'toString()', contains(part))
                .having(
                  (error) => '$error',
                  'toString()',
                  isNot(
                    anyOf(
                      contains(segment),
                      contains('alice'),
                      contains('hunter2'),
                    ),
                  ),
                ),
          ),
        );
      }
    });

    test('reports JSON that is nested too deeply as a FormatException', () {
      // Deep enough to exhaust the stack where decoding JSON is recursive.
      const depth = 100000;
      final token = tokenWithJson('{"a":${'[' * depth}${']' * depth}}');

      expect(() => Jwt.tryParse(token), returnsNormally);
      expect(
        () => Jwt.parse(token),
        anyOf(returnsNormally, throwsFormatException),
      );
      expect(() => JwtToken.isExpired(token), returnsNormally);
    });
  });

  group('Jwt.tryParse', () {
    test('returns the decoded token', () {
      expect(Jwt.tryParse(_token), Jwt.parse(_token));
    });

    test('returns null instead of throwing', () {
      expect(Jwt.tryParse('an-opaque-access-token'), isNull);
    });
  });

  group('Jwt.fromAuthorizationHeader', () {
    test('parses the token that follows the Bearer scheme', () {
      final jwt = Jwt.fromAuthorizationHeader('Bearer $_token');

      expect(jwt, Jwt.parse(_token));
      expect(jwt.token, _token);
      expect(jwt.signature, _signature);
    });

    test('matches the scheme whatever its letter case', () {
      for (final scheme in ['bearer', 'BEARER', 'bEaReR']) {
        expect(Jwt.fromAuthorizationHeader('$scheme $_token').token, _token);
      }
    });

    test('ignores the whitespace around the value and after the scheme', () {
      for (final value in [
        '  Bearer $_token',
        'Bearer $_token  ',
        'Bearer   $_token',
        'Bearer\t$_token\r\n',
      ]) {
        expect(Jwt.fromAuthorizationHeader(value).token, _token);
      }
    });

    final malformed = {
      'an empty string': '',
      'a token without a scheme': _token,
      'a scheme without a token': 'Bearer',
      'a scheme followed by nothing but spaces': 'Bearer   ',
      'another scheme': 'Basic dXNlcjpwYXNzd29yZA==',
      'a scheme that only starts like Bearer': 'Bearers $_token',
      'no space after the scheme': 'Bearer$_token',
      'something after the token': 'Bearer $_token extra',
      'a token that is not a JWT': 'Bearer an-opaque-access-token',
      'a token that is encrypted': 'Bearer $_header.a.b.c.d',
    };

    for (final MapEntry(key: description, :value) in malformed.entries) {
      test('throws a FormatException for $description', () {
        expect(() => Jwt.fromAuthorizationHeader(value), throwsFormatException);
        expect(Jwt.tryFromAuthorizationHeader(value), isNull);
      });
    }

    test('keeps the value out of the errors it throws', () {
      for (final value in [
        'Basic dXNlcjpwYXNzd29yZA==',
        'Bearer $_token extra',
        'Bearer an-opaque-access-token',
      ]) {
        expect(
          () => Jwt.fromAuthorizationHeader(value),
          throwsA(
            isA<FormatException>()
                .having((error) => error.source, 'source', isNull)
                .having(
                  (error) => '$error',
                  'toString()',
                  isNot(
                    anyOf(
                      contains('dXNlcjpwYXNzd29yZA'),
                      contains(_payload),
                      contains('opaque'),
                    ),
                  ),
                ),
          ),
        );
      }
    });
  });

  group('Jwt.tryFromAuthorizationHeader', () {
    test('returns the decoded token', () {
      expect(
        Jwt.tryFromAuthorizationHeader('Bearer $_token'),
        Jwt.parse(_token),
      );
    });

    test('returns null instead of throwing', () {
      expect(Jwt.tryFromAuthorizationHeader('Basic dXNlcjpwYXNz'), isNull);
    });
  });

  group('header parameters', () {
    test('are read from the header', () {
      final jwt = Jwt.parse(
        tokenWith(
          const {},
          header: {'alg': 'RS256', 'typ': 'at+jwt', 'cty': 'JWT', 'kid': 'k1'},
        ),
      );

      expect(jwt.algorithm, 'RS256');
      expect(jwt.type, 'at+jwt');
      expect(jwt.contentType, 'JWT');
      expect(jwt.keyId, 'k1');
    });

    test('are null when they are absent or are not strings', () {
      final absent = Jwt.parse(tokenWith(const {}, header: const {}));
      final mistyped = Jwt.parse(
        tokenWith(
          const {},
          header: {
            'alg': 1,
            'typ': true,
            'cty': ['JWT'],
            'kid': null,
          },
        ),
      );

      for (final jwt in [absent, mistyped]) {
        expect(jwt.algorithm, isNull);
        expect(jwt.type, isNull);
        expect(jwt.contentType, isNull);
        expect(jwt.keyId, isNull);
      }
    });
  });

  group('registered claims', () {
    test('are read from the payload', () {
      final jwt = Jwt.parse(
        tokenWith({
          'iss': 'https://issuer.example',
          'sub': 'user-1',
          'aud': 'api',
          'exp': secondsSinceEpoch(noon) + 3600,
          'nbf': secondsSinceEpoch(noon) - 60,
          'iat': secondsSinceEpoch(noon),
          'jti': 'token-1',
        }),
      );

      expect(jwt.issuer, 'https://issuer.example');
      expect(jwt.subject, 'user-1');
      expect(jwt.audience, ['api']);
      expect(jwt.expiresAt, DateTime.utc(2026, 1, 1, 13));
      expect(jwt.notBefore, DateTime.utc(2026, 1, 1, 11, 59));
      expect(jwt.issuedAt, noon);
      expect(jwt.jwtId, 'token-1');
    });

    test('are absent when the payload does not have them', () {
      final jwt = Jwt.parse(tokenWith(const {}));

      expect(jwt.issuer, isNull);
      expect(jwt.subject, isNull);
      expect(jwt.audience, isEmpty);
      expect(jwt.expiresAt, isNull);
      expect(jwt.notBefore, isNull);
      expect(jwt.issuedAt, isNull);
      expect(jwt.jwtId, isNull);
    });

    test('are absent when they do not have the type the RFC gives them', () {
      final jwt = Jwt.parse(
        tokenWith({
          'iss': 1,
          'sub': ['user-1'],
          'aud': 42,
          'exp': 'tomorrow',
          'nbf': true,
          'iat': {'seconds': 1516239022},
          'jti': 7,
        }),
      );

      expect(jwt.issuer, isNull);
      expect(jwt.subject, isNull);
      expect(jwt.audience, isEmpty);
      expect(jwt.expiresAt, isNull);
      expect(jwt.notBefore, isNull);
      expect(jwt.issuedAt, isNull);
      expect(jwt.jwtId, isNull);
      expect(jwt.payload['exp'], 'tomorrow');
    });

    group('audience', () {
      test('is a list for a single audience', () {
        expect(Jwt.parse(tokenWith({'aud': 'api'})).audience, ['api']);
      });

      test('is a list for several audiences', () {
        final jwt = Jwt.parse(
          tokenWith({
            'aud': ['api', 'admin'],
          }),
        );

        expect(jwt.audience, ['api', 'admin']);
        expect(jwt.audience, isA<List<String>>());
      });

      test('leaves out the entries that are not strings', () {
        final jwt = Jwt.parse(
          tokenWith({
            'aud': ['api', 1, null, 'admin'],
          }),
        );

        expect(jwt.audience, ['api', 'admin']);
      });

      test('cannot be modified', () {
        final single = Jwt.parse(tokenWith({'aud': 'api'}));
        final several = Jwt.parse(
          tokenWith({
            'aud': ['api', 'admin'],
          }),
        );
        final absent = Jwt.parse(tokenWith(const {}));

        for (final jwt in [single, several, absent]) {
          expect(() => jwt.audience.add('other'), throwsUnsupportedError);
        }
      });
    });

    group('dates', () {
      test('are in UTC', () {
        final jwt = Jwt.parse(_token);

        expect(jwt.expiresAt, DateTime.utc(2120, 1, 13, 19, 4, 18));
        expect(jwt.expiresAt!.isUtc, isTrue);
        expect(jwt.issuedAt, DateTime.utc(2018, 1, 18, 1, 30, 22));
        expect(jwt.issuedAt!.isUtc, isTrue);
      });

      test('keep the fraction of a second', () {
        final jwt = Jwt.parse(tokenWithJson('{"exp":1767268800.25}'));

        expect(jwt.expiresAt, DateTime.utc(2026, 1, 1, 12, 0, 0, 250));
      });

      test('accept every notation of a JSON number', () {
        for (final exp in ['1767268800', '1767268800.0', '1.7672688e9']) {
          final jwt = Jwt.parse(tokenWithJson('{"exp":$exp}'));

          expect(jwt.expiresAt, noon, reason: 'exp: $exp');
        }
      });

      test('accept a number that is written as a string', () {
        for (final exp in ['"1767268800"', '"1767268800.0"', '"1.7672688e9"']) {
          final jwt = Jwt.parse(tokenWithJson('{"exp":$exp}'));

          expect(jwt.expiresAt, noon, reason: 'exp: $exp');
          expect(jwt.isExpired(now: noon.subtract(_second)), isFalse);
          expect(jwt.isExpired(now: noon), isTrue);
        }
      });

      test('are absent when the string is not a number', () {
        for (final exp in [
          '""',
          '"soon"',
          '"NaN"',
          '"Infinity"',
          '"1e30"',
          '"0x10"',
        ]) {
          final jwt = Jwt.parse(tokenWithJson('{"exp":$exp}'));

          expect(jwt.expiresAt, isNull, reason: 'exp: $exp');
        }
      });

      test('can be before the epoch', () {
        final jwt = Jwt.parse(tokenWithJson('{"iat":-86400}'));

        expect(jwt.issuedAt, DateTime.utc(1969, 12, 31));
      });

      test('are absent when the number is not a date', () {
        for (final exp in [
          '1e30',
          '-1e30',
          '1e999',
          '-1e999',
          '8640000000001',
          '-8640000000001',
          '9223372036854775807',
          '-9223372036854775808',
        ]) {
          final jwt = Jwt.parse(tokenWithJson('{"exp":$exp}'));

          expect(jwt.expiresAt, isNull, reason: 'exp: $exp');
          expect(jwt.isExpired(), isFalse, reason: 'exp: $exp');
        }
      });

      test('can be the last moment a date can represent', () {
        final jwt = Jwt.parse(tokenWithJson('{"exp":8640000000000}'));

        expect(jwt.expiresAt, DateTime.utc(275760, 9, 13));
        expect(jwt.isExpired(leeway: const Duration(days: 1)), isFalse);
      });
    });
  });

  group('isExpired', () {
    final jwt = Jwt.parse(tokenWith({'exp': secondsSinceEpoch(noon)}));

    test('is false before the expiration time', () {
      expect(jwt.isExpired(now: noon.subtract(_second)), isFalse);
    });

    test('is true at the expiration time and after it', () {
      expect(jwt.isExpired(now: noon), isTrue);
      expect(jwt.isExpired(now: noon.add(_second)), isTrue);
    });

    test('is false when the token does not expire', () {
      final jwt = Jwt.parse(tokenWith({'sub': 'user-1'}));

      expect(jwt.isExpired(), isFalse);
      expect(jwt.isExpired(now: DateTime.utc(9999)), isFalse);
    });

    test('accepts the token for longer with a leeway', () {
      final later = noon.add(_minute);

      expect(jwt.isExpired(now: later), isTrue);
      expect(jwt.isExpired(now: later, leeway: _minute * 2), isFalse);
      expect(jwt.isExpired(now: later, leeway: _minute), isTrue);
    });

    test('compares instants, whatever the time zone of now', () {
      expect(jwt.isExpired(now: noon.subtract(_second).toLocal()), isFalse);
      expect(jwt.isExpired(now: noon.toLocal()), isTrue);
    });

    test('uses the current time by default', () {
      final current = secondsSinceEpoch(DateTime.now());

      expect(Jwt.parse(tokenWith({'exp': current - 60})).isExpired(), isTrue);
      expect(Jwt.parse(tokenWith({'exp': current + 60})).isExpired(), isFalse);
    });

    test('is false for a token that expires in a fraction of a second', () {
      final jwt = Jwt.parse(tokenWithJson('{"exp":1767268800.5}'));

      expect(jwt.isExpired(now: noon), isFalse);
      expect(
        jwt.isExpired(now: noon.add(const Duration(milliseconds: 500))),
        isTrue,
      );
    });
  });

  group('isNotYetValid', () {
    final jwt = Jwt.parse(tokenWith({'nbf': secondsSinceEpoch(noon)}));

    test('is true before the "not before" time', () {
      expect(jwt.isNotYetValid(now: noon.subtract(_second)), isTrue);
    });

    test('is false at the "not before" time and after it', () {
      expect(jwt.isNotYetValid(now: noon), isFalse);
      expect(jwt.isNotYetValid(now: noon.add(_second)), isFalse);
    });

    test('is false when the token has no "not before" time', () {
      expect(Jwt.parse(tokenWith(const {})).isNotYetValid(), isFalse);
    });

    test('accepts the token earlier with a leeway', () {
      final earlier = noon.subtract(_minute);

      expect(jwt.isNotYetValid(now: earlier), isTrue);
      expect(jwt.isNotYetValid(now: earlier, leeway: _minute), isFalse);
      expect(jwt.isNotYetValid(now: earlier, leeway: _second), isTrue);
    });

    test('uses the current time by default', () {
      final current = secondsSinceEpoch(DateTime.now());
      final past = Jwt.parse(tokenWith({'nbf': current - 60}));
      final future = Jwt.parse(tokenWith({'nbf': current + 60}));

      expect(past.isNotYetValid(), isFalse);
      expect(future.isNotYetValid(), isTrue);
    });
  });

  group('expiresWithin', () {
    final jwt = Jwt.parse(tokenWith({'exp': secondsSinceEpoch(noon)}));

    test('is false while the token has more time left', () {
      final now = noon.subtract(_minute * 2);

      expect(jwt.expiresWithin(_minute, now: now), isFalse);
    });

    test('is true when the token has that much time left, or less', () {
      expect(jwt.expiresWithin(_minute, now: noon.subtract(_minute)), isTrue);
      expect(jwt.expiresWithin(_minute, now: noon.subtract(_second)), isTrue);
    });

    test('is true once the token has expired', () {
      expect(jwt.expiresWithin(_minute, now: noon), isTrue);
      expect(jwt.expiresWithin(_minute, now: noon.add(_minute)), isTrue);
    });

    test('agrees with isExpired for no time at all', () {
      for (final now in [noon.subtract(_second), noon, noon.add(_second)]) {
        expect(jwt.expiresWithin(.zero, now: now), jwt.isExpired(now: now));
      }
    });

    test('is false when the token does not expire', () {
      final jwt = Jwt.parse(tokenWith(const {}));

      expect(jwt.expiresWithin(const Duration(days: 36500)), isFalse);
    });

    test('uses the current time by default', () {
      final current = secondsSinceEpoch(DateTime.now());
      final jwt = Jwt.parse(tokenWith({'exp': current + 3600}));

      expect(jwt.expiresWithin(_minute), isFalse);
      expect(jwt.expiresWithin(const Duration(hours: 2)), isTrue);
    });
  });

  group('remainingTime', () {
    final jwt = Jwt.parse(tokenWith({'exp': secondsSinceEpoch(noon)}));

    test('is the time left until the token expires', () {
      expect(jwt.remainingTime(now: noon.subtract(_minute)), _minute);
    });

    test('is negative once the token has expired', () {
      expect(jwt.remainingTime(now: noon.add(_minute)), -_minute);
    });

    test('is null when the token does not expire', () {
      expect(Jwt.parse(tokenWith(const {})).remainingTime(), isNull);
    });

    test('uses the current time by default', () {
      final current = secondsSinceEpoch(DateTime.now());
      final jwt = Jwt.parse(tokenWith({'exp': current + 3600}));

      expect(jwt.remainingTime()!.inSeconds, closeTo(3600, 5));
    });
  });

  group('age', () {
    final jwt = Jwt.parse(tokenWith({'iat': secondsSinceEpoch(noon)}));

    test('is the time since the token was issued', () {
      expect(jwt.age(now: noon.add(_minute)), _minute);
    });

    test('is null when the token does not say when it was issued', () {
      expect(Jwt.parse(tokenWith(const {})).age(), isNull);
    });

    test('uses the current time by default', () {
      final current = secondsSinceEpoch(DateTime.now());
      final jwt = Jwt.parse(tokenWith({'iat': current - 3600}));

      expect(jwt.age()!.inSeconds, closeTo(3600, 5));
    });
  });

  group('claim', () {
    final jwt = Jwt.parse(
      tokenWith({
        'email': 'jane@example.com',
        'email_verified': true,
        'level': 3,
        'ratio': 0.5,
        'roles': ['admin', 'editor'],
        'address': {'country': 'UA'},
        'nothing': null,
      }),
    );

    test('reads a claim with the type it is asked for', () {
      expect(jwt.claim<String>('email'), 'jane@example.com');
      expect(jwt.claim<bool>('email_verified'), isTrue);
      expect(jwt.claim<int>('level'), 3);
      expect(jwt.claim<num>('level'), 3);
      expect(jwt.claim<double>('ratio'), 0.5);
      expect(jwt.claim<num>('ratio'), 0.5);
      expect(jwt.claim<List<dynamic>>('roles'), ['admin', 'editor']);
      expect(jwt.claim<Map<String, dynamic>>('address'), {'country': 'UA'});
      expect(jwt.claim<Object>('email'), 'jane@example.com');
    });

    test('reads a number as an int or as a double, however it is spelled', () {
      final jwt = Jwt.parse(
        tokenWithJson('{"whole":3,"decimal":3.0,"half":0.5,"huge":1e30}'),
      );

      expect(jwt.claim<int>('whole'), 3);
      expect(jwt.claim<double>('whole'), 3.0);
      expect(jwt.claim<int>('decimal'), 3);
      expect(jwt.claim<double>('decimal'), 3.0);
      expect(jwt.claim<num>('whole'), 3);
      expect(jwt.claim<num>('decimal'), 3);

      expect(jwt.claim<int>('half'), isNull);
      expect(jwt.claim<double>('half'), 0.5);
      expect(jwt.claim<int>('huge'), isNull);
      expect(jwt.claim<double>('huge'), 1e30);
    });

    test('infers the type from where the claim is used', () {
      final String? email = jwt.claim('email');
      final bool isVerified = jwt.claim('email_verified') ?? false;

      expect(email, 'jane@example.com');
      expect(isVerified, isTrue);
    });

    test('is null when the claim has another type', () {
      expect(jwt.claim<int>('email'), isNull);
      expect(jwt.claim<String>('level'), isNull);
      expect(jwt.claim<String>('roles'), isNull);
      expect(jwt.claim<bool>('address'), isNull);
    });

    test('is null when the claim is absent or null', () {
      expect(jwt.claim<String>('missing'), isNull);
      expect(jwt.claim<Object>('nothing'), isNull);
    });
  });

  group('dateClaim', () {
    test('reads a claim that holds a time, in UTC', () {
      final jwt = Jwt.parse(
        tokenWith({
          'auth_time': secondsSinceEpoch(noon),
          'updated_at': '${secondsSinceEpoch(noon)}',
          'exp': secondsSinceEpoch(noon) + 60,
        }),
      );

      expect(jwt.dateClaim('auth_time'), noon);
      expect(jwt.dateClaim('auth_time')!.isUtc, isTrue);
      expect(jwt.dateClaim('updated_at'), noon);
      expect(jwt.dateClaim('exp'), jwt.expiresAt);
    });

    test('is null when the claim is absent or does not hold a time', () {
      final jwt = Jwt.parse(
        tokenWith({
          'auth_time': 'yesterday',
          'flag': true,
          'list': [1767268800],
        }),
      );

      expect(jwt.dateClaim('missing'), isNull);
      expect(jwt.dateClaim('auth_time'), isNull);
      expect(jwt.dateClaim('flag'), isNull);
      expect(jwt.dateClaim('list'), isNull);
    });
  });

  group('stringListClaim', () {
    final jwt = Jwt.parse(
      tokenWith({
        'roles': ['admin', 'editor'],
        'group': 'staff',
        'mixed': ['a', 1, null, 'b'],
        'level': 3,
        'aud': ['api', 'admin'],
      }),
    );

    test('reads an array of strings', () {
      expect(jwt.stringListClaim('roles'), ['admin', 'editor']);
      expect(jwt.stringListClaim('roles'), isA<List<String>>());
    });

    test('reads a single string as a list of one', () {
      expect(jwt.stringListClaim('group'), ['staff']);
    });

    test('leaves out the entries that are not strings', () {
      expect(jwt.stringListClaim('mixed'), ['a', 'b']);
    });

    test('is empty when the claim is absent or holds no strings', () {
      expect(jwt.stringListClaim('missing'), isEmpty);
      expect(jwt.stringListClaim('level'), isEmpty);
    });

    test('reads the audience the way the audience property does', () {
      expect(jwt.stringListClaim('aud'), jwt.audience);
    });

    test('returns a list that cannot be modified', () {
      for (final name in ['roles', 'group', 'missing']) {
        expect(
          () => jwt.stringListClaim(name).add('x'),
          throwsUnsupportedError,
        );
      }
    });
  });

  group('scopes', () {
    List<String> scopesOf(Map<String, Object?> payload) =>
        Jwt.parse(tokenWith(payload)).scopes;

    test('are read from a string in which spaces separate them', () {
      final scopes = scopesOf({'scope': 'openid profile orders:write'});

      expect(scopes, ['openid', 'profile', 'orders:write']);
      expect(scopes, isA<List<String>>());
    });

    test('are read from an array of strings', () {
      expect(
        scopesOf({
          'scope': ['openid', 'profile'],
        }),
        ['openid', 'profile'],
      );
      expect(
        scopesOf({
          'scope': ['openid', 1, null, 'profile'],
        }),
        ['openid', 'profile'],
      );
    });

    test('are a list of one for a single scope', () {
      expect(scopesOf({'scope': 'openid'}), ['openid']);
    });

    test('are read from the scp claim when there is no scope claim', () {
      expect(scopesOf({'scp': 'read write'}), ['read', 'write']);
      expect(
        scopesOf({
          'scp': ['read', 'write'],
        }),
        ['read', 'write'],
      );
      expect(scopesOf({'scope': null, 'scp': 'read'}), ['read']);
    });

    test('are read from the scope claim when the token has both', () {
      expect(scopesOf({'scope': 'a', 'scp': 'b'}), ['a']);
      expect(scopesOf({'scope': '', 'scp': 'b'}), isEmpty);
      expect(scopesOf({'scope': 3, 'scp': 'b'}), isEmpty);
    });

    test('leave out the spaces that separate nothing', () {
      expect(scopesOf({'scope': '  read   write '}), ['read', 'write']);
    });

    test('are empty when the token grants none', () {
      for (final payload in <Map<String, Object?>>[
        {},
        {'scope': ''},
        {'scope': '   '},
        {'scope': <String>[]},
        {'scope': 3},
        {'scope': true},
        {
          'scope': {'read': true},
        },
      ]) {
        expect(scopesOf(payload), isEmpty);
      }
    });

    test('cannot be modified', () {
      for (final payload in <Map<String, Object?>>[
        {'scope': 'read write'},
        {
          'scope': ['read', 'write'],
        },
        {},
      ]) {
        expect(() => scopesOf(payload).add('admin'), throwsUnsupportedError);
      }
    });
  });

  group('hasScope', () {
    final jwt = Jwt.parse(tokenWith({'scope': 'openid profile orders:write'}));

    test('is true for a scope that the token grants', () {
      expect(jwt.hasScope('openid'), isTrue);
      expect(jwt.hasScope('orders:write'), isTrue);
    });

    test('is false for any other scope', () {
      expect(jwt.hasScope('admin'), isFalse);
      expect(jwt.hasScope('orders'), isFalse);
      expect(jwt.hasScope('OpenID'), isFalse);
      expect(jwt.hasScope('openid profile'), isFalse);
      expect(jwt.hasScope(''), isFalse);
    });

    test('is false when the token grants no scopes', () {
      expect(Jwt.parse(_token).hasScope('openid'), isFalse);
    });
  });

  group('signingInputBytes', () {
    test('are the bytes of the encoded header and payload', () {
      final jwt = Jwt.parse(_token);

      expect(jwt.signingInputBytes, utf8.encode('$_header.$_payload'));
      expect(utf8.decode(jwt.signingInputBytes), jwt.signingInput);
    });

    test('leave out the signature, even when there is none', () {
      final jwt = Jwt.parse('$_header.$_payload.');

      expect(jwt.signingInputBytes, utf8.encode('$_header.$_payload'));
    });
  });

  group('signatureBytes', () {
    test('are the decoded signature', () {
      final bytes = [for (var byte = 0; byte < 256; byte += 8) byte];
      final jwt = Jwt.parse('$_header.$_payload.${segmentOfBytes(bytes)}');

      expect(jwt.signatureBytes, bytes);
      expect(Jwt.parse(_token).signatureBytes, hasLength(32));
    });

    test('are decoded from a signature of every length, padded or not', () {
      for (final bytes in [
        [1],
        [1, 2],
        [1, 2, 3],
        [251, 255, 254, 62, 63],
      ]) {
        final unpadded = segmentOfBytes(bytes);
        final padded = unpadded.padRight((unpadded.length + 3) ~/ 4 * 4, '=');

        expect(Jwt.parse('$_header.$_payload.$unpadded').signatureBytes, bytes);
        expect(Jwt.parse('$_header.$_payload.$padded').signatureBytes, bytes);
      }
    });

    test('are empty for an unsecured token', () {
      expect(Jwt.parse('$_header.$_payload.').signatureBytes, isEmpty);
    });

    test('throw a FormatException when the signature is not base64url', () {
      for (final signature in ['not base64!', 'abcde', '!!!!', 'c2ln bmF0']) {
        final jwt = Jwt.parse('$_header.$_payload.$signature');

        expect(
          () => jwt.signatureBytes,
          throwsA(
            isA<FormatException>()
                .having((error) => error.source, 'source', isNull)
                .having(
                  (error) => '$error',
                  'toString()',
                  isNot(contains(signature)),
                ),
          ),
        );
      }
    });

    test('are a new list every time they are read', () {
      final jwt = Jwt.parse(_token);
      final first = jwt.signatureBytes;
      final expected = [...first];

      first.fillRange(0, first.length, 0);

      expect(jwt.signatureBytes, expected);
    });
  });

  group('a signature check, as the README shows it,', () {
    final secret = utf8.encode('a-secret-of-at-least-256-bits-!!');
    final token = _signedToken({'sub': 'jane', 'scope': 'read'}, secret);

    test('accepts the token of RFC 7515 with the key of RFC 7515', () {
      final key = base64Url.decode(base64Url.normalize(_rfcKey));

      expect(_isSignedWith(_rfcToken, key), isTrue);
    });

    test('accepts a token that is signed with the secret', () {
      expect(_isSignedWith(token, secret), isTrue);
    });

    test('rejects a token that is signed with another secret', () {
      expect(_isSignedWith(token, utf8.encode('another-secret')), isFalse);
      expect(_isSignedWith(_rfcToken, secret), isFalse);
    });

    test('rejects a token whose payload was changed', () {
      final [header, _, signature] = token.split('.');
      final forged = segment({'sub': 'jane', 'scope': 'read admin'});

      expect(_isSignedWith('$header.$forged.$signature', secret), isFalse);
    });

    test('rejects a token whose header was changed', () {
      final [_, payload, signature] = token.split('.');
      final forged = segment({'alg': 'HS256', 'typ': 'JWT', 'kid': 'other'});

      expect(_isSignedWith('$forged.$payload.$signature', secret), isFalse);
    });

    test('rejects a token whose signature was changed or removed', () {
      final [header, payload, signature] = token.split('.');
      final flipped = signature.startsWith('A') ? 'B' : 'A';

      for (final forged in [
        '',
        signature.substring(0, signature.length - 4),
        '$flipped${signature.substring(1)}',
        '${signature}AAAA',
        'not base64!',
      ]) {
        expect(_isSignedWith('$header.$payload.$forged', secret), isFalse);
      }
    });

    test('rejects a token that names another algorithm', () {
      for (final algorithm in ['none', 'HS512', 'RS256', 'hs256', null, 1]) {
        final other = _signedToken(
          {'sub': 'jane'},
          secret,
          header: {'alg': algorithm, 'typ': 'JWT'},
        );

        expect(_isSignedWith(other, secret), isFalse);
      }
    });

    test('rejects what is not a token', () {
      for (final input in ['', 'an-opaque-access-token', 'Bearer $token']) {
        expect(_isSignedWith(input, secret), isFalse);
      }
    });
  });

  group('a Jwt', () {
    test('equals another one decoded from the same token', () {
      final other = Jwt.parse(tokenWith({'sub': 'someone-else'}));

      expect(Jwt.parse(_token), Jwt.parse(_token));
      expect(Jwt.parse(_token).hashCode, Jwt.parse(_token).hashCode);
      expect(Jwt.parse(_token), isNot(other));
    });

    test('describes itself without its signature', () {
      final description = Jwt.parse(_token).toString();

      expect(description, contains('alg: HS256'));
      expect(description, contains('name: Gustavo'));
      expect(description, isNot(contains(_signature)));
    });
  });
}
