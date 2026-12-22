import 'package:jwt_io/jwt_io.dart';
import 'package:test/test.dart';

import 'utils.dart';

/// Header `{"alg":"HS256","typ":"JWT"}` and payload
/// `{"sub":"1234567890","name":"Gustavo","iat":1516239022,"exp":4734615858}`.
const token =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6Ikd1c3Rhdm8iLCJpYXQiOjE1MTYyMzkwMjIsImV4cCI6NDczNDYxNTg1OH0.hh-TTBPS8z-UxdmfXWn7AwW2y_Lq3aPnlIQdqV2KEC4';

/// Same header, payload
/// `{"sub":"1234567890","name":"John Doe","iat":1516239022,"exp":1526239022}`.
const expiredToken =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjE1MjYyMzkwMjJ9.GMdV0dx1F8rZuHUebeXL5tR2DROlc03IuDc2DeDTExI';

/// Strings that are not well-formed tokens.
const malformedTokens = ['', 'lñaslksa', 'e30.e30', 'e30.WzEsMiwzXQ.c2ln'];

void main() {
  test('Decode a header', () {
    expect(JwtToken.header(token), {'alg': 'HS256', 'typ': 'JWT'});
  });

  test('Decode a payload', () {
    expect(JwtToken.payload(token), {
      'sub': '1234567890',
      'name': 'Gustavo',
      'iat': 1516239022,
      'exp': 4734615858,
    });
  });

  test('Decoded header and payload are copies that can be modified', () {
    final header = JwtToken.header(token)..['kid'] = 'k1';
    final payload = JwtToken.payload(token)..remove('exp');

    expect(header, hasLength(3));
    expect(payload, hasLength(3));
    expect(JwtToken.payload(token), hasLength(4));
  });

  test('Decoding an invalid token throws a FormatException', () {
    for (final malformed in malformedTokens) {
      expect(() => JwtToken.header(malformed), throwsFormatException);
      expect(() => JwtToken.payload(malformed), throwsFormatException);
      expect(() => JwtToken.decode(malformed), throwsFormatException);
      expect(
        () => JwtToken.getExpirationDate(malformed),
        throwsFormatException,
      );
      expect(() => JwtToken.getRemainingTime(malformed), throwsFormatException);
      expect(() => JwtToken.getTokenTime(malformed), throwsFormatException);
    }
  });

  test('decode returns the payload', () {
    expect(JwtToken.decode(token), JwtToken.payload(token));
    expect(JwtToken.decode(token)['name'], 'Gustavo');
  });

  test('tryDecode returns the payload', () {
    expect(JwtToken.tryDecode(token), JwtToken.payload(token));
  });

  test('tryDecode returns null for an invalid token', () {
    for (final malformed in malformedTokens) {
      expect(JwtToken.tryDecode(malformed), isNull);
    }
  });

  test('decode and tryDecode return copies that can be modified', () {
    final decoded = JwtToken.decode(token)..remove('exp');
    final tried = JwtToken.tryDecode(token)!..['extra'] = true;

    expect(decoded, hasLength(3));
    expect(tried, hasLength(5));
    expect(JwtToken.decode(token), hasLength(4));
  });

  test('isExpired? Valid and no expired token', () {
    expect(JwtToken.isExpired(token), isFalse);
  });

  test('isExpired? Valid but expired token', () {
    expect(JwtToken.isExpired(expiredToken), isTrue);
  });

  test('isExpired? Invalid token', () {
    for (final malformed in malformedTokens) {
      expect(JwtToken.isExpired(malformed), isTrue);
    }
  });

  test('isExpired? Token that does not expire', () {
    expect(JwtToken.isExpired(tokenWith({'sub': '1234567890'})), isFalse);
  });

  test('isExpired? Token with an expiration time that is not a time', () {
    for (final exp in ['tomorrow', true, 1e30]) {
      expect(JwtToken.isExpired(tokenWith({'exp': exp})), isFalse);
      expect(
        () => JwtToken.getExpirationDate(tokenWith({'exp': exp})),
        throwsFormatException,
      );
    }
  });

  test('isExpired? Token with a fractional expiration time', () {
    final now = DateTime.now().millisecondsSinceEpoch / 1000;

    expect(JwtToken.isExpired(tokenWith({'exp': now + 3600.5})), isFalse);
    expect(JwtToken.isExpired(tokenWith({'exp': now - 3600.5})), isTrue);
  });

  test('isExpired? Token with an expiration time written as a string', () {
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;

    expect(JwtToken.isExpired(tokenWith({'exp': '${now + 3600}'})), isFalse);
    expect(JwtToken.isExpired(tokenWith({'exp': '${now - 3600}'})), isTrue);
  });

  test('Expiration date', () {
    expect(
      JwtToken.getExpirationDate(token),
      DateTime.utc(2120, 1, 13, 19, 4, 18).toLocal(),
    );
    expect(
      JwtToken.getExpirationDate(expiredToken),
      DateTime.utc(2018, 5, 13, 19, 17, 2).toLocal(),
    );
    expect(JwtToken.getExpirationDate(token).isUtc, isFalse);
  });

  test('Expiration date of a token that does not expire', () {
    expect(
      () => JwtToken.getExpirationDate(tokenWith({'sub': '1234567890'})),
      throwsFormatException,
    );
  });

  test('Remaining time', () {
    final expiresAt = DateTime.utc(2120, 1, 13, 19, 4, 18);
    final expected = expiresAt.difference(DateTime.now());

    expect(
      JwtToken.getRemainingTime(token).inSeconds,
      closeTo(expected.inSeconds, 5),
    );
  });

  test('Remaining time of an expired token is negative', () {
    expect(JwtToken.getRemainingTime(expiredToken).isNegative, isTrue);
  });

  test('Remaining time of a token that does not expire', () {
    expect(
      () => JwtToken.getRemainingTime(tokenWith({'sub': '1234567890'})),
      throwsFormatException,
    );
  });

  test('Token time', () {
    final issuedAt = DateTime.utc(2018, 1, 18, 1, 30, 22);
    final expected = DateTime.now().difference(issuedAt);

    expect(
      JwtToken.getTokenTime(token).inSeconds,
      closeTo(expected.inSeconds, 5),
    );
  });

  test('Token time of a token without an issue time', () {
    expect(
      () => JwtToken.getTokenTime(tokenWith({'sub': '1234567890'})),
      throwsFormatException,
    );
  });
}
