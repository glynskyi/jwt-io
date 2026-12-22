import 'dart:convert';

import 'package:jwt_io/jwt_io.dart';
import 'package:jwt_io/src/jwt_key.dart';
import 'package:jwt_io/src/signature.dart';
import 'package:ktx/collections.dart';
import 'package:test/test.dart';

import 'vectors.dart';

/// The web needs several seconds for all the signatures.
const _timeout = Timeout(Duration(minutes: 2));

void main() {
  test('every ES256 signature is judged correctly', () {
    final mistakes = _groups(es256Signatures).expand((group) {
      final isSignature = es256Check(
        x: toBigInt(_bytes(group['x'])),
        y: toBigInt(_bytes(group['y'])),
      );

      return _tests(group).mapNotNull((test) {
        final [number, comment, data, signature, isValid] = test;
        final isAccepted = isSignature(_bytes(data), _bytes(signature));

        return isAccepted == isValid ? null : '$number: $comment';
      });
    });

    expect(mistakes.toList(), isEmpty);
  }, timeout: _timeout);

  test('every token is judged correctly', () {
    final mistakes = _groups(tokens).expand((group) {
      final jwk = group['key'] as Map<String, dynamic>;

      return _tests(group).mapNotNull((test) {
        final [number, _, token, isValid] = test;

        return _isAccepted(token as String, jwk) == isValid ? null : number;
      });
    });

    // The file is wrong about these four. Tests 367 and 370 are meant to be
    // invalid, but hold the same token as test 357, which is valid. Tests 372
    // and 373 are meant to be valid, but a segment of their token has a "?" in
    // it, which is not a character of base64url.
    expect(mistakes.toList(), [367, 370, 372, 373]);
  }, timeout: _timeout);
}

/// Whether the package accepts [token] when it is verified with [jwk].
///
/// The payloads of these tokens are not JSON, so `Jwt.parse` rejects them all.
/// This does what `Jwt.parse` and `Jwt.isSignedBy` do, except for that.
bool _isAccepted(String token, Map<String, dynamic> jwk) {
  if (token.split('.') case [final header, final payload, final signature]) {
    try {
      final emptyObject = base64Url.encode(utf8.encode('{}'));
      final jwt = Jwt.parse('$header.$emptyObject.$signature');
      _bytes(payload);

      return JwtKey.fromJwk(jwk).findProblem(
            header: jwt.header,
            signingInput: '$header.$payload',
            signature: signature,
          ) ==
          null;
    } on FormatException {
      return false;
    }
  }

  return false;
}

Iterable<Map<String, dynamic>> _groups(String vectors) => const LineSplitter()
    .convert(vectors)
    .map((line) => json.decode(line) as Map<String, dynamic>);

Iterable<List<dynamic>> _tests(Map<String, dynamic> group) =>
    (group['tests'] as List<dynamic>).cast();

List<int> _bytes(Object? value) =>
    base64Url.decode(base64Url.normalize(value! as String));
