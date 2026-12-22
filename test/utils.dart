import 'dart:convert';

import 'package:crypto/crypto.dart';

/// The secret of the HMAC example in RFC 7515, appendix A.1, as the `k` member
/// of a JWK.
const rfcSecret =
    'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow';

/// A public RSA key. Its private key was thrown away after it signed [rsaToken].
const rsaJwk = <String, dynamic>{
  'kty': 'RSA',
  'n': 'uRj3iMiWlrZoURdbyQwISEozCUgzjXTzg7d00VL1tRKZG4e6HBiimAacPn0LMQ7jN79hHpQRWRhO4xJbrg32wWCv-31ttzVkMnTgzY2jvesiMaRc1zW4kKtCEpmcQusddOFW6vorRxy8ecg7a0voLnP7k7n1q8ox6lOC7nMz21db4dGggzPV66FCWr_iLmgK8KQBbnYlYperPktxc6YmJ66stu1hpGZ84Tf3U8zn4Dt-3HgjI0SuKmcQ_tJPlmgMGtQjq0phRAF8Bt06j7ZLaKYuEd5i6_qmmSbcT_qVr8YfckPYNP_KEiZjpRaxG4rbiUSMLDZcbE51kq2WIragvQ',
  'e': 'AQAB',
  'kid': 'rsa-1',
  'alg': 'RS256',
  'use': 'sig',
};

/// A token that Node.js signed with the private key of [rsaJwk].
///
/// Like [ecToken], it was issued by `https://auth.example.com` for `orders` and
/// `billing`, and is valid from 2026-01-01 at 12:00 UTC until 2125.
const rsaToken =
    'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InJzYS0xIn0.eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJzdWIiOiJqYW5lIiwiYXVkIjpbIm9yZGVycyIsImJpbGxpbmciXSwiaWF0IjoxNzY3MjY4ODAwLCJuYmYiOjE3NjcyNjg4MDAsImV4cCI6NDg5MTQwNjQwMH0.Oij-L1e3vy4AfgzgRhly6W6e74PdTzp9y69bRxcgDQVAHmmw8BXagDr2Nlw1NMtfnKjuuHBCtr9VYw02eA1nngsBHvjtrYEq8iCZyP1Ppn98t7zikGo0mBmWLAiOGFXoNaPOIB8Ha3HMj7OFWDd-nvRjzp1c-Tnn5Ew5siWN2ZRn393lLfAZe04bDeCz-86imShIRaEC713sfJ5hg3AixpzBQXht9UTLChVEQW6Y6DQD88aQTkJoGtt76ZkzikkkYzHH00qPjoZwLzxRJ4AKeG58CjhG1ZjHF9qo1PG1wpgSYvjIAff_rO06kj3oaig7XVzYzDZuhnjOkaxkIWZrog';

/// A public key of the P-256 curve. Its private key was thrown away after it
/// signed [ecToken].
const ecJwk = <String, dynamic>{
  'kty': 'EC',
  'x': 'pF9jbHSCj4uIRp-kyjQceVntDIN4KXUP0xhYUWKdYo0',
  'y': 'G7l81GJeEMmzyiWJpsD__Lv_5Cmq1gs2S7SHzqVQtnU',
  'crv': 'P-256',
  'kid': 'ec-1',
  'alg': 'ES256',
  'use': 'sig',
};

/// A token that Node.js signed with the private key of [ecJwk].
///
/// The second half of its signature starts with a zero byte.
const ecToken =
    'eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImVjLTEifQ.eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJzdWIiOiJqYW5lIiwiYXVkIjpbIm9yZGVycyIsImJpbGxpbmciXSwiaWF0IjoxNzY3MjY4ODAwLCJuYmYiOjE3NjcyNjg4MDAsImV4cCI6NDg5MTQwNjQwMH0.PUqE__69_H_Pyv6h7dUcrVoX7cvg5yVRu1Q_gh1poXYAfY3goCysdAyTpaok0bpEJntR3j8IHmGMqDiRiqFvUg';

/// Encodes [bytes] as a segment of a token: base64url, without padding.
String segmentOfBytes(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// Encodes [text] as a segment of a token.
String segmentOfText(String text) => segmentOfBytes(utf8.encode(text));

/// Encodes [value] as JSON and then as a segment of a token.
String segment(Object? value) => segmentOfText(json.encode(value));

/// Builds a token that carries [payload].
String tokenWith(
  Map<String, Object?> payload, {
  Map<String, Object?> header = const {'alg': 'HS256', 'typ': 'JWT'},
  String signature = 'c2lnbmF0dXJl',
}) => '${segment(header)}.${segment(payload)}.$signature';

/// Builds a token that carries [payload] and is signed with HMAC SHA-256 and
/// [secret].
String signedTokenWith(
  Map<String, Object?> payload,
  List<int> secret, {
  Map<String, Object?> header = const {'alg': 'HS256', 'typ': 'JWT'},
}) {
  final signingInput = '${segment(header)}.${segment(payload)}';
  final signature = Hmac(sha256, secret).convert(utf8.encode(signingInput));

  return '$signingInput.${segmentOfBytes(signature.bytes)}';
}

/// Builds a token whose payload is the JSON document [json], used as it is.
String tokenWithJson(String json) =>
    '${segment(const {'alg': 'HS256'})}.${segmentOfText(json)}.c2lnbmF0dXJl';

/// The number of whole seconds between the epoch and [time].
int secondsSinceEpoch(DateTime time) =>
    time.millisecondsSinceEpoch ~/ Duration.millisecondsPerSecond;
