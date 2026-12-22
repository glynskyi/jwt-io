import 'dart:io';

import 'package:jwt_io/jwt_io.dart';

void main() {
  const token =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6Ikd1c3Rhdm8iLCJpYXQiOjE1MTYyMzkwMjIsImV4cCI6NDczNDYxNTg1OH0.hh-TTBPS8z-UxdmfXWn7AwW2y_Lq3aPnlIQdqV2KEC4';

  // Jwt.parse() decodes the token once. It throws a FormatException if the
  // string is not a JWT; Jwt.tryParse() returns null instead.
  final jwt = Jwt.parse(token);

  // The header describes the token: its type and its signing algorithm.
  stdout.writeln(jwt.header); // {alg: HS256, typ: JWT}
  stdout.writeln(jwt.algorithm); // HS256

  // The payload carries the claims.
  stdout.writeln(jwt.payload['name']); // Gustavo

  // The registered claims are available with their Dart types.
  stdout.writeln(jwt.subject); // 1234567890
  stdout.writeln(jwt.issuedAt); // 2018-01-18 01:30:22.000Z
  stdout.writeln(jwt.expiresAt); // 2120-01-13 19:04:18.000Z

  // isExpired() tells you whether the token is past its expiration time.
  // Useful when you handle sessions and need the user to authenticate again
  // once their token has expired.
  if (jwt.isExpired()) {
    stdout.writeln('The token has expired, the user should authenticate.');
  }

  // expiresWithin() tells you whether it is time to refresh the token.
  if (jwt.expiresWithin(const Duration(minutes: 5))) {
    stdout.writeln('The token is about to expire, time to refresh it.');
  }

  // remainingTime() tells you how much time the token has left, and age()
  // how long ago it was issued.
  stdout.writeln(jwt.remainingTime()?.inDays);
  stdout.writeln(jwt.age()?.inDays);

  // Any other claim can be read with its type too.
  stdout.writeln(jwt.claim<String>('name')); // Gustavo

  // A token can be read straight from the value of an Authorization header,
  // and the scopes that an OAuth 2.0 access token grants are a list.
  const authorization =
      'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwic2NvcGUiOiJvcGVuaWQgcHJvZmlsZSBvcmRlcnM6cmVhZCJ9.hKjXiwMzje_hKuJ0SNpVYsm4qSU6zlVk5mXHBczRy_k';
  final accessToken = Jwt.fromAuthorizationHeader(authorization);

  stdout.writeln(accessToken.scopes); // [openid, profile, orders:read]
  stdout.writeln(accessToken.hasScope('orders:read')); // true

  // The signature is not verified, but what a signature check needs is there
  // as bytes. The README shows how to verify a token with package:crypto.
  stdout.writeln(accessToken.signingInputBytes.length); // 113
  stdout.writeln(accessToken.signatureBytes.length); // 32

  // JwtToken offers one-line shortcuts for when you need a single thing.
  stdout.writeln(JwtToken.payload(token)['name']); // Gustavo
  stdout.writeln(JwtToken.isExpired(token)); // false
}
