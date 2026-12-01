## JWT_IO

[![pub](https://img.shields.io/pub/v/jwt_io)](https://pub.dev/packages/jwt_io)
[![build](https://github.com/glynskyi/jwt-io/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/glynskyi/jwt-io/actions/workflows/ci.yml)
[![coverage](https://coveralls.io/repos/github/glynskyi/jwt-io/badge.svg?branch=main)](https://coveralls.io/github/glynskyi/jwt-io?branch=main)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](https://opensource.org/licenses/MIT)

JSON Web Tokens are an open, industry standard RFC 7519 method for representing claims securely between two parties.

JWT_IO decodes a JWT and reads its header and its claims, such as who issued
it and when it expires, with proper Dart types. It has no dependencies and
runs everywhere Dart does, including the web.

> **JWT_IO does not verify signatures.** Anyone can craft a token that decodes
> without errors. Use the decoded claims to drive your UI or to decide when to
> refresh a token, and never to decide whether a token can be trusted.

## Getting started

```sh
dart pub add jwt_io
```

JWT_IO requires Dart 3.14 or later (Flutter 3.50 or later).

## Usage

#### Decode a token

```dart
import 'package:jwt_io/jwt_io.dart';

void main() {
  const token = 'Your JWT';
  final jwt = Jwt.parse(token);

  print(jwt.header); // {alg: HS256, typ: JWT}
  print(jwt.payload); // {sub: 1234567890, name: John Doe, iat: 1516239022}
  print(jwt.payload['name']); // John Doe
}
```

`Jwt.parse` throws a `FormatException` if the string is not a well-formed
JWT. When you would rather get `null`, for example because the string may be
an opaque access token, use `Jwt.tryParse`:

```dart
final jwt = Jwt.tryParse(token);
if (jwt == null) {
  // Not a JWT.
}
```

#### Read the registered claims

The token is decoded once, and the claims defined by RFC 7519 are available
with their Dart types:

| Claim | Property        | Type           |
| ----- | --------------- | -------------- |
| `iss` | `jwt.issuer`    | `String?`      |
| `sub` | `jwt.subject`   | `String?`      |
| `aud` | `jwt.audience`  | `List<String>` |
| `exp` | `jwt.expiresAt` | `DateTime?`    |
| `nbf` | `jwt.notBefore` | `DateTime?`    |
| `iat` | `jwt.issuedAt`  | `DateTime?`    |
| `jti` | `jwt.jwtId`     | `String?`      |

So are the common header parameters: `jwt.algorithm` (`alg`), `jwt.type`
(`typ`), `jwt.contentType` (`cty`) and `jwt.keyId` (`kid`).

Dates are in UTC. A claim that the token does not have is `null`, and so is a
claim that does not have the type the RFC gives it; `jwt.audience` is empty in
both cases. The one exception is a time that the issuer wrote as a string
holding a number, which is read as a date all the same. The untouched values
are always in `jwt.payload`.

#### Read your own claims

Any other claim can be read with its type as well. You get `null` when the
token does not have the claim, or when the claim has another type:

```dart
final jwt = Jwt.parse(token);

final email = jwt.claim<String>('email');
final isVerified = jwt.claim<bool>('email_verified') ?? false;
final level = jwt.claim<int>('level');

// A claim that holds a time the way `exp` does, as a DateTime in UTC.
final authenticatedAt = jwt.dateClaim('auth_time');

// A claim that holds a string or an array of strings, as a List<String>.
final roles = jwt.stringListClaim('roles');
```

#### Know if the token is expired

```dart
final jwt = Jwt.parse(token);

// true: if the token is already expired
// false: if the token is not expired, or if it never expires
print(jwt.isExpired());

// Allow for clocks that are not perfectly in sync.
print(jwt.isExpired(leeway: const Duration(seconds: 30)));

// true: if the token cannot be used yet, because of its `nbf` claim
print(jwt.isNotYetValid());
```

#### Know when to refresh the token

```dart
final jwt = Jwt.parse(token);

// true: if the token has expired, or expires within the next minute
if (jwt.expiresWithin(const Duration(minutes: 1))) {
  // Time to refresh the token.
}

// Time left until the token expires. Negative once it has expired,
// null if it never expires.
print(jwt.remainingTime());

// Time since the token was issued, null if it has no `iat` claim.
print(jwt.age()?.inDays);
```

Every time-based method takes an optional `now`, which makes the code that
uses it easy to test:

```dart
jwt.isExpired(now: DateTime.utc(2030));
```

#### Verify the signature with another library

JWT_IO exposes what a signature check needs, so that you can verify a token
with the cryptography library of your choice:

```dart
final jwt = Jwt.parse(token);

jwt.algorithm; // for example: HS256
jwt.signingInput; // the encoded header and payload, the data that is signed
jwt.signature; // the encoded signature
```

#### One-line helpers

`JwtToken` offers shortcuts for when you need a single thing from a token.
Each call decodes the token again:

```dart
const token = 'Your JWT';

final header = JwtToken.header(token); // Map<String, dynamic>
final payload = JwtToken.payload(token); // Map<String, dynamic>
final hasExpired = JwtToken.isExpired(token); // true for an invalid token too
final expirationDate = JwtToken.getExpirationDate(token); // in local time
final tokenTime = JwtToken.getTokenTime(token); // how old the token is
```

## Migrating from 1.x

The `JwtToken` helpers are still there and decode the same tokens, with these
differences:

- Invalid tokens are always reported with a `FormatException`. Version 1
  threw a `RangeError` or a `TypeError` for some of them.
- A token must have exactly three segments. Version 1 also decoded strings
  with two, four or more segments.
- `JwtToken.isExpired` returns `false` for a token without an `exp` claim,
  because such a token never expires, and for a token whose `exp` claim does
  not hold a time. Version 1 returned `true`.
- Expiration and issue times that are not whole seconds, or that are written
  as a string, are accepted. Version 1 reported such tokens as expired.
- `JwtToken.getExpirationDate` and `JwtToken.getTokenTime` throw a
  `FormatException` when the claim they need is missing or does not hold a
  time. Version 1 threw a `TypeError`.
- `JwtToken` can no longer be instantiated or extended.

## Development

The Flutter SDK version (and the Dart SDK bundled with it) is pinned in
`.fvmrc` and managed with [FVM](https://fvm.app):

```sh
fvm install                   # install the pinned Flutter SDK
fvm dart pub get              # resolve dependencies
fvm dart format .             # format
fvm dart analyze              # lint
fvm dart test                 # run the tests on the Dart VM
fvm dart test -p chrome       # run the tests in Chrome
```

The same checks run on every push and pull request in
[GitHub Actions](.github/workflows/ci.yml).
