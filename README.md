<img src="https://raw.githubusercontent.com/glynskyi/jwt-io/main/doc/logo.svg" alt="The JWT_IO logo" width="96" height="96">

## JWT_IO

[![pub](https://img.shields.io/pub/v/jwt_io)](https://pub.dev/packages/jwt_io)
[![build](https://github.com/glynskyi/jwt-io/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/glynskyi/jwt-io/actions/workflows/ci.yml)
[![coverage](https://coveralls.io/repos/github/glynskyi/jwt-io/badge.svg?branch=main)](https://coveralls.io/github/glynskyi/jwt-io?branch=main)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](https://opensource.org/licenses/MIT)

A JWT decoder and parser for Dart and Flutter. JWT_IO decodes a JSON Web Token
(JWT, RFC 7519), such as the access token or the ID token that an OAuth 2.0 or
OpenID Connect (OIDC) sign-in gives your app, and reads its header, its
payload and its claims with proper Dart types: who issued the token, which
scopes it grants, when it expires. It also verifies the signature of a token
with the public key of its issuer.

- **Typed claims.** `jwt.expiresAt` is a `DateTime?` and `jwt.audience` is a
  `List<String>`. Your own claims are read with their type too.
- **Expiration handled for you.** Know if a token is expired, allow a leeway
  for clock skew, and refresh the token before its expiry.
- **Verified in one call.** `jwt.verify` checks an `RS256`, `ES256` or `HS256`
  signature, the issuer, the audience and the expiration time. It reads the
  keys that issuers publish as a JWK Set (JWKS).
- **Ready for HTTP.** Parse the `Bearer` token of an `Authorization` header
  and read its OAuth scopes.
- **Predictable.** A string that is not a JWT is always a `FormatException`,
  and the package behaves the same on the Dart VM, on the web and in
  WebAssembly (Wasm).
- **Pure Dart.** There is no native code, and there are only two small
  dependencies: [`crypto`](https://pub.dev/packages/crypto) for SHA-256 and
  [`ktx`](https://pub.dev/packages/ktx) for collections.

> **Decoding is not verifying.** Anyone can craft a token that decodes without
> errors. Use the decoded claims to drive your UI or to decide when to refresh
> a token. To decide whether a token can be trusted,
> [verify it](#verify-a-token) first.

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

#### Verify a token

A server must verify a token before it trusts what the token says. The issuer
publishes the public keys for that as a JWK Set, at an address that often ends
with `jwks.json`. Download the keys, keep them, and find the one that the token
is signed with:

```dart
final keys = JwtKeySet.parse(response.body);

final jwt = Jwt.parse(token);
final key = keys.keyFor(jwt);
if (key == null) {
  // Reject the token. The issuer may have new keys, so download them again,
  // but not for every such token.
  return;
}

jwt.verify(
  key,
  issuer: 'https://auth.example.com',
  audience: 'orders',
  leeway: const Duration(seconds: 30),
);
// The issuer signed this token for you, and it has not expired.
```

Always pass the issuer that you expect, and the audience that stands for you.
A token with an `aud` claim is not accepted without an audience, because it may
be meant for someone else. Some issuers leave `aud` out of their access tokens:
then leave the audience out too, and check the claim that they use instead,
such as `client_id`.

`verify` throws a `JwtException` when it does not accept the token, with one
subclass for each reason:

| Exception                 | Reason                                                |
| ------------------------- | ----------------------------------------------------- |
| `JwtSignatureException`   | The token is not signed with the key                  |
| `JwtClaimException`       | A claim is wrong; its `claim` is `iss`, for example   |
| `JwtNotYetValidException` | The token cannot be used yet                          |
| `JwtExpiredException`     | The token has expired, and nothing else is wrong      |

The key decides which algorithm a token must use, so a forged token has no say
in it:

| Algorithm | Key                                                            |
| --------- | -------------------------------------------------------------- |
| `RS256`   | `JwtKey.fromJwk`, with an RSA key of at least 2048 bits        |
| `ES256`   | `JwtKey.fromJwk`, with an EC key of the P-256 curve            |
| `HS256`   | `JwtKey.hs256`, with a shared secret of at least 32 bytes      |

```dart
final key = JwtKey.hs256(utf8.encode(secret));
```

Keep such a secret on your server. Everyone who installs an app that contains
it can read it, and sign tokens with it.

For any other algorithm, check that `jwt.algorithm` is the one you expect and
that `jwt.header` has no `crit` parameter. Then give `jwt.signingInputBytes`
(the data that is signed) and `jwt.signatureBytes` (the decoded signature) to a
library that implements the algorithm.

#### Validate the claims without a key

An app usually has no key, and gets its tokens straight from its own server.
`jwt.validateClaims` checks the same claims as `verify`, and throws the same
exceptions, but does not look at the signature:

```dart
jwt.validateClaims(issuer: 'https://auth.example.com', audience: 'my-app');
```

To check the signature and nothing else, use `jwt.isSignedBy(key)`.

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

#### Read the scopes

The scopes of an OAuth 2.0 access token are a list, whether the issuer wrote
them as one string or as an array, in the `scope` claim or in the `scp` claim:

```dart
final jwt = Jwt.parse(token);

print(jwt.scopes); // [openid, profile, orders:read]

if (jwt.hasScope('orders:read')) {
  // Show the orders.
}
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

Refresh a token shortly before it stops working, so that the session of the
user is not interrupted:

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

#### Read the token of an Authorization header

On a server, or in an HTTP interceptor, the token is the value of the
`Authorization` header. `Jwt.fromAuthorizationHeader` takes that value as it
is:

```dart
final jwt = Jwt.fromAuthorizationHeader('Bearer eyJhbGciOiJIUzI1NiJ9...');
```

It throws a `FormatException` if the value is not `Bearer` followed by a JWT.
`Jwt.tryFromAuthorizationHeader` returns `null` instead.

#### One-line helpers

`JwtToken` offers shortcuts for when you need a single thing from a token.
Each call decodes the token again:

```dart
const token = 'Your JWT';

final header = JwtToken.header(token); // Map<String, dynamic>
final payload = JwtToken.payload(token); // or JwtToken.decode(token)
final payloadOrNull = JwtToken.tryDecode(token); // null for an invalid token
final hasExpired = JwtToken.isExpired(token); // true for an invalid token too
final expirationDate = JwtToken.getExpirationDate(token); // in local time
final remainingTime = JwtToken.getRemainingTime(token); // negative once expired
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
fvm install                           # install the pinned Flutter SDK
fvm dart pub get                      # resolve dependencies
fvm dart format .                     # format
fvm dart analyze                      # lint
fvm dart test                         # run the tests on the Dart VM
fvm dart test -p chrome               # run the tests in Chrome
fvm dart test -p chrome -c dart2wasm  # and there compiled to WebAssembly
```

The same checks run on every push and pull request in
[GitHub Actions](.github/workflows/ci.yml).

---

If JWT_IO saves you time, a like on
[pub.dev](https://pub.dev/packages/jwt_io) helps other developers find it.
