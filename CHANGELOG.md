## 2.2.0

### Added

- `Jwt.verify()`, which verifies the signature of a token and checks its claims
  in one call: the issuer, the audience, the expiration time and the "not
  before" time, with an optional `leeway`.
- `JwtKey`, the key that a token is verified with. `JwtKey.fromJwk` reads a
  public key for `RS256` or `ES256`, and `JwtKey.hs256` takes the shared secret
  of `HS256`.
- `JwtKeySet`, the public keys that an issuer publishes as a JWK Set (JWKS), and
  `JwtKeySet.keyFor()`, which finds the key of a token.
- `Jwt.validateClaims()`, which checks the claims without the signature, and
  `Jwt.isSignedBy()`, which checks the signature without the claims.
- `JwtException`, the reason why a token is not accepted, with one subclass for
  each reason: `JwtSignatureException`, `JwtClaimException`,
  `JwtNotYetValidException` and `JwtExpiredException`.

### Fixed

- On the web, a token with a claim or a header parameter called
  `hasOwnProperty` could not be parsed, and caused an error that is not a
  `FormatException`.
- A token whose JSON is nested more than 64 levels deep is now rejected with a
  `FormatException` on every platform. Before, such a token could be parsed, and
  `Jwt.toString()` could then run out of stack.

### Other

- The package now has two dependencies: `package:crypto` and `package:ktx`.
- The signature checks are tested with the test vectors of
  [Project Wycheproof](https://github.com/C2SP/wycheproof), which contain known
  attacks.
- The tests also run in WebAssembly in GitHub Actions.

## 2.1.1

- Added a logo, which pub.dev shows in its search results.

## 2.1.0

### Added

- `Jwt.fromAuthorizationHeader` and `Jwt.tryFromAuthorizationHeader`, which
  read the token of an HTTP `Authorization` header: `Bearer <token>`.
- `Jwt.scopes`, the scopes of an OAuth 2.0 access token as a list, read from
  the `scope` claim or from the `scp` claim, and `Jwt.hasScope()`.
- `Jwt.signatureBytes` and `Jwt.signingInputBytes`, the two values that a
  signature check needs, as bytes. The README shows how to verify a token
  that is signed with HMAC SHA-256 with `package:crypto`.
- `JwtToken.decode`, another name for `JwtToken.payload`, `JwtToken.tryDecode`,
  which returns `null` for an invalid token, and `JwtToken.getRemainingTime`.

### Other

- The description, the topics and the README say more precisely what the
  package is: a JWT decoder and parser.
- The pub points of the package are checked every week in GitHub Actions.

## 2.0.0

### Added

- `Jwt`, a decoded token that is parsed once with `Jwt.parse` or
  `Jwt.tryParse` and gives access to:
  - the `header`, the `payload`, the encoded `signature` and the
    `signingInput`;
  - the registered claims with their Dart types: `issuer`, `subject`,
    `audience`, `expiresAt`, `notBefore`, `issuedAt` and `jwtId`. Dates are in
    UTC;
  - the header parameters `algorithm`, `type`, `contentType` and `keyId`;
  - any other claim with its type, through `claim<T>()`, `dateClaim()` and
    `stringListClaim()`;
  - `isExpired()` and `isNotYetValid()`, with an optional `leeway`,
    `expiresWithin()` to refresh a token ahead of time, and `remainingTime()`
    and `age()`. They all take an optional `now`.

### Fixed

- Expiration and issue times that are not whole seconds, which RFC 7519
  allows, are accepted. Tokens with such an `exp` claim were reported as
  expired.
- Expiration and issue times that an issuer wrote as a string holding a
  number are accepted, as they are by the JWT decoders of other platforms.
- The package behaves the same on the Dart VM and on the web.

### Breaking changes

- Requires Dart 3.14 or later (Flutter 3.50 or later).
- Invalid tokens are always reported with a `FormatException`. A `RangeError`
  or a `TypeError` was thrown for some of them.
- A token must have exactly three segments. Strings with two, four or more
  segments were decoded too.
- `JwtToken.isExpired` returns `false` for a token without an `exp` claim,
  because such a token never expires, and for a token whose `exp` claim does
  not hold a time. It returned `true`.
- `JwtToken.getExpirationDate` and `JwtToken.getTokenTime` throw a
  `FormatException` when the claim they need is missing or does not hold a
  time, instead of a `TypeError`.
- `JwtToken` is now an `abstract final class`, so it can no longer be
  instantiated, extended or implemented.

### Other

- The README and the example no longer claim that the package verifies or
  generates tokens: it decodes them and does not verify their signature.
- Migrated to modern Dart syntax, and from `package:pedantic` to
  `package:lint`.
- Replaced Travis CI with a GitHub Actions workflow that checks formatting,
  runs the analyzer and runs the tests on the Dart VM and in Chrome.
- The Flutter and Dart SDK used for development is pinned with FVM.

## 1.1.6

