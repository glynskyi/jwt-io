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

