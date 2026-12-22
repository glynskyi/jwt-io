# Security policy

## Supported versions

Security fixes are released for the latest version on
[pub.dev](https://pub.dev/packages/jwt_io).

## Reporting a vulnerability

Please do not open a public issue. Use
[Report a vulnerability](https://github.com/glynskyi/jwt-io/security/advisories/new)
instead, which only the maintainer can read.

Include the version of the package, the platform (Dart VM, web or Wasm) and a
token that reproduces the problem. **Never send a real token**: anyone who
reads it can use it until it expires. Make one up for the report.

## What is not a vulnerability

`Jwt.parse` decodes a token and does not verify it, which is documented. That a
forged token decodes without errors is therefore expected.

A token that `Jwt.verify` or `Jwt.isSignedBy` accepts although it should not is a
vulnerability: please report it.
