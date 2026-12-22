/// Decodes JSON Web Tokens (RFC 7519), reads their header and claims, and
/// verifies their signature.
///
/// Start with `Jwt.parse`, which decodes a token **without** verifying it, and
/// call `Jwt.verify` before you trust what the token says.
library;

export 'src/jwt.dart';
export 'src/jwt_exception.dart';
export 'src/jwt_key.dart' show JwtKey, JwtKeySet;
export 'src/jwt_token.dart';
