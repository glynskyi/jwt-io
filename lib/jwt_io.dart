/// Decodes JSON Web Tokens (RFC 7519) and reads their header and claims.
///
/// The package only decodes tokens: it does **not** verify their signature.
library;

export 'src/jwt.dart';
export 'src/jwt_token.dart';
