import 'package:jwt_io/src/jwt.dart';

/// Why [Jwt.verify] or [Jwt.validateClaims] does not accept a token.
///
/// There is one subclass for each reason, and later versions may add others:
///
/// ```dart
/// try {
///   jwt.verify(key, issuer: 'https://auth.example.com', audience: 'orders');
/// } on JwtExpiredException {
///   // Nothing else is wrong with the token: ask for a new one.
/// } on JwtException catch (exception) {
///   // Do not trust the token.
///   print(exception.message);
/// }
/// ```
///
/// A string that is not a JWT at all is reported by [Jwt.parse], with a
/// [FormatException].
abstract final class const JwtException(
  /// What is wrong with the token.
  ///
  /// The message does not quote the token or its content, so it can be written
  /// to a log.
  final String message,
) implements Exception {
  @override
  String toString() => 'JwtException: $message';
}

/// The token is not signed with the key that it was verified with.
///
/// The token may have been forged or changed, or it is signed with another
/// key or another algorithm. A token whose header has a `crit` parameter is
/// reported like this too, see [Jwt.isSignedBy].
final class const JwtSignatureException(super.message) extends JwtException;

/// The token has expired: the current time is on or after [expiresAt].
final class const JwtExpiredException(
  /// The time that the `exp` claim holds, in UTC.
  final DateTime expiresAt,
) extends JwtException {
  this : super('The token has expired.');
}

/// The token cannot be used yet: the current time is before [notBefore].
final class const JwtNotYetValidException(
  /// The time that the `nbf` claim holds, in UTC.
  final DateTime notBefore,
) extends JwtException {
  this : super('The token cannot be used yet.');
}

/// A claim of the token is missing, or does not hold what it should.
final class const JwtClaimException(
  /// The name of the claim, such as `iss` or `aud`.
  final String claim,
  super.message,
) extends JwtException;
