import 'package:jwt_io/src/jwt.dart';

/// One-line helpers that decode a token and read a single thing from it.
///
/// In its compact form, JSON Web Tokens consist of three parts separated
/// by dots (.), which are:
///   * Header
///   * Payload
///   * Signature
/// Therefore, a JWT typically looks like the following: xxxxx.yyyyy.zzzzz
///
/// Every helper decodes the token again. To read several things from the same
/// token, or to read its claims with their proper types, parse it once with
/// [Jwt.parse] instead.
///
/// The signature of the token is **not verified**. To verify it, use
/// [Jwt.verify].
//
// `JwtToken.payload(...)` and friends are the package's long-standing API, so
// the helpers stay grouped in a class rather than becoming top-level
// functions. The class is a pure namespace (`abstract final`), so it has no
// constructor to declare either.
// ignore: avoid_classes_with_only_static_members, use_primary_constructors
abstract final class JwtToken {
  /// The header typically consists of two parts: the type of the token,
  /// which is JWT, and the signing algorithm being used,
  /// such as HMAC SHA256 or RSA.
  ///
  /// Throws a [FormatException] if [token] is not a well-formed JWT.
  static Map<String, dynamic> header(String token) =>
      Map.of(Jwt.parse(token).header);

  /// The second part of the token is the payload, which contains the claims.
  /// Claims are statements about an entity and additional data.
  /// There are three types of claims: registered, public, and private claims.
  ///
  /// Throws a [FormatException] if [token] is not a well-formed JWT.
  static Map<String, dynamic> payload(String token) =>
      Map.of(Jwt.parse(token).payload);

  /// Decodes [token] and returns its payload. This is another name for
  /// [payload].
  ///
  /// Throws a [FormatException] if [token] is not a well-formed JWT. See
  /// [tryDecode] for a variant that returns `null` instead.
  static Map<String, dynamic> decode(String token) => payload(token);

  /// Decodes [token] and returns its payload, or `null` if [token] is not a
  /// well-formed JWT.
  static Map<String, dynamic>? tryDecode(String token) =>
      switch (Jwt.tryParse(token)) {
        final jwt? => Map.of(jwt.payload),
        null => null,
      };

  /// Checks when the JWT must not be accepted for processing.
  ///
  /// Returns `true` if the expiration time of [token] has passed, and also if
  /// [token] is not a well-formed JWT. A token without an `exp` claim does
  /// not expire, so the result is `false` for it, as it is for a token whose
  /// `exp` claim does not hold a time.
  static bool isExpired(String token) =>
      Jwt.tryParse(token)?.isExpired() ?? true;

  /// Identifies the expiration time on or after which the JWT must not be
  /// accepted for processing, in the local time zone.
  ///
  /// Throws a [FormatException] if [token] is not a well-formed JWT, or if
  /// it has no `exp` claim that holds a time. See [Jwt.expiresAt] for a
  /// variant that returns `null` when the token does not expire.
  static DateTime getExpirationDate(String token) =>
      switch (Jwt.parse(token).expiresAt) {
        final expiresAt? => expiresAt.toLocal(),
        null => throw const FormatException(
          'The JWT has no "exp" claim that holds a time.',
        ),
      };

  /// Identifies how long the JWT has left until its expiration time. The
  /// duration is negative once that time has passed.
  ///
  /// Throws a [FormatException] if [token] is not a well-formed JWT, or if
  /// it has no `exp` claim that holds a time. See [Jwt.remainingTime] for a
  /// variant that returns `null` when the token does not expire.
  static Duration getRemainingTime(String token) =>
      switch (Jwt.parse(token).remainingTime()) {
        final remainingTime? => remainingTime,
        null => throw const FormatException(
          'The JWT has no "exp" claim that holds a time.',
        ),
      };

  /// Identifies how long ago the JWT was issued.
  ///
  /// Throws a [FormatException] if [token] is not a well-formed JWT, or if
  /// it has no `iat` claim that holds a time. See [Jwt.age] for a variant
  /// that returns `null` instead.
  static Duration getTokenTime(String token) =>
      switch (Jwt.parse(token).age()) {
        final age? => age,
        null => throw const FormatException(
          'The JWT has no "iat" claim that holds a time.',
        ),
      };
}
