import 'dart:convert';

/// A decoded JSON Web Token (JWT), as defined by RFC 7519.
///
/// Create one with [Jwt.parse], or with [Jwt.tryParse] when the input may not
/// be a JWT at all. The token is decoded once, and every claim is then read
/// from the result:
///
/// ```dart
/// final jwt = Jwt.parse(token);
///
/// print(jwt.subject);
/// print(jwt.expiresAt);
/// print(jwt.isExpired());
/// ```
///
/// A [Jwt] only *decodes* a token. Its signature is **not verified**, so the
/// claims must not be trusted to make security decisions. To verify a token
/// with a cryptography library of your choice, use [signingInput] and
/// [signature].
///
/// Parsing checks the structure of the token and nothing else. A registered
/// claim that is present but does not have the type RFC 7519 gives it reads as
/// absent: for example, [issuer] is `null` when `iss` is not a string. The
/// untouched values are always available in [payload].
///
/// Claims that are not registered can be read with their type through
/// [claim], [dateClaim] and [stringListClaim].
final class Jwt._(
  /// The token in its compact serialization, exactly as it was parsed.
  final String token,

  /// The decoded JOSE header, which describes the token.
  ///
  /// The map itself cannot be modified. The lists and maps nested in it are
  /// not protected in the same way, and must be treated as read-only too.
  final Map<String, dynamic> header,

  /// The decoded payload, which holds all the claims of the token.
  ///
  /// The map itself cannot be modified. The lists and maps nested in it are
  /// not protected in the same way, and must be treated as read-only too.
  final Map<String, dynamic> payload,

  /// The third segment of the token, still base64url-encoded.
  ///
  /// Empty for an unsecured JWT. It is neither decoded nor verified.
  final String signature,
) {
  /// The `alg` header parameter: the algorithm used to sign the token, such
  /// as `HS256` or `RS256`.
  final String? algorithm = _as<String>(header['alg']);

  /// The `typ` header parameter: the media type of the token, usually `JWT`.
  final String? type = _as<String>(header['typ']);

  /// The `cty` header parameter: the media type of the payload.
  final String? contentType = _as<String>(header['cty']);

  /// The `kid` header parameter: a hint about which key signed the token.
  final String? keyId = _as<String>(header['kid']);

  /// The `iss` claim: who issued the token.
  final String? issuer = _as<String>(payload['iss']);

  /// The `sub` claim: who or what the token is about.
  final String? subject = _as<String>(payload['sub']);

  /// The `aud` claim: the recipients the token is intended for.
  ///
  /// The claim can be a single string or an array of strings; both are
  /// returned as a list. Empty when the claim is absent.
  final List<String> audience = _stringList(payload['aud']);

  /// The `exp` claim: the time on or after which the token must not be
  /// accepted, in UTC.
  ///
  /// `null` when the token does not expire.
  ///
  /// Like [notBefore] and [issuedAt], the claim is a number of seconds since
  /// the epoch, which may have a fractional part. Some issuers write that
  /// number as a string; this is accepted too.
  final DateTime? expiresAt = _numericDate(payload['exp']);

  /// The `nbf` claim: the time before which the token must not be accepted,
  /// in UTC.
  final DateTime? notBefore = _numericDate(payload['nbf']);

  /// The `iat` claim: the time at which the token was issued, in UTC.
  final DateTime? issuedAt = _numericDate(payload['iat']);

  /// The `jti` claim: a unique identifier for the token.
  final String? jwtId = _as<String>(payload['jti']);

  /// Parses [token], a JWT in its compact serialization:
  /// `header.payload.signature`.
  ///
  /// Throws a [FormatException] if [token] does not consist of three
  /// dot-separated segments, or if its header or payload is not a
  /// base64url-encoded JSON object. Segments are accepted with or without
  /// base64 padding.
  ///
  /// The signature is not verified.
  factory parse(String token) => switch (token.split('.')) {
    [final header, final payload, final signature] => Jwt._(
      token,
      _decodeJsonObject(header, 'header'),
      _decodeJsonObject(payload, 'payload'),
      signature,
    ),
    [_, _, _, _, _] => throw const FormatException(
      'The token has five segments, which makes it an encrypted token (JWE). '
      'Encrypted tokens cannot be decoded.',
    ),
    final segments => throw FormatException(
      'A JWT consists of three dot-separated segments, '
      'but the token has ${segments.length}.',
    ),
  };

  /// Parses [token] like [Jwt.parse], but returns `null` instead of throwing
  /// when [token] is not a well-formed JWT.
  static Jwt? tryParse(String token) {
    try {
      return Jwt.parse(token);
    } on FormatException {
      return null;
    }
  }

  /// The claim called [name], if the token has it and it is a [T].
  ///
  /// ```dart
  /// final email = jwt.claim<String>('email');
  /// final isVerified = jwt.claim<bool>('email_verified') ?? false;
  /// ```
  ///
  /// Returns `null` when the claim is absent or has another type. The types
  /// are those of decoded JSON: [String], [bool], [num], `List<dynamic>` and
  /// `Map<String, dynamic>`. For dates and for lists of strings, use
  /// [dateClaim] and [stringListClaim].
  ///
  /// A number can also be read as an [int] when it is whole, and as a
  /// [double] in every case, however the token spells it: both `3` and `3.0`
  /// can be read as either.
  T? claim<T extends Object>(String name) => switch (payload[name]) {
    // Whether a JSON number is decoded as an int or as a double depends on
    // how it is spelled and on the platform, so both are offered as either.
    final double value when T == int =>
      _isWholeNumber(value) ? value.toInt() as T : null,
    final int value when T == double => value.toDouble() as T,
    final T value => value,
    _ => null,
  };

  /// The claim called [name] as a date in UTC, for claims that hold a time
  /// the way `exp` does, such as `auth_time` or `updated_at`.
  ///
  /// Returns `null` when the claim is absent or does not hold a time.
  DateTime? dateClaim(String name) => _numericDate(payload[name]);

  /// The claim called [name] as a list of strings, for claims such as
  /// `roles`, `groups` or `amr`.
  ///
  /// Like [audience], a claim that is a single string is returned as a list
  /// of one. The list is empty when the claim is absent or holds no strings.
  List<String> stringListClaim(String name) => _stringList(payload[name]);

  /// The part of the [token] that its [signature] is computed over: the
  /// encoded header and payload, joined by a dot.
  String get signingInput => token.substring(0, token.lastIndexOf('.'));

  /// Whether the token has expired: [now] is on or after [expiresAt].
  ///
  /// A token without an expiration time never expires, so this is `false`
  /// when [expiresAt] is `null`.
  ///
  /// [now] defaults to the current time. Pass a [leeway] to keep accepting
  /// the token for a little longer, to make up for clocks that are not
  /// perfectly in sync.
  bool isExpired({DateTime? now, Duration leeway = .zero}) =>
      switch (expiresAt) {
        final expiresAt? =>
          (now ?? DateTime.now()).difference(expiresAt) >= leeway,
        null => false,
      };

  /// Whether the token cannot be used yet: [now] is before [notBefore].
  ///
  /// This is `false` when [notBefore] is `null`.
  ///
  /// [now] defaults to the current time. Pass a [leeway] to start accepting
  /// the token a little earlier, to make up for clocks that are not perfectly
  /// in sync.
  bool isNotYetValid({DateTime? now, Duration leeway = .zero}) =>
      switch (notBefore) {
        final notBefore? =>
          notBefore.difference(now ?? DateTime.now()) > leeway,
        null => false,
      };

  /// Whether the token has expired or expires within [duration] of [now],
  /// which defaults to the current time.
  ///
  /// Use it to refresh a token shortly before it stops working:
  ///
  /// ```dart
  /// if (jwt.expiresWithin(const Duration(minutes: 1))) {
  ///   // Refresh the token.
  /// }
  /// ```
  ///
  /// This is `false` when [expiresAt] is `null`.
  bool expiresWithin(Duration duration, {DateTime? now}) => switch (expiresAt) {
    final expiresAt? => expiresAt.difference(now ?? DateTime.now()) <= duration,
    null => false,
  };

  /// How long the token has left until it expires, measured from [now], which
  /// defaults to the current time.
  ///
  /// The duration is negative once the token has expired, and `null` when
  /// [expiresAt] is `null`.
  Duration? remainingTime({DateTime? now}) =>
      expiresAt?.difference(now ?? DateTime.now());

  /// How long ago the token was issued, measured from [now], which defaults
  /// to the current time.
  ///
  /// `null` when [issuedAt] is `null`.
  Duration? age({DateTime? now}) => switch (issuedAt) {
    final issuedAt? => (now ?? DateTime.now()).difference(issuedAt),
    null => null,
  };

  @override
  bool operator ==(Object other) => other is Jwt && other.token == token;

  @override
  int get hashCode => token.hashCode;

  /// A description of the token for debugging, without its [signature], so
  /// that it cannot be used to authenticate if it ends up in a log.
  @override
  String toString() => 'Jwt(header: $header, payload: $payload)';
}

/// How far from the epoch, in seconds, a [DateTime] can be. Infinite numbers
/// and numbers that are not a number fall outside this range as well.
const _maxSecondsSinceEpoch = 8_640_000_000_000;

/// Returns [value] if it is a [T], and `null` otherwise.
T? _as<T extends Object>(Object? value) => value is T ? value : null;

/// Reads a claim that is either one string or an array of strings, the way
/// `aud` is.
List<String> _stringList(Object? value) => switch (value) {
  final String string => List.unmodifiable([string]),
  final List<dynamic> list => List.unmodifiable(list.whereType<String>()),
  _ => const [],
};

/// Reads a `NumericDate`: a JSON number of seconds since the epoch, which may
/// have a fractional part.
///
/// A string that holds such a number is read as well, because some issuers
/// emit one and the JWT decoders of other platforms accept it.
DateTime? _numericDate(Object? value) => switch (value) {
  final String text => _numericDate(double.tryParse(text)),
  final num seconds
      when seconds >= -_maxSecondsSinceEpoch &&
          seconds <= _maxSecondsSinceEpoch =>
    DateTime.fromMicrosecondsSinceEpoch(
      (seconds * Duration.microsecondsPerSecond).round(),
      isUtc: true,
    ),
  _ => null,
};

/// Whether [value] is a whole number that an [int] holds exactly on every
/// platform.
bool _isWholeNumber(double value) =>
    value == value.truncateToDouble() && value.abs() <= _maxSafeInteger;

/// The largest integer that the web, where numbers are doubles, holds exactly.
const _maxSafeInteger = 9_007_199_254_740_991;

/// Decodes [segment], the base64url-encoded JSON object that makes up the
/// [part] of a token, into a map that cannot be modified.
Map<String, dynamic> _decodeJsonObject(String segment, String part) {
  try {
    final bytes = base64Url.decode(base64Url.normalize(segment));
    if (json.decode(utf8.decode(bytes))
        case final Map<String, dynamic> object) {
      // Copying the object also makes the web, which converts decoded JSON
      // lazily, convert its values here rather than when they are first read.
      return Map.unmodifiable(object);
    }
  } on FormatException {
    // The message says nothing about what could not be decoded, so that the
    // content of a token does not leak into logs through an error. On the
    // web, the message of the caught exception quotes the JSON.
    throw FormatException(
      'The $part of the JWT is not base64url-encoded JSON.',
    );
    // JSON that is nested deeply enough exhausts the stack on the web. A
    // token is untrusted input, so that is reported like any other token
    // that cannot be decoded.
    // ignore: avoid_catching_errors
  } on StackOverflowError {
    throw FormatException('The $part of the JWT is nested too deeply.');
  }

  throw FormatException('The $part of the JWT is not a JSON object.');
}
