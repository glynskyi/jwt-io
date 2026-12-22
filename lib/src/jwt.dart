import 'dart:convert';
import 'dart:typed_data';

import 'package:jwt_io/src/json_object.dart';
import 'package:jwt_io/src/jwt_exception.dart';
import 'package:jwt_io/src/jwt_key.dart';
import 'package:ktx/collections.dart';

/// A decoded JSON Web Token (JWT), as defined by RFC 7519.
///
/// Create one with [Jwt.parse], or with [Jwt.tryParse] when the input may not
/// be a JWT at all. To read the token of an HTTP request, use
/// [Jwt.fromAuthorizationHeader]. The token is decoded once, and every claim
/// is then read from the result:
///
/// ```dart
/// final jwt = Jwt.parse(token);
///
/// print(jwt.subject);
/// print(jwt.expiresAt);
/// print(jwt.isExpired());
/// ```
///
/// Parsing only *decodes* the token. Its signature is **not verified**, so the
/// claims must not be trusted to make security decisions until [verify]
/// accepts the token. For an algorithm that [JwtKey] does not support, check
/// that [algorithm] is the one that you expect, and give [signingInputBytes]
/// and [signatureBytes] to a library that supports it.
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
  /// Empty for an unsecured JWT. It is neither decoded nor verified; see
  /// [signatureBytes] for its decoded form.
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
  ///
  /// Use it to recognize a token, such as one that was revoked. Comparing the
  /// [token] itself is not enough, because anyone who has an `ES256` token can
  /// change its signature into another one that is valid too.
  final String? jwtId = _as<String>(payload['jti']);

  /// The `scope` claim: the scopes that an OAuth 2.0 access token grants.
  ///
  /// The claim is one string in which spaces separate the scopes. Some
  /// issuers write an array of strings instead; both are returned as a list.
  /// When the token has no `scope` claim, the `scp` claim that other issuers
  /// use for the same purpose is read in its place. Empty when the token has
  /// neither.
  ///
  /// See [hasScope] to look for one scope.
  final List<String> scopes = _scopes(payload['scope'] ?? payload['scp']);

  /// Parses [token], a JWT in its compact serialization:
  /// `header.payload.signature`.
  ///
  /// Throws a [FormatException] if [token] does not consist of three
  /// dot-separated segments, or if its header or payload is not a
  /// base64url-encoded JSON object. Segments are accepted with or without
  /// base64 padding.
  ///
  /// The signature is not verified, see [verify].
  factory parse(String token) => switch (token.split('.')) {
    [final header, final payload, final signature] => Jwt._(
      token,
      _decodeSegment(header, 'header'),
      _decodeSegment(payload, 'payload'),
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

  /// Parses the JWT that [value] carries, where [value] is the value of an
  /// HTTP `Authorization` header: `Bearer header.payload.signature`.
  ///
  /// ```dart
  /// final jwt = Jwt.fromAuthorizationHeader('Bearer eyJhbGciOiJIUzI1NiJ9...');
  /// ```
  ///
  /// The name of the scheme is matched whatever its letter case, and the
  /// whitespace around [value] is ignored. The [token] of the result is the
  /// JWT alone, without the scheme.
  ///
  /// Throws a [FormatException] if [value] is not `Bearer` followed by a
  /// token, or if that token is not a well-formed JWT, as [Jwt.parse] does.
  ///
  /// The signature is not verified, see [verify].
  factory fromAuthorizationHeader(String value) =>
      switch (_bearerCredentials.firstMatch(value)) {
        final credentials? => Jwt.parse(credentials.group(1)!),
        null => throw const FormatException(
          'The Authorization header is not "Bearer" followed by a token.',
        ),
      };

  /// Parses [value] like [Jwt.fromAuthorizationHeader], but returns `null`
  /// instead of throwing when [value] does not carry a well-formed JWT.
  static Jwt? tryFromAuthorizationHeader(String value) {
    try {
      return Jwt.fromAuthorizationHeader(value);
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
  /// can be read as either. The web cannot hold whole numbers beyond 2^53
  /// exactly, so there they are rounded in [payload], and not read as an [int].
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

  /// Whether the token grants [scope]: [scopes] contains it.
  ///
  /// ```dart
  /// if (jwt.hasScope('orders:write')) {
  ///   // Show the button that places an order.
  /// }
  /// ```
  bool hasScope(String scope) => scopes.contains(scope);

  /// Verifies that the token can be trusted: it is signed with [key], and
  /// [validateClaims] accepts its claims.
  ///
  /// ```dart
  /// try {
  ///   jwt.verify(key, issuer: 'https://auth.example.com', audience: 'orders');
  ///   // The issuer signed this token for you, and it has not expired.
  /// } on JwtException {
  ///   // Reject the request.
  /// }
  /// ```
  ///
  /// Always pass the [issuer] that you expect, and the [audience] that stands
  /// for you. A token that is meant for an audience is not accepted without
  /// one, because it may be meant for someone else.
  ///
  /// Throws a [JwtSignatureException] if [isSignedBy] does not accept [key].
  /// The claims are checked after that, and [validateClaims] describes the
  /// exceptions that they cause.
  void verify(
    JwtKey key, {
    String? issuer,
    String? audience,
    Duration leeway = .zero,
    DateTime? now,
  }) {
    if (_findSignatureProblem(key) case final problem?) {
      throw JwtSignatureException(problem);
    }

    validateClaims(
      issuer: issuer,
      audience: audience,
      leeway: leeway,
      now: now,
    );
  }

  /// Checks the claims of the token, without verifying its signature.
  ///
  /// Use it in an app that receives a token from its own server and has no key
  /// to verify it with. To decide whether a token can be trusted, use [verify]
  /// instead, which checks the claims as well.
  ///
  /// The token must be issued by [issuer], unless it is omitted. It must be
  /// meant for [audience], which may be one of several in the token. When
  /// [audience] is omitted, the token must not have an `aud` claim at all, as
  /// RFC 7519 requires. The current time must be on or after [notBefore] and
  /// before [expiresAt], for a token that has these claims.
  ///
  /// [now] defaults to the current time. Pass a [leeway] of a minute or less
  /// to make up for clocks that are not perfectly in sync.
  ///
  /// Throws a [JwtException]:
  ///
  /// - a [JwtClaimException] if the `iss` or the `aud` claim does not hold
  ///   what is expected, or if the `nbf` or the `exp` claim does not hold a
  ///   time;
  /// - a [JwtNotYetValidException] if the token cannot be used yet;
  /// - a [JwtExpiredException] if the token has expired. This is checked last,
  ///   so it means that nothing else is wrong with the claims, and that a new
  ///   token would solve the problem.
  void validateClaims({
    String? issuer,
    String? audience,
    Duration leeway = .zero,
    DateTime? now,
  }) {
    if (issuer != null && issuer != this.issuer) {
      throw const JwtClaimException(
        'iss',
        'The "iss" claim does not hold the expected issuer.',
      );
    }
    if (audience == null && payload.containsKey('aud')) {
      throw const JwtClaimException(
        'aud',
        'The token has an "aud" claim, but no audience is expected.',
      );
    }
    if (audience != null && !this.audience.contains(audience)) {
      throw const JwtClaimException(
        'aud',
        'The "aud" claim does not hold the expected audience.',
      );
    }

    // These claims read as absent when they do not hold a time. The issuer did
    // set a limit in that case, so the token must not pass as one without.
    for (final (name, time) in [('nbf', notBefore), ('exp', expiresAt)]) {
      if (time == null && payload.containsKey(name)) {
        throw JwtClaimException(
          name,
          'The "$name" claim does not hold a time.',
        );
      }
    }

    if (isNotYetValid(now: now, leeway: leeway)) {
      throw JwtNotYetValidException(notBefore!);
    }
    if (isExpired(now: now, leeway: leeway)) {
      throw JwtExpiredException(expiresAt!);
    }
  }

  /// Whether the token is signed with [key].
  ///
  /// This says nothing about the claims: the token may have expired, or be
  /// meant for someone else. Use [verify] to check them too.
  ///
  /// A token whose header has a `crit` parameter is never accepted. It lists
  /// extensions that must be understood to verify the token, and this package
  /// supports none.
  bool isSignedBy(JwtKey key) => _findSignatureProblem(key) == null;

  String? _findSignatureProblem(JwtKey key) => key.findProblem(
    header: header,
    signingInput: signingInput,
    signature: signature,
  );

  /// The part of the [token] that its [signature] is computed over: the
  /// encoded header and payload, joined by a dot.
  String get signingInput => token.substring(0, token.lastIndexOf('.'));

  /// The [signingInput] as bytes, which is the form a signature algorithm
  /// takes it in.
  Uint8List get signingInputBytes => utf8.encode(signingInput);

  /// The decoded [signature], which is the form a signature check compares
  /// it in.
  ///
  /// Empty for an unsecured JWT.
  ///
  /// Throws a [FormatException] if the signature is not base64url-encoded.
  /// [Jwt.parse] does not look at the signature, so a token with such a
  /// signature can be parsed, but it cannot be valid.
  Uint8List get signatureBytes => _decodeSignature(signature);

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

/// Reads a claim that lists scopes the way `scope` does: one string in which
/// spaces separate the scopes, or an array of strings.
List<String> _scopes(Object? value) => switch (value) {
  final String text => List.unmodifiable(
    text.split(' ').filterNot((scope) => scope.isEmpty),
  ),
  _ => _stringList(value),
};

/// The value of an `Authorization` header that uses the `Bearer` scheme, with
/// the token it carries as its first group.
final _bearerCredentials = RegExp(
  r'^\s*Bearer\s+(\S+)\s*$',
  caseSensitive: false,
);

/// Decodes [signature], the base64url-encoded third segment of a token.
Uint8List _decodeSignature(String signature) {
  try {
    return base64Url.decode(base64Url.normalize(signature));
  } on FormatException {
    // Like the errors of [decodeJsonObject], the message does not quote what
    // could not be decoded.
    throw const FormatException(
      'The signature of the JWT is not base64url-encoded.',
    );
  }
}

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
Map<String, dynamic> _decodeSegment(String segment, String part) {
  final String source;
  try {
    source = utf8.decode(base64Url.decode(base64Url.normalize(segment)));
  } on FormatException {
    // Like the errors of [decodeJsonObject], the message does not quote what
    // could not be decoded.
    throw FormatException(
      'The $part of the JWT is not base64url-encoded text.',
    );
  }

  return decodeJsonObject(source, name: '$part of the JWT');
}
