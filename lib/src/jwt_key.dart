import 'dart:convert';
import 'dart:typed_data';

import 'package:jwt_io/src/json_object.dart';
import 'package:jwt_io/src/jwt.dart';
import 'package:jwt_io/src/signature.dart';
import 'package:ktx/collections.dart';

/// A key that the signature of a token is verified with: the public key of
/// the issuer, or a secret that is shared with the issuer.
///
/// Issuers that sign tokens with a key pair publish their public keys as a set,
/// which [JwtKeySet] reads. [JwtKey.fromJwk] reads a single public key, and
/// [JwtKey.hs256] takes a shared secret.
///
/// Give the key to [Jwt.verify]:
///
/// ```dart
/// jwt.verify(key, issuer: 'https://auth.example.com', audience: 'orders');
/// ```
///
/// A key works with one [algorithm] and does not accept a token that names
/// another one. So a forged token has no say in how it is verified.
final class JwtKey._(
  /// The algorithm of the signatures that this key verifies: `RS256`, `ES256`
  /// or `HS256`.
  final String algorithm,

  /// The name of the key: the `kid` member of the JWK.
  ///
  /// A token that is signed with the key usually has the same name in its
  /// header, see [Jwt.keyId].
  final String? keyId,
  final SignatureCheck _isSignature,
) {
  /// Reads [jwk], a JSON Web Key as defined by RFC 7517.
  ///
  /// ```dart
  /// final key = JwtKey.fromJwk({
  ///   'kty': 'EC',
  ///   'crv': 'P-256',
  ///   'x': 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  ///   'y': 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
  /// });
  /// ```
  ///
  /// The key can be an `RSA` key of at least 2048 bits, which verifies `RS256`
  /// signatures, an `EC` key of the `P-256` curve, which verifies `ES256`
  /// signatures, or an `oct` key, which is a shared secret of at least 32 bytes
  /// and verifies `HS256` signatures.
  ///
  /// Throws a [FormatException] if [jwk] is not one of these, if it is not
  /// valid, or if it is meant for something else: for encryption, or for
  /// another algorithm.
  factory fromJwk(Map<String, dynamic> jwk) {
    final isForSignatures =
        (jwk['use'] ?? 'sig') == 'sig' &&
        switch (jwk['key_ops']) {
          null => true,
          final List<dynamic> operations => operations.contains('verify'),
          _ => false,
        };
    if (!isForSignatures) {
      throw const FormatException('The JWK is not for verifying signatures.');
    }

    final (algorithm, isSignature) = switch (jwk) {
      {'kty': 'RSA'} => (
        'RS256',
        rs256Check(
          modulus: toBigInt(_bytes(jwk, 'n')),
          exponent: toBigInt(_bytes(jwk, 'e')),
        ),
      ),
      {'kty': 'EC', 'crv': 'P-256'} => (
        'ES256',
        es256Check(x: _coordinate(jwk, 'x'), y: _coordinate(jwk, 'y')),
      ),
      {'kty': 'oct'} => ('HS256', hs256Check(_bytes(jwk, 'k'))),
      _ => throw const FormatException('The type of the JWK is not supported.'),
    };
    if ((jwk['alg'] ?? algorithm) != algorithm) {
      throw const FormatException(
        'The JWK is for an algorithm that is not supported.',
      );
    }

    final keyId = jwk['kid'];

    return ._(algorithm, keyId is String ? keyId : null, isSignature);
  }

  /// A key for tokens that are signed with HMAC SHA-256 (`HS256`) and a
  /// [secret] that you share with the issuer.
  ///
  /// ```dart
  /// final key = JwtKey.hs256(utf8.encode(secret));
  /// ```
  ///
  /// Whoever knows the secret can sign tokens, so keep it on a server. An app
  /// that contains it gives it to everyone who installs the app.
  ///
  /// Throws an [ArgumentError] if [secret] is shorter than 32 bytes. RFC 7518
  /// does not allow that, because anyone who has a token can try to guess the
  /// secret that it is signed with.
  factory hs256(List<int> secret, {String? keyId}) {
    if (secret.length < minSecretLength) {
      // The error does not hold the secret, unlike `ArgumentError.value`.
      throw ArgumentError(
        'Must be at least $minSecretLength bytes long',
        'secret',
      );
    }

    return ._('HS256', keyId, hs256Check(secret));
  }

  /// A description of the key for debugging, without the key itself.
  @override
  String toString() => 'JwtKey(algorithm: $algorithm, keyId: $keyId)';
}

/// The public keys of an issuer: a JWK Set, as defined by RFC 7517.
///
/// An issuer publishes its keys at an address that often ends with
/// `jwks.json`. Its documentation says which one it is, and so does the
/// `jwks_uri` of its OpenID Connect configuration. Download the keys, keep
/// them, and find the one that a token is signed with:
///
/// ```dart
/// final keys = JwtKeySet.parse(response.body);
///
/// final jwt = Jwt.parse(token);
/// final key = keys.keyFor(jwt);
/// if (key == null) {
///   // Reject the token. The issuer may have new keys, so download them again,
///   // but not for every such token.
///   return;
/// }
///
/// jwt.verify(key, issuer: 'https://auth.example.com', audience: 'orders');
/// ```
final class JwtKeySet._(
  /// The keys that can verify the signature of a token.
  ///
  /// The keys that this package cannot use are left out, such as those for
  /// encryption or for other algorithms. So are shared secrets: everyone knows
  /// a secret that is published, and can sign tokens with it.
  ///
  /// The list cannot be modified.
  final List<JwtKey> keys,
) {
  /// Reads [jwks], the decoded JSON of a JWK Set.
  ///
  /// Throws a [FormatException] if it does not have a `keys` array. A key that
  /// cannot be used does not cause an error. It is left out of [keys], as
  /// RFC 7517 asks for, because an issuer may publish keys for other purposes.
  factory fromJwks(Map<String, dynamic> jwks) => switch (jwks['keys']) {
    final List<dynamic> keys => ._(
      List.unmodifiable(
        keys
            .whereType<Map<String, dynamic>>()
            .filterNot((jwk) => jwk['kty'] == 'oct')
            .mapNotNull(_tryReadKey),
      ),
    ),
    _ => throw const FormatException('The JWK Set has no "keys" array.'),
  };

  /// Reads [source], the JSON text of a JWK Set, such as the body of the
  /// response when the keys of an issuer are downloaded.
  ///
  /// Throws a [FormatException] if [source] is not a JSON object, or if
  /// [JwtKeySet.fromJwks] does not accept it.
  factory parse(String source) =>
      .fromJwks(decodeJsonObject(source, name: 'JWK Set'));

  /// The key that [jwt] says it is signed with, or `null` if the set does not
  /// have it.
  ///
  /// That is the key for the [Jwt.algorithm] of the token that has the same
  /// name as the [Jwt.keyId] of the token. When the token does not name a key,
  /// it is the only key for that algorithm, and `null` if there are several.
  ///
  /// This does not verify the token: give the key to [Jwt.verify].
  JwtKey? keyFor(Jwt jwt) {
    final candidates = keys.where((key) => key.algorithm == jwt.algorithm);

    return switch (jwt.keyId) {
      final keyId? => candidates.find((key) => key.keyId == keyId),
      null => candidates.singleOrNull,
    };
  }

  /// A description of the keys for debugging, without the keys themselves.
  @override
  String toString() => 'JwtKeySet($keys)';
}

/// What a [Jwt] needs from its key.
///
/// The package does not export this extension, so it is not part of its API.
extension JwtKeyVerification on JwtKey {
  /// Why the token is not signed with this key, or `null` if it is.
  ///
  /// The token is given in parts: its decoded [header], its [signingInput],
  /// and its [signature], which is still encoded.
  String? findProblem({
    required Map<String, dynamic> header,
    required String signingInput,
    required String signature,
  }) {
    if (header['alg'] != algorithm) {
      return 'The key is for $algorithm, and the token is not signed with it.';
    }
    // The issuer lists the header parameters here that must be understood to
    // accept the token (RFC 7515, section 4.1.11). None is supported.
    if (header.containsKey('crit')) {
      return 'The token has critical header parameters, '
          'which are not supported.';
    }
    if (_decodeStrictly(signature) case final bytes?
        when _isSignature(utf8.encode(signingInput), bytes)) {
      return null;
    }

    return 'The signature of the token does not match the key.';
  }
}

JwtKey? _tryReadKey(Map<String, dynamic> jwk) {
  try {
    return .fromJwk(jwk);
  } on FormatException {
    return null;
  }
}

/// Decodes [signature], or returns `null` unless it is spelled the only way
/// that RFC 7515 allows: base64url, without padding.
///
/// The decoder accepts other spellings of the same bytes. With them, anyone
/// could turn a valid token into many other strings that are valid as well.
Uint8List? _decodeStrictly(String signature) {
  try {
    final bytes = base64Url.decode(base64Url.normalize(signature));
    final canonical = base64Url.encode(bytes).replaceAll('=', '');

    return signature == canonical ? bytes : null;
  } on FormatException {
    return null;
  }
}

/// The member of [jwk] called [name] as an EC coordinate, which RFC 7518
/// writes with all its 32 bytes.
BigInt _coordinate(Map<String, dynamic> jwk, String name) =>
    switch (_bytes(jwk, name)) {
      final bytes when bytes.length == 32 => toBigInt(bytes),
      _ => throw FormatException('The "$name" member of the JWK is not valid.'),
    };

/// The bytes that the member of [jwk] called [name] holds, base64url-encoded.
Uint8List _bytes(Map<String, dynamic> jwk, String name) {
  try {
    if (jwk[name] case final String value when value.isNotEmpty) {
      return base64Url.decode(base64Url.normalize(value));
    }
  } on FormatException {
    // Reported below, without quoting what may be a shared secret.
  }

  throw FormatException('The "$name" member of the JWK is not valid.');
}
