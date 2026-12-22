import 'package:crypto/crypto.dart';
import 'package:ktx/collections.dart';

/// Tells whether `signature` is the signature of `data` with one given key.
typedef SignatureCheck = bool Function(List<int> data, List<int> signature);

/// How many bytes a shared secret has at least: as many as the hash value, as
/// RFC 7518 requires in section 3.2.
const minSecretLength = 32;

/// The check for `HS256`: HMAC with SHA-256, for a shared [secret].
///
/// Throws a [FormatException] if [secret] is shorter than [minSecretLength].
SignatureCheck hs256Check(List<int> secret) {
  if (secret.length < minSecretLength) {
    throw const FormatException('The secret is shorter than 256 bits.');
  }

  final hmac = Hmac(sha256, secret);

  // Digests are compared in constant time. Otherwise, the time that a check
  // takes would tell an attacker how much of a forged signature is right.
  return (data, signature) => hmac.convert(data) == Digest(signature);
}

/// The check for `RS256`: RSASSA-PKCS1-v1_5 with SHA-256, as defined by
/// RFC 8017, section 8.2.2, for the public key made of [modulus] and
/// [exponent].
///
/// Throws a [FormatException] if they cannot be a public key, if the key is
/// shorter than the 2048 bits that RFC 7518 requires, or if it is so large that
/// a check would take long. The upper limits are those of OpenSSL.
SignatureCheck rs256Check({required BigInt modulus, required BigInt exponent}) {
  if (modulus.bitLength < 2048) {
    throw const FormatException('The RSA key is shorter than 2048 bits.');
  }
  if (modulus.bitLength > 16384 || exponent.bitLength > 64) {
    throw const FormatException('The RSA key is too large.');
  }
  // An exponent of 1 would make every signature easy to forge.
  if (modulus.isEven || exponent.isEven || exponent < BigInt.from(3)) {
    throw const FormatException('The RSA key is not valid.');
  }

  final length = (modulus.bitLength + 7) ~/ 8;

  return (data, signature) {
    if (signature.length != length) return false;

    final number = toBigInt(signature);
    if (number >= modulus) return false;

    // There is only one block that a valid signature can turn into. It is
    // built here and compared as a whole, instead of looking for the digest in
    // the block that the signature turned into: a check that searches the
    // block can be deceived about where the digest is.
    final digest = [..._sha256Prefix, ...sha256.convert(data).bytes];
    final padding = List.filled(length - digest.length - 3, 0xff);
    final block = [0x00, 0x01, ...padding, 0x00, ...digest];

    return number.modPow(exponent, modulus) == toBigInt(block);
  };
}

/// The check for `ES256`: ECDSA over the P-256 curve with SHA-256, as defined
/// by FIPS 186-5, section 6.4.2, for the public key at ([x], [y]).
///
/// Throws a [FormatException] if ([x], [y]) is not a point of the curve.
SignatureCheck es256Check({required BigInt x, required BigInt y}) {
  // The curve is y² = x³ - 3x + b.
  final difference = y * y - (x * x * x - BigInt.from(3) * x + _b);
  if (x >= _prime || y >= _prime || difference % _prime != BigInt.zero) {
    throw const FormatException('The key is not a point of the P-256 curve.');
  }

  final publicKey = _Point(x, y, BigInt.one);
  final both = _generator + publicKey;

  return (data, signature) {
    // The signature is made of two numbers of 32 bytes, r and s.
    if (signature.length != 64) return false;

    final [r, s] = signature.chunked(32).map(toBigInt).toList();
    if (!_isScalar(r) || !_isScalar(s)) return false;

    final inverse = s.modInverse(_order);
    final u = toBigInt(sha256.convert(data).bytes) * inverse % _order;
    final v = r * inverse % _order;

    // u * generator + v * publicKey. Both products are computed in a single
    // pass over the bits of u and v, from the highest one to the lowest.
    final point = _bits(u)
        .zip(_bits(v))
        .fold(
          _Point.infinity,
          (sum, bits) => switch (bits) {
            ('1', '1') => sum.doubled() + both,
            ('1', _) => sum.doubled() + _generator,
            (_, '1') => sum.doubled() + publicKey,
            _ => sum.doubled(),
          },
        );

    return !point.isInfinity && point.affineX % _order == r;
  };
}

/// Reads [bytes] as an unsigned number, the most significant byte first.
BigInt toBigInt(List<int> bytes) {
  final digits = bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0'));

  return BigInt.parse('0${digits.join()}', radix: 16);
}

/// What comes before a SHA-256 digest in the block that an RSA signature is
/// computed from: the DER encoding of the name of the hash function.
const _sha256Prefix = [
  0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, //
  0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
];

// The parameters of the P-256 curve, from SP 800-186, section 3.2.1.3.
final _prime = BigInt.parse(
  'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
  radix: 16,
);
final _order = BigInt.parse(
  'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
  radix: 16,
);
final _b = BigInt.parse(
  '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
  radix: 16,
);
final _generator = _Point(
  BigInt.parse(
    '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296',
    radix: 16,
  ),
  BigInt.parse(
    '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5',
    radix: 16,
  ),
  BigInt.one,
);

/// Whether [value] can be the r or the s of a signature: it is at least 1 and
/// less than the order of the curve.
bool _isScalar(BigInt value) => value > BigInt.zero && value < _order;

/// The 256 binary digits of [value], from the highest one to the lowest.
List<String> _bits(BigInt value) =>
    value.toRadixString(2).padLeft(256, '0').split('');

/// A point of the P-256 curve in Jacobian coordinates, which stand for the
/// point (x / z², y / z³). Points can be added in this form without divisions,
/// which are slow.
///
/// The formulas are `dbl-2001-b` and `add-2007-bl` of the Explicit-Formulas
/// Database: https://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html
///
/// They take a time that depends on the numbers. That is fine here, where all
/// of them are public, but makes this class unsuitable for creating signatures.
final class _Point(final BigInt x, final BigInt y, final BigInt z) {
  /// The neutral element: adding it to a point gives the same point.
  static final infinity = _Point(BigInt.one, BigInt.one, BigInt.zero);

  bool get isInfinity => z == BigInt.zero;

  /// The x coordinate on the curve, which [infinity] does not have.
  BigInt get affineX => x * (z * z).modInverse(_prime) % _prime;

  _Point doubled() {
    final delta = z * z % _prime;
    final gamma = y * y % _prime;
    final beta = x * gamma % _prime;
    final alpha = BigInt.from(3) * (x - delta) * (x + delta) % _prime;
    final sum = y + z;
    final doubledX = (alpha * alpha - (beta << 3)) % _prime;

    return _Point(
      doubledX,
      (alpha * ((beta << 2) - doubledX) - ((gamma * gamma) << 3)) % _prime,
      (sum * sum - gamma - delta) % _prime,
    );
  }

  _Point operator +(_Point other) {
    if (isInfinity) return other;
    if (other.isInfinity) return this;

    final zz = z * z % _prime;
    final otherZz = other.z * other.z % _prime;
    final u = x * otherZz % _prime;
    final otherU = other.x * zz % _prime;
    final s = y * other.z * otherZz % _prime;
    final otherS = other.y * z * zz % _prime;

    // With the same x, the points are either equal or opposite. The formula
    // below does not work for them.
    if (u == otherU) return s == otherS ? doubled() : infinity;

    final h = otherU - u;
    final i = ((h * h) << 2) % _prime;
    final j = h * i % _prime;
    final r = (otherS - s) << 1;
    final v = u * i % _prime;
    final sum = z + other.z;
    final sumX = (r * r - j - (v << 1)) % _prime;

    return _Point(
      sumX,
      (r * (v - sumX) - ((s * j) << 1)) % _prime,
      (sum * sum - zz - otherZz) * h % _prime,
    );
  }
}
