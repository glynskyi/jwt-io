import 'dart:collection';
import 'dart:convert';

/// How many objects and arrays can be nested in each other.
///
/// Code that goes through a decoded value, such as its `toString()`, runs out
/// of stack when the value is nested deeply enough. How deep that is depends on
/// the platform. This limit is the same everywhere, far below that depth, and
/// far above what a token needs.
const _maxDepth = 64;

/// Decodes [source], the text of a JSON object, into a map that cannot be
/// modified.
///
/// Throws a [FormatException] if [source] is something else, or if it is nested
/// too deeply. The message calls it [name] and says nothing about its content,
/// so that a token or a key does not leak into logs through an error. On the
/// web, the message of the exception that this hides quotes the JSON.
Map<String, dynamic> decodeJsonObject(String source, {required String name}) {
  final Object? value;
  final bool isTooDeep;
  try {
    value = json.decode(source);
    isTooDeep = _isNestedDeeperThan(_maxDepth, value);
  } on FormatException {
    throw FormatException('The $name is not JSON.');
    // The web converts what it decodes recursively, so it can run out of stack
    // before the depth is known. A token is untrusted input, so that is
    // reported like any other token that cannot be decoded.
    // ignore: avoid_catching_errors
  } on StackOverflowError {
    throw FormatException('The $name is nested too deeply.');
  }

  if (isTooDeep) throw FormatException('The $name is nested too deeply.');

  return switch (value) {
    // `Map.unmodifiable` does not work here: on the web, it fails for an object
    // that has a member called `hasOwnProperty`.
    final Map<String, dynamic> object => UnmodifiableMapView(Map.of(object)),
    _ => throw FormatException('The $name is not a JSON object.'),
  };
}

/// Whether more than [depth] objects and arrays are nested in each other in
/// [value], which counts as one if it is an object or an array itself.
bool _isNestedDeeperThan(int depth, Object? value) => switch (value) {
  Map() || List() when depth == 0 => true,
  final Map<String, dynamic> object => object.values.any(
    (member) => _isNestedDeeperThan(depth - 1, member),
  ),
  final List<dynamic> array => array.any(
    (element) => _isNestedDeeperThan(depth - 1, element),
  ),
  _ => false,
};
