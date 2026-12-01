import 'dart:convert';

/// Encodes [bytes] as a segment of a token: base64url, without padding.
String segmentOfBytes(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// Encodes [text] as a segment of a token.
String segmentOfText(String text) => segmentOfBytes(utf8.encode(text));

/// Encodes [value] as JSON and then as a segment of a token.
String segment(Object? value) => segmentOfText(json.encode(value));

/// Builds a token that carries [payload].
String tokenWith(
  Map<String, Object?> payload, {
  Map<String, Object?> header = const {'alg': 'HS256', 'typ': 'JWT'},
  String signature = 'c2lnbmF0dXJl',
}) => '${segment(header)}.${segment(payload)}.$signature';

/// Builds a token whose payload is the JSON document [json], used as it is.
String tokenWithJson(String json) =>
    '${segment(const {'alg': 'HS256'})}.${segmentOfText(json)}.c2lnbmF0dXJl';

/// The number of whole seconds between the epoch and [time].
int secondsSinceEpoch(DateTime time) =>
    time.millisecondsSinceEpoch ~/ Duration.millisecondsPerSecond;
