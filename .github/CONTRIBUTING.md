# Contributing

Bug reports, ideas and pull requests are welcome. For a new feature, please
open an issue first, so that we can agree on it before you write the code.

To report a security problem, follow the
[security policy](https://github.com/glynskyi/jwt-io/security/policy) instead.

## Pull requests

The README explains how to
[set up the project](https://github.com/glynskyi/jwt-io#development) and run
the checks. A pull request is ready when:

- the code is formatted and the analyzer reports nothing;
- the tests pass on the Dart VM and in Chrome, both as JavaScript and as
  WebAssembly, and cover the change;
- every public member has a documentation comment;
- `CHANGELOG.md` describes the change, if users of the package can notice it.

Three rules keep the package small and safe to use:

- its only dependencies are `crypto` and `ktx`;
- errors never quote a token or its content, because errors end up in logs;
- the key decides how a signature is verified, and never the token.

Never put a real token in an issue, a test or a commit.
