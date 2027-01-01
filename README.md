# HeaderCheck

**Review saved HTTP response headers offline, without sending requests or exposing raw header values.**

HeaderCheck is a small dependency-free defensive CLI, not a website scanner. It inspects a response header block you explicitly supply as a local file or stdin. It counts and classifies common security headers, repeated fields, and malformed lines. It never contacts the network, logs in, scans live sites, or prints arbitrary header names or values (including authorization tokens, cookie values, policy text and URLs).

## Install

Requires Python 3.10+ and Git for repository installation:

```sh
python -m pip install git+https://github.com/borayeim-blip/headercheck.git
headercheck --version
```

Or from a local checkout: `python -m pip install .`.

## Usage

```sh
headercheck examples/response.headers
headercheck examples/response.headers --scheme https --format json
headercheck examples/response.headers --scheme https --fail-on-review
```

Pass `-` to read a header-only block from stdin. No direct URLs, crawlers or HTTP clients are provided. `--scheme https|http|unknown` supplies the response's scheme explicitly; `unknown` is the default. An HTTP status line alone does not reveal transport security. Output is text by default; `--format json` returns the `headercheck/v1` object. Send stdout to a file with your shell if desired; the tool itself never writes files.

Accepted input: one HTTP response header block, optional `HTTP/1.0`, `HTTP/1.1`, `HTTP/2`, or `HTTP/3` status line, CRLF or LF line endings. Header names are matched case-insensitively. Preserve repeated fields on separate lines. Do not include the response body or multiple redirect/interim response blocks; nonempty content after the first header-ending blank line is flagged. Obsolete folded headers, invalid field-name tokens and control characters are flagged by line number and fixed reason. Empty input is flagged. Header values may include raw high-byte HTTP octets; no arbitrary decoding or echoing is done.

### What is reviewed

| Header | Conservative check |
| --- | --- |
| Strict-Transport-Security | Positive, zero, missing, repeated or unrecognized `max-age`; transport context explicitly required |
| Content-Security-Policy | Enforcing policy text observed or absent; no directive strength or validity analysis |
| Content-Security-Policy-Report-Only | Presence does not count as enforcement |
| X-Content-Type-Options | Recognizes single `nosniff` |
| X-Frame-Options | Recognizes single `DENY`/`SAMEORIGIN`; absent is context-dependent, and observed CSP `frame-ancestors` text is noted without validating effectiveness |
| Referrer-Policy | Recognizes policy tokens and notes last recognized broad-referrer policy; browser behavior remains context-dependent |
| Permissions-Policy | Presence only; features not evaluated |
| Cross-Origin-Opener/Embedder/Resource-Policy | Recognizes simple common tokens; missing is context-dependent, parameterized policies may need review |

`Set-Cookie` is counted only; attributes and values are not inspected. Duplicate known headers are listed with occurrence counts; CSP, report-only, Referrer-Policy and Set-Cookie can legitimately repeat or use list semantics, so repetition does not automatically mean invalid. Duplicate unknown names are counted without identifying those names. All arbitrary values, raw malformed lines, response status codes/reasons, cookie contents, absolute paths and unknown names are omitted from reports. Only fixed allowlisted header names, fixed reason codes and counts are emitted.

Classification meanings:

- **present**: observed a recognized field/value or policy text; not proof of protection.
- **missing**: selected field was not observed in the supplied block; may be appropriate for this response.
- **review**: repeated/unrecognized/zero/empty behavior warrants operator review; not proof of exploitability.
- **context_dependent**: absence or observed value requires context that an offline response cannot establish.

Exit codes:

- `0`: parsed response block without malformed lines; missing or context-dependent headers may still appear.
- `1`: malformed lines detected; additionally, with `--fail-on-review`, any `missing`, `review`, or repeated known single-field review classification triggers exit 1. Report is still printed.
- `2`: invalid arguments, unreadable/unsafe input, size or count limit exceeded, or output error.

## Scope, privacy and limits

HeaderCheck is not a full HTTP parser, browser-policy interpreter, attack tool, crawler, or live vulnerability/security audit. A header may be inappropriate for a particular API, redirect, non-HTML response, cached document, embedded resource or deployment. The utility cannot prove a policy is effective, validate all directives, infer HTTPS from status lines, inspect TLS, check the response body or test actual browser behavior. Policy decisions belong to the application operator.

The source is a selected local regular file or explicit stdin only. Final symbolic links/reparse points and special devices are refused; POSIX uses no-follow file opening where available. Other platforms cannot guarantee protection against concurrent hostile file changes. Avoid network-mounted filesystems and use trusted input; UNC-style network paths are rejected. There is no network client. Reports have no arbitrary raw values but counts can still reveal operational details, so review reports before sharing.

Limits: 512 KiB input, 16 KiB per line, 2,000 physical lines, 1,000 syntactically valid fields. Limit errors produce no partial report. Do not pass a full HTTP body or a large capture file.

## Development

```sh
python -m venv .venv
# Activate your environment, then:
python -m pip install .
python -m unittest discover -s tests -v
```

CI tests the installed CLI on Linux, macOS, and Windows with Python 3.10/3.12. MIT, YEIM BORA.
