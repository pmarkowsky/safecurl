# safecurl

`safecurl` is a small curl-like HTTP client for macOS. Before it sends a
request, it checks the URL with Safari's Safe Browsing service. If the URL is
flagged as phishing, malware or unwanted software, `safecurl` refuses to fetch
it. With `-L`, it checks every redirect target before it follows the redirect.

```console
$ safecurl https://testsafebrowsing.appspot.com/s/phishing.html
safecurl: blocked https://testsafebrowsing.appspot.com/s/phishing.html: Safe Browsing flags it as phishing
$ echo $?
100
```

## How it works

Safari's Safe Browsing lives in the private `SafariSafeBrowsing.framework`. The
per-user `com.apple.Safari.SafeBrowsing.Service` agent keeps hash-prefix
databases for Google and Apple in sync. A lookup hashes the URL and checks the
prefixes locally. Only a prefix hit goes to the provider for a full-hash check.

`safecurl` loads the framework at run time with `dlopen` and calls
`-[SSBLookupContext _lookUpURL:isMainFrame:hasHighConfidenceOfSafety:ignoreEnableState:completionHandler:]`
through `objc2`. It does not link against the private framework. The interface
came from reverse engineering on macOS 27.2.
See `research-playground/safebrowsing-probe` for the details.

The lookup passes `ignoreEnableState: 0`, the same value Safari's
`_forceLookUpURL:` uses. The check runs even when Safari's "Warn when visiting
a fraudulent website" setting is off.

The HTTP client is `ureq` with `rustls`. `safecurl` follows redirects itself,
so it can check each hop.

## Install

```bash
brew tap pmarkowsky/safecurl
brew install safecurl
```

## Build

```bash
cargo build --release
target/release/safecurl --help
```

It needs macOS with Safari installed. The framework is private, so a macOS
update can change or remove the interface.

## Usage

```bash
safecurl [OPTIONS] <URL>
```

A URL without a scheme gets `https://`. It gets `http://`, as in curl, only
when `--proto` allows HTTP.

| Option | What it does |
| --- | --- |
| `-X, --request METHOD` | Request method |
| `-H, --header "Name: value"` | Add a header. Repeatable. |
| `-d, --data DATA` | Request body. `@file` reads a file and `@-` reads stdin. Sends POST unless `-X` is set. |
| `-A, --user-agent UA` | User-Agent header |
| `-L, --location` | Follow redirects. Each target is checked first. |
| `--max-redirs N` | Redirect limit for `-L` (default 50) |
| `-i, --include` | Print response headers |
| `-I, --head` | Send HEAD and print the headers |
| `-o, --output FILE` | Write the body to a file and quarantine it (see below) |
| `-f, --fail` | Exit 22 on HTTP status 400 or higher |
| `-s, --silent` | Print no errors, except blocks |
| `-v, --verbose` | Print verdicts and request details to stderr |
| `-m, --max-time SECONDS` | Time limit for the transfer |
| `--tlsv1.2` | Allow TLS 1.2. The default is TLS 1.3 only. |
| `--tlsv1.3` | Require TLS 1.3 (the default) |
| `--check-only` | Print the Safe Browsing verdict and do not fetch |
| `--fail-open` | Fetch even when the Safe Browsing lookup fails |
| `--check-timeout SECONDS` | Time limit for each lookup (default 30) |
| `--proto PROTOCOLS` | Protocols to allow, in curl's syntax (default `=https`). `all` also allows HTTP. |
| `--proto-redir PROTOCOLS` | Protocols to allow on redirects with `-L` |
| `--curves LIST` | Key exchange groups to offer, most preferred first, separated by `:` (see TLS below) |

Check a URL without fetching it:

```console
$ safecurl --check-only https://testsafebrowsing.appspot.com/s/malware.html
https://testsafebrowsing.appspot.com/s/malware.html  UNSAFE (malware)
  SSBProviderGoogle: malware
  SSBProviderApple: no match
```

## Allowed URLs

`--proto` and `--proto-redir` take curl's syntax: a comma-separated list of
`http`, `https` or `all`. A `+` prefix adds a protocol (the default), `-`
removes it, and `=` allows only the ones listed.

Unlike curl, `--proto` defaults to `=https`. `safecurl` refuses `http://`
URLs and redirects to them unless you allow HTTP:

```bash
safecurl --proto all http://example.com
```

To allow an `http://` start but no redirect from HTTPS back to HTTP, use
`--proto all --proto-redir =https`. A redirect must pass both `--proto` and
`--proto-redir`. A blocked protocol exits with code 1, as in curl.

`safecurl` refuses any URL with a user name or password in it, such as
`https://bank.example@evil.example/`. That form hides the real host. The rule
applies to redirect targets too, and it exits with code 3. There is no option
to turn it off.

## TLS

TLS 1.3 is the only version allowed by default. Use `--tlsv1.2` to also allow
TLS 1.2. The crypto provider is aws-lc-rs, which negotiates the post-quantum
hybrid key exchange X25519MLKEM768 when the server supports it.

By default `safecurl` offers these key exchange groups, most preferred first:
X25519MLKEM768, P-384, X25519 and P-256. The server makes the final choice. To
offer other groups, or the same ones in a different order, use `--curves` with
a colon-separated list, as in curl:

```bash
# Post-quantum only. Fails on servers without X25519MLKEM768.
safecurl --curves X25519MLKEM768 https://example.com

# Post-quantum, with P-384 as the only classical fallback.
safecurl --curves X25519MLKEM768:P-384 https://example.com
```

The names are X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, MLKEM1024, X25519,
P-256 and P-384. The OpenSSL aliases `secp256r1`, `prime256v1` and `secp384r1`
also work, in any case. If the server supports none of the listed groups, the
handshake fails with exit code 35. Server support varies. For example, GitHub
offers neither X25519MLKEM768 nor P-384.

Trusted roots come from the bundled Mozilla set (`webpki-roots`), not the
macOS keychain. A CA that is only in the keychain is not trusted.

## Quarantine

A file written with `-o` gets the `com.apple.quarantine` attribute, like a
browser download. When you open it, Gatekeeper and XProtect check it. This
catches malware on hosts that Safe Browsing does not flag, such as a
malicious binary on a reputable CDN.

`safecurl` sets the attribute through Foundation's
`NSURLQuarantinePropertiesKey`, so macOS also records the download in its
quarantine events database with `safecurl` as the agent.

The file is quarantined before any data is written, so a partial download is
quarantined too. If the attribute cannot be set, `safecurl` deletes the file
and exits with code 23. Output to stdout is not quarantined, because
`safecurl` cannot mark a file that the shell creates. Use `-o` for downloads.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | A protocol not allowed by `--proto` or `--proto-redir`, or another error, such as a connection failure |
| 2 | Usage error |
| 3 | The URL has a user name or password |
| 6 | The host name did not resolve |
| 22 | HTTP status 400 or higher with `-f` |
| 23 | The output file could not be quarantined |
| 35 | TLS handshake failed |
| 47 | Too many redirects |
| 60 | Server certificate failed verification |
| 100 | Blocked: Safe Browsing flagged the URL |
| 101 | The Safe Browsing lookup failed, so nothing was fetched |

Codes below 100 match curl's meaning.

## Limits

- Only a subset of curl's options exists. There is no proxy support, `-k`,
  cookies, multipart `-F`, or more than one URL.
- `safecurl` fails closed. If the framework does not load or a lookup fails,
  it does not fetch. Use `--fail-open` to change this.
- Safari's on-device LLM phishing checker (`LLMSafetyChecker`) is not used.

## License

Apache License 2.0. See [LICENSE](LICENSE).
