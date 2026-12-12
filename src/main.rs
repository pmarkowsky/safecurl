mod quarantine;
mod ssb;

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use url::Url;

/// Exit codes. 0-99 mirror curl where they overlap (6 DNS, 22 --fail, 23 write, 35 TLS,
/// 47 redirects, 60 certificate); the Safe Browsing ones are our own.
const EXIT_BLOCKED: u8 = 100;
const EXIT_CHECK_FAILED: u8 = 101;
const EXIT_FAIL: u8 = 22;
const EXIT_TOO_MANY_REDIRECTS: u8 = 47;
const EXIT_DNS: u8 = 6;
const EXIT_TLS: u8 = 35;
const EXIT_TLS_CERT: u8 = 60;
const EXIT_WRITE: u8 = 23;
const EXIT_OTHER: u8 = 1;
const EXIT_UNSUPPORTED_PROTOCOL: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_URL_MALFORMAT: u8 = 3;

/// The schemes --proto and --proto-redir allow.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Protocols(u8);

impl Protocols {
    const NONE: Self = Self(0);
    const HTTP: Self = Self(1);
    const HTTPS: Self = Self(2);
    const ALL: Self = Self(3);

    fn allows(self, scheme: &str) -> bool {
        match scheme {
            "http" => self.0 & Self::HTTP.0 != 0,
            "https" => self.0 & Self::HTTPS.0 != 0,
            _ => false,
        }
    }
}

/// curl's --proto syntax: comma-separated protocols, each with an optional
/// "+" (add, the default), "-" (remove) or "=" (allow only these). "all"
/// names every protocol. Unknown protocols are ignored with a warning.
fn parse_protocols(spec: &str) -> Result<Protocols, String> {
    let mut allowed = Protocols::ALL;
    for token in spec.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let (op, name) = match token.as_bytes()[0] {
            op @ (b'+' | b'-' | b'=') => (op, &token[1..]),
            _ => (b'+', token),
        };
        let set = match name.to_ascii_lowercase().as_str() {
            "all" => Protocols::ALL,
            "http" => Protocols::HTTP,
            "https" => Protocols::HTTPS,
            _ => {
                eprintln!("safecurl: warning: unrecognized protocol '{name}'");
                Protocols::NONE
            }
        };
        allowed = match op {
            b'=' => set,
            b'-' => Protocols(allowed.0 & !set.0),
            _ => Protocols(allowed.0 | set.0),
        };
    }
    Ok(allowed)
}

/// curl, but every URL (including each redirect hop) is checked against
/// Safari's Safe Browsing service before any request is sent.
#[derive(Parser)]
#[command(version, disable_help_flag = true)]
struct Args {
    /// URL to fetch. A URL without a scheme gets http://, as in curl.
    url: String,

    /// Request method.
    #[arg(short = 'X', long = "request")]
    method: Option<String>,

    /// Extra header, "Name: value". Repeatable.
    #[arg(short = 'H', long = "header")]
    headers: Vec<String>,

    /// Request body. "@file" reads a file, "@-" reads stdin. Repeats join with '&'.
    #[arg(short = 'd', long = "data")]
    data: Vec<String>,

    /// User-Agent header.
    #[arg(short = 'A', long = "user-agent")]
    user_agent: Option<String>,

    /// Follow redirects, checking each new URL first.
    #[arg(short = 'L', long)]
    location: bool,

    /// Maximum redirects to follow with -L.
    #[arg(long, default_value_t = 50)]
    max_redirs: u32,

    /// Include response headers in the output.
    #[arg(short = 'i', long)]
    include: bool,

    /// Send HEAD and print only the headers.
    #[arg(short = 'I', long)]
    head: bool,

    /// Write the body to FILE instead of stdout.
    #[arg(short = 'o', long)]
    output: Option<String>,

    /// Exit 22 without printing the body on HTTP status 400 or higher.
    #[arg(short = 'f', long)]
    fail: bool,

    /// Print nothing to stderr except blocks.
    #[arg(short = 's', long)]
    silent: bool,

    /// Print Safe Browsing verdicts and request details to stderr.
    #[arg(short = 'v', long)]
    verbose: bool,

    /// Seconds to wait for the whole transfer.
    #[arg(short = 'm', long = "max-time")]
    max_time: Option<f64>,

    /// Allow TLS 1.2. The default is TLS 1.3 only.
    #[arg(long = "tlsv1.2")]
    tlsv1_2: bool,

    /// Require TLS 1.3 (the default; accepted for curl compatibility).
    #[arg(long = "tlsv1.3", conflicts_with = "tlsv1_2")]
    tlsv1_3: bool,

    /// Check the URL and print the verdict; don't fetch it.
    #[arg(long)]
    check_only: bool,

    /// Fetch anyway when the Safe Browsing lookup itself fails.
    #[arg(long)]
    fail_open: bool,

    /// Seconds to wait for each Safe Browsing lookup.
    #[arg(long, default_value_t = 30.0)]
    check_timeout: f64,

    /// Protocols to allow, in curl's syntax. "all" also allows HTTP.
    #[arg(long, value_name = "PROTOCOLS", value_parser = parse_protocols, default_value = "=https")]
    proto: Protocols,

    /// Protocols to allow on redirects with -L. --proto also applies.
    #[arg(long, value_name = "PROTOCOLS", value_parser = parse_protocols, default_value = "all")]
    proto_redir: Protocols,

    /// Key exchange groups to offer, most preferred first, separated by ':'.
    /// Example: X25519MLKEM768:P-384. The default prefers X25519MLKEM768.
    #[arg(long, value_name = "LIST", value_parser = parse_curves)]
    curves: Option<Curves>,

    /// Print help.
    #[arg(short = 'h', long, action = clap::ArgAction::Help)]
    help: Option<bool>,
}

struct Fail(u8, String);

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Self {
        Fail(EXIT_OTHER, e.to_string())
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail(code, msg)) => {
            if !args.silent || code == EXIT_BLOCKED {
                eprintln!("safecurl: {msg}");
            }
            ExitCode::from(code)
        }
    }
}

/// A URL without a scheme gets http:// as in curl, or https:// when --proto
/// does not allow http.
fn parse_url(raw: &str, proto: Protocols) -> Result<Url, Fail> {
    let with_scheme = if raw.contains("://") {
        raw.to_string()
    } else if proto.allows("http") {
        format!("http://{raw}")
    } else {
        format!("https://{raw}")
    };
    let url =
        Url::parse(&with_scheme).map_err(|e| Fail(EXIT_USAGE, format!("bad URL {raw}: {e}")))?;
    match url.scheme() {
        "http" | "https" => Ok(url),
        s => Err(Fail(EXIT_USAGE, format!("unsupported scheme {s}"))),
    }
}

fn allow_scheme(url: &Url, allowed: Protocols, flag: &str) -> Result<(), Fail> {
    if allowed.allows(url.scheme()) {
        return Ok(());
    }
    Err(Fail(
        EXIT_UNSUPPORTED_PROTOCOL,
        format!("{url}: protocol {} is not allowed by {flag}", url.scheme()),
    ))
}

/// A user name in a URL hides the real host, as in https://bank.example@evil.example.
/// The message leaves out the URL, so a password in it is not printed.
fn reject_user_info(url: &Url) -> Result<(), Fail> {
    if url.username().is_empty() && url.password().is_none() {
        return Ok(());
    }
    Err(Fail(
        EXIT_URL_MALFORMAT,
        format!(
            "refusing a URL with a user name or password (host {})",
            url.host_str().unwrap_or("")
        ),
    ))
}

/// The checks every URL must pass before Safe Browsing sees it.
fn vet(url: &Url, args: &Args, redirect: bool) -> Result<(), Fail> {
    reject_user_info(url)?;
    allow_scheme(url, args.proto, "--proto")?;
    if redirect {
        allow_scheme(url, args.proto_redir, "--proto-redir")?;
    }
    Ok(())
}

fn check(checker: &ssb::Checker, url: &Url, args: &Args) -> Result<(), Fail> {
    let verdict = match checker.check(url.as_str()) {
        Ok(v) => v,
        Err(e) if args.fail_open => {
            if !args.silent {
                eprintln!(
                    "safecurl: warning: Safe Browsing check failed, continuing (--fail-open): {e}"
                );
            }
            return Ok(());
        }
        Err(e) => {
            return Err(Fail(
                EXIT_CHECK_FAILED,
                format!("Safe Browsing check failed for {url}: {e}"),
            ));
        }
    };

    if args.verbose || args.check_only {
        let labels = verdict.threats.labels();
        let summary = if labels.is_empty() {
            "clean".to_string()
        } else {
            format!("UNSAFE ({})", labels.join(", "))
        };
        let line = format!("{url}  {summary}");
        if args.check_only {
            println!("{line}")
        } else {
            eprintln!("* safe browsing: {line}")
        }
        for p in &verdict.providers {
            let l = p.threats.labels();
            let detail = if l.is_empty() {
                "no match".to_string()
            } else {
                l.join(", ")
            };
            let line = format!("  {}: {detail}", p.provider);
            if args.check_only {
                println!("{line}")
            } else {
                eprintln!("*{line}")
            }
        }
    }

    if verdict.threats.is_unsafe() {
        return Err(Fail(
            EXIT_BLOCKED,
            format!(
                "blocked {url}: Safe Browsing flags it as {}",
                verdict.threats.labels().join(", ")
            ),
        ));
    }
    Ok(())
}

fn read_body(args: &Args) -> Result<Option<Vec<u8>>, Fail> {
    if args.data.is_empty() {
        return Ok(None);
    }
    let mut parts = Vec::new();
    for d in &args.data {
        let part = match d.strip_prefix('@') {
            Some("-") => {
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf)?;
                buf
            }
            Some(path) => std::fs::read(path)
                .map_err(|e| Fail(EXIT_OTHER, format!("can't read {path}: {e}")))?,
            None => d.as_bytes().to_vec(),
        };
        parts.push(part);
    }
    Ok(Some(parts.join(&b'&')))
}

fn run(args: &Args) -> Result<(), Fail> {
    let mut url = parse_url(&args.url, args.proto)?;
    vet(&url, args, false)?;
    let origin_url = url.clone();
    let checker = ssb::Checker::new(Duration::from_secs_f64(args.check_timeout));
    let checker = match checker {
        Ok(c) => Some(c),
        Err(e) if args.fail_open && !args.check_only => {
            if !args.silent {
                eprintln!("safecurl: warning: {e}; continuing unchecked (--fail-open)");
            }
            None
        }
        Err(e) => return Err(Fail(EXIT_CHECK_FAILED, e)),
    };

    if args.check_only {
        return check(checker.as_ref().unwrap(), &url, args);
    }

    let mut body = read_body(args)?;
    let mut method = match (&args.method, args.head, &body) {
        (Some(m), _, _) => m.to_uppercase(),
        (None, true, _) => "HEAD".into(),
        (None, false, Some(_)) => "POST".into(),
        (None, false, None) => "GET".into(),
    };

    let mut builder = ureq::AgentBuilder::new()
        .tls_config(tls_config(args)?)
        .redirects(0)
        .user_agent(
            args.user_agent
                .as_deref()
                .unwrap_or(concat!("safecurl/", env!("CARGO_PKG_VERSION"))),
        );
    if let Some(t) = args.max_time {
        builder = builder.timeout(Duration::from_secs_f64(t));
    }
    let agent = builder.build();

    let mut redirects = 0;
    let response = loop {
        if let Some(checker) = &checker {
            check(checker, &url, args)?;
        }

        let mut req = agent.request(&method, url.as_str());
        for h in &args.headers {
            let (name, value) = h.split_once(':').ok_or_else(|| {
                Fail(
                    EXIT_USAGE,
                    format!("bad header {h:?}, want \"Name: value\""),
                )
            })?;
            req = req.set(name.trim(), value.trim());
        }
        let has_content_type = args
            .headers
            .iter()
            .any(|h| h.to_ascii_lowercase().starts_with("content-type:"));
        if body.is_some() && !has_content_type {
            req = req.set("Content-Type", "application/x-www-form-urlencoded");
        }
        if args.verbose {
            eprintln!("> {method} {url}");
        }

        let result = match &body {
            Some(b) => req.send_bytes(b),
            None => req.call(),
        };
        let resp = match result {
            Ok(r) | Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(Fail(transport_exit_code(&e), e.to_string())),
        };

        let status = resp.status();
        let location = resp.header("location").map(str::to_owned);
        match location {
            Some(loc) if args.location && (300..400).contains(&status) => {
                redirects += 1;
                if redirects > args.max_redirs {
                    return Err(Fail(
                        EXIT_TOO_MANY_REDIRECTS,
                        format!("more than {} redirects", args.max_redirs),
                    ));
                }
                if args.include {
                    write_headers(&resp, &mut io::stdout())?;
                }
                url = url
                    .join(&loc)
                    .map_err(|e| Fail(EXIT_OTHER, format!("bad redirect Location {loc:?}: {e}")))?;
                vet(&url, args, true)?;
                // Same rewrite curl and browsers do.
                if status == 303 || ((status == 301 || status == 302) && method == "POST") {
                    if method != "HEAD" {
                        method = "GET".into();
                    }
                    body = None;
                }
                if args.verbose {
                    eprintln!("* redirect {status} -> {url}");
                }
            }
            _ => break resp,
        }
    };

    let status = response.status();
    if args.verbose {
        eprintln!("< {} {}", status, response.status_text());
    }
    if args.fail && status >= 400 {
        return Err(Fail(
            EXIT_FAIL,
            format!("the requested URL returned error: {status}"),
        ));
    }

    let mut out: Box<dyn Write> = match &args.output {
        Some(path) => {
            let file = File::create(path)
                .map_err(|e| Fail(EXIT_OTHER, format!("can't write {path}: {e}")))?;
            // Quarantine before writing, so a partial download is marked too.
            // Skip /dev/null and other non-regular files.
            if file.metadata()?.is_file()
                && let Err(e) = quarantine::mark(Path::new(path), &url, &origin_url)
            {
                let _ = std::fs::remove_file(path);
                return Err(Fail(EXIT_WRITE, format!("can't quarantine {path}: {e}")));
            }
            Box::new(file)
        }
        None => Box::new(io::stdout().lock()),
    };
    if args.include || args.head {
        write_headers(&response, &mut out)?;
    }
    if method != "HEAD" {
        io::copy(&mut response.into_reader(), &mut out)?;
    }
    out.flush()?;
    Ok(())
}

/// curl's codes: 6 for DNS, 60 for a bad peer certificate, 35 for other TLS failures.
fn transport_exit_code(e: &ureq::Error) -> u8 {
    if e.kind() == ureq::ErrorKind::Dns {
        return EXIT_DNS;
    }
    let mut source = std::error::Error::source(e);
    while let Some(s) = source {
        // io::Error::source() skips the wrapped error, so look inside it too.
        let tls = s.downcast_ref::<rustls::Error>().or_else(|| {
            s.downcast_ref::<io::Error>()?
                .get_ref()?
                .downcast_ref::<rustls::Error>()
        });
        match tls {
            Some(rustls::Error::InvalidCertificate(_)) => return EXIT_TLS_CERT,
            Some(_) => return EXIT_TLS,
            None => source = s.source(),
        }
    }
    // Any other failure during the handshake, such as a reset (ureq's message, rtls.rs).
    if let ureq::Error::Transport(t) = e
        && t.message() == Some("tls connection init failed")
    {
        return EXIT_TLS;
    }
    EXIT_OTHER
}

fn tls_config(args: &Args) -> Result<Arc<rustls::ClientConfig>, Fail> {
    let versions: &[&rustls::SupportedProtocolVersion] = if args.tlsv1_2 {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13]
    };
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if let Some(Curves(groups)) = &args.curves {
        provider.kx_groups = groups.clone();
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|e| Fail(EXIT_USAGE, format!("bad TLS settings: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Key exchange groups for --curves, in the order the client prefers them.
#[derive(Clone)]
struct Curves(Vec<&'static dyn rustls::crypto::SupportedKxGroup>);

/// curl's --curves syntax: a colon-separated list, most preferred first.
/// Takes OpenSSL's names and the common aliases, in any case.
fn parse_curves(spec: &str) -> Result<Curves, String> {
    use rustls::crypto::aws_lc_rs::kx_group as g;
    let mut groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = Vec::new();
    for name in spec.split(':').map(str::trim).filter(|n| !n.is_empty()) {
        let group = match name.to_ascii_lowercase().as_str() {
            "x25519mlkem768" => g::X25519MLKEM768,
            "secp256r1mlkem768" => g::SECP256R1MLKEM768,
            "mlkem768" => g::MLKEM768,
            "mlkem1024" => g::MLKEM1024,
            "x25519" => g::X25519,
            "p-256" | "secp256r1" | "prime256v1" => g::SECP256R1,
            "p-384" | "secp384r1" => g::SECP384R1,
            _ => {
                return Err(format!(
                    "unknown curve {name:?}; known: X25519MLKEM768, SecP256r1MLKEM768, \
                     MLKEM768, MLKEM1024, X25519, P-256, P-384"
                ));
            }
        };
        if !groups.iter().any(|g| g.name() == group.name()) {
            groups.push(group);
        }
    }
    if groups.is_empty() {
        return Err("no curves listed".into());
    }
    Ok(Curves(groups))
}

fn write_headers(resp: &ureq::Response, out: &mut dyn Write) -> io::Result<()> {
    write!(
        out,
        "{} {} {}\r\n",
        resp.http_version(),
        resp.status(),
        resp.status_text()
    )?;
    for name in resp.headers_names() {
        for value in resp.all(&name) {
            write!(out, "{name}: {value}\r\n")?;
        }
    }
    write!(out, "\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(spec: &str) -> Vec<String> {
        let Ok(Curves(groups)) = parse_curves(spec) else {
            panic!("{spec} rejected");
        };
        groups.iter().map(|g| format!("{:?}", g.name())).collect()
    }

    #[test]
    fn curves_keep_order_and_accept_aliases() {
        assert_eq!(
            names("X25519MLKEM768:P-384"),
            ["X25519MLKEM768", "secp384r1"]
        );
        assert_eq!(names("P-384:X25519MLKEM768")[0], "secp384r1");
        assert_eq!(names("secp384r1"), ["secp384r1"]);
        assert_eq!(names("prime256v1:p-256"), ["secp256r1"]);
        assert_eq!(names("x25519"), ["X25519"]);
        assert_eq!(
            names("SecP256r1MLKEM768:MLKEM768:MLKEM1024"),
            ["secp256r1MLKEM768", "MLKEM768", "MLKEM1024"]
        );
    }

    #[test]
    fn curves_reject_unknown_and_empty() {
        let Err(msg) = parse_curves("P-384:P-999") else {
            panic!("unknown curve accepted");
        };
        assert!(msg.contains("P-999"), "{msg}");
        assert!(parse_curves("").is_err());
    }

    #[test]
    fn curves_default_to_provider_order() {
        let args = Args::try_parse_from(["safecurl", "x"]).unwrap();
        assert!(args.curves.is_none());
    }

    fn p(spec: &str) -> Protocols {
        parse_protocols(spec).unwrap()
    }

    #[test]
    fn proto_syntax_matches_curl() {
        assert_eq!(p("=https"), Protocols::HTTPS);
        assert_eq!(p("-http"), Protocols::HTTPS);
        assert_eq!(p("-all,https"), Protocols::HTTPS);
        assert_eq!(p("=http,https"), Protocols::ALL);
        assert_eq!(p("=http,+https"), Protocols::ALL);
        assert_eq!(p("all"), Protocols::ALL);
        assert_eq!(p("-all"), Protocols::NONE);
        assert_eq!(p("=HTTPS"), Protocols::HTTPS);
        // Unknown protocols are ignored, as in curl.
        assert_eq!(p("=https,ftp"), Protocols::HTTPS);
        assert_eq!(p("=ftp"), Protocols::NONE);
    }

    #[test]
    fn proto_allows_scheme() {
        let url = Url::parse("http://example.com/").unwrap();
        assert!(allow_scheme(&url, Protocols::ALL, "--proto").is_ok());
        let Err(Fail(code, msg)) = allow_scheme(&url, Protocols::HTTPS, "--proto") else {
            panic!("http allowed by =https");
        };
        assert_eq!(code, EXIT_UNSUPPORTED_PROTOCOL);
        assert!(msg.contains("--proto"), "{msg}");
    }

    #[test]
    fn proto_defaults_to_https_only() {
        let args = Args::try_parse_from(["safecurl", "example.com"]).unwrap();
        assert_eq!(args.proto, Protocols::HTTPS);
        assert_eq!(args.proto_redir, Protocols::ALL);
        let args = Args::try_parse_from(["safecurl", "--proto", "all", "x"]).unwrap();
        assert_eq!(args.proto, Protocols::ALL);
    }

    #[test]
    fn guessed_scheme_follows_proto() {
        let url = |raw, proto| parse_url(raw, proto).ok().unwrap().to_string();
        assert_eq!(url("example.com", Protocols::HTTPS), "https://example.com/");
        assert_eq!(url("example.com", Protocols::ALL), "http://example.com/");
        assert_eq!(url("example.com", Protocols::HTTP), "http://example.com/");
        assert_eq!(
            url("http://example.com", Protocols::HTTPS),
            "http://example.com/"
        );
    }

    #[test]
    fn rejects_user_info() {
        for raw in [
            "https://user@example.com/",
            "https://user:secret@example.com/",
            "https://:secret@example.com/",
            "https://google.com@evil.example/",
        ] {
            let url = Url::parse(raw).unwrap();
            let Err(Fail(code, msg)) = reject_user_info(&url) else {
                panic!("{raw} accepted");
            };
            assert_eq!(code, EXIT_URL_MALFORMAT);
            assert!(!msg.contains("secret"), "message leaks the password: {msg}");
        }
        let url = Url::parse("https://example.com/a@b?c=d@e").unwrap();
        assert!(reject_user_info(&url).is_ok());
    }
}
