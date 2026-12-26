//! Blocking HTTP/1.1 client for the Slint app talking to `fcp-api`.
//!
//! Supports `https://` (TLS via rustls, certificate chain + hostname
//! verification enabled) and `http://` for local development endpoints only.
//! Non-local `http://` bases are rejected to prevent accidental cleartext use.
//! Android manifest keeps `usesCleartextTraffic=false`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const IO_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024; // 2 MiB cap for JSON API responses

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedBase {
    scheme: Scheme,
    host: String,
    port: u16,
    host_header: String,
    prefix: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Http,
    Https,
}

#[allow(dead_code)] // kept as stable helper; request() uses parse_base_inner()
pub fn parse_base(base: &str) -> Result<(String, String), String> {
    let p = parse_base_inner(base)?;
    let hostport = format!("{}:{}", p.host, p.port);
    Ok((hostport, p.prefix))
}

fn parse_base_inner(base: &str) -> Result<ParsedBase, String> {
    let trimmed = base.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("FCP_API_BASE kosong".to_string());
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (Scheme::Https, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (Scheme::Http, r)
    } else {
        return Err("FCP_API_BASE harus diawali https:// (atau http:// untuk endpoint lokal)".to_string());
    };
    let (hostport, prefix) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if hostport.is_empty() || hostport.contains('@') || hostport.contains(' ') {
        return Err("FCP_API_BASE tidak valid".to_string());
    }
    let (host, port) = split_host_port(hostport, scheme)?;
    if host.is_empty() || host.contains('/') || host.contains('\\') {
        return Err("FCP_API_BASE tidak valid".to_string());
    }
    if scheme == Scheme::Http && !is_local_dev_host(&host) {
        return Err("Endpoint HTTP non-lokal tidak diizinkan. Gunakan https:// untuk endpoint non-lokal/production.".to_string());
    }
    let default_port = match scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    };
    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    Ok(ParsedBase {
        scheme,
        host,
        port,
        host_header,
        prefix: prefix.trim_end_matches('/').to_string(),
    })
}

fn split_host_port(hostport: &str, scheme: Scheme) -> Result<(String, u16), String> {
    let default_port = match scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    };
    // Bracketed IPv6: [::1]:8080 or [::1]
    if let Some(rest) = hostport.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err("FCP_API_BASE tidak valid".to_string());
        };
        let host = rest[..end].to_string();
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Ok((host, default_port));
        }
        let Some(port_s) = after.strip_prefix(':') else {
            return Err("FCP_API_BASE tidak valid".to_string());
        };
        let port = port_s.parse::<u16>().map_err(|_| "Port FCP_API_BASE tidak valid".to_string())?;
        return Ok((host, port));
    }
    if let Some((h, p)) = hostport.rsplit_once(':') {
        if h.contains(':') {
            // unbracketed IPv6 without port - not supported; require brackets
            return Err("Alamat IPv6 harus memakai format [::1] atau [::1]:port".to_string());
        }
        if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            let port = p.parse::<u16>().map_err(|_| "Port FCP_API_BASE tidak valid".to_string())?;
            return Ok((h.to_string(), port));
        }
    }
    Ok((hostport.to_string(), default_port))
}

fn is_local_dev_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    matches!(h.as_str(), "localhost" | "127.0.0.1" | "::1" | "10.0.2.2")
}

fn resolve(host: &str, port: u16) -> Result<SocketAddr, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("Alamat API tidak dapat di-resolve: {e}"))?
        .collect();
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| "Alamat API tidak menghasilkan satu pun socket".to_string())
}

fn tls_config() -> Result<Arc<ClientConfig>, String> {
    static CFG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CFG.get_or_init(|| {
        #[allow(deprecated)] // ring provider is the intentional crate feature selection
        let provider = rustls::crypto::ring::default_provider();
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let builder = ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("Konfigurasi TLS tidak valid: {e}"))?;
        let config = builder.with_root_certificates(roots).with_no_client_auth();
        Ok(Arc::new(config))
    })
    .clone()
}

fn map_tls_err(e: &rustls::Error) -> String {
    let msg = e.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("certificate")
        || lower.contains("unknownissuer")
        || lower.contains("bad signature")
        || lower.contains("invalid")
        || lower.contains("untrusted")
        || lower.contains("expired")
        || lower.contains("handshake")
    {
        return format!("Validasi/handshake TLS gagal: {msg}");
    }
    format!("Kesalahan TLS: {msg}")
}

fn map_io_err(prefix: &str, e: std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::TimedOut => format!("{prefix}: koneksi habis waktu (timeout)"),
        std::io::ErrorKind::ConnectionRefused => format!("{prefix}: koneksi ditolak server"),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::UnexpectedEof => {
            format!("{prefix}: koneksi terputus")
        }
        _ => format!("{prefix}: {e}"),
    }
}

pub fn request(
    method: &str,
    base: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> Result<HttpResponse, String> {
    request_with_tls_config(method, base, path, token, body, None)
}

fn request_with_tls_config(
    method: &str,
    base: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
    tls_override: Option<Arc<ClientConfig>>,
) -> Result<HttpResponse, String> {
    let parsed = parse_base_inner(base)?;
    let addr = resolve(&parsed.host, parsed.port)?;
    let target = format!("{}{path}", parsed.prefix);

    let tcp = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
        .map_err(|e| format!("Tidak dapat terhubung ke {}:{}: {e}", parsed.host, parsed.port))?;
    let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
    let _ = tcp.set_nodelay(true);

    let body_bytes = body.map(|s| s.as_bytes()).unwrap_or(&[]);
    let mut head = String::with_capacity(256);
    head.push_str(&format!(
        "{method} {target} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nUser-Agent: fcp-app/0.1.0\r\nConnection: close\r\n",
        parsed.host_header
    ));
    if body.is_some() {
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    if let Some(t) = token {
        if !t.is_empty() && !t.contains(['\r', '\n']) {
            head.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
    }
    head.push_str("\r\n");

    let raw = match parsed.scheme {
        Scheme::Http => {
            let mut stream = tcp;
            stream
                .write_all(head.as_bytes())
                .and_then(|_| stream.write_all(body_bytes))
                .and_then(|_| stream.flush())
                .map_err(|e| map_io_err("Gagal mengirim permintaan", e))?;
            let mut raw = Vec::new();
            read_to_end_limited(&mut stream, &mut raw, MAX_RESPONSE_BYTES)
                .map_err(|e| map_io_err("Gagal membaca respons", e))?;
            raw
        }
        Scheme::Https => {
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|_| "Nama host TLS tidak valid".to_string())?;
            let config = match tls_override {
                Some(c) => c,
                None => tls_config()?,
            };
            let conn = ClientConnection::new(config, server_name)
                .map_err(|e| map_tls_err(&e))?;
            let mut tls = StreamOwned::new(conn, tcp);
            // Complete handshake + write request.
            tls.write_all(head.as_bytes())
                .and_then(|_| tls.write_all(body_bytes))
                .and_then(|_| tls.flush())
                .map_err(map_tls_write_err)?;
            let mut raw = Vec::new();
            // read_to_end may return UnexpectedEof when peer closes without close_notify;
            // tolerate that after we have received a complete HTTP response.
            loop {
                let mut buf = [0u8; 8192];
                match tls.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let next = raw.len().checked_add(n).unwrap_or(usize::MAX);
                        if next > MAX_RESPONSE_BYTES {
                            return Err("Respons server terlalu besar".to_string());
                        }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => break,
                    Err(e) => return Err(map_tls_read_err(e)),
                }
            }
            raw
        }
    };

    let (head_len, body_start) = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, i + 4))
        .ok_or_else(|| "Respons HTTP tidak valid".to_string())?;
    let head_text = String::from_utf8_lossy(&raw[..head_len]).to_string();
    let raw_body = &raw[body_start..];
    let mut lines = head_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "Status HTTP tidak valid".to_string())?;

    let mut chunked = false;
    for line in lines {
        let lower = line.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("transfer-encoding:") {
            chunked = v.contains("chunked");
        }
    }
    let body = if chunked {
        decode_chunked(raw_body)?
    } else {
        String::from_utf8_lossy(raw_body).into_owned()
    };
    Ok(HttpResponse { status, body })
}

fn map_tls_write_err(e: std::io::Error) -> String {
    if let Some(tls) = e.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
        return map_tls_err(tls);
    }
    map_io_err("Gagal mengirim permintaan TLS", e)
}

fn map_tls_read_err(e: std::io::Error) -> String {
    if let Some(tls) = e.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
        return map_tls_err(tls);
    }
    map_io_err("Gagal membaca respons TLS", e)
}

fn read_to_end_limited<R: Read>(reader: &mut R, out: &mut Vec<u8>, limit: usize) -> std::io::Result<()> {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                let next = out.len().checked_add(n).unwrap_or(usize::MAX);
                if next > limit {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "response too large"));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if !out.is_empty()
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::UnexpectedEof
                    ) =>
            {
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    }
}

fn decode_chunked(mut input: &[u8]) -> Result<String, String> {
    let mut out: Vec<u8> = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err("Chunked body terpotong".to_string());
        };
        let size_line = String::from_utf8_lossy(&input[..pos]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| "Ukuran chunk tidak valid".to_string())?;
        let rest = &input[pos + 2..];
        if size == 0 {
            break;
        }
        let needed = size.checked_add(2).ok_or_else(|| "Ukuran chunk tidak valid".to_string())?;
        if rest.len() < needed {
            return Err("Chunked body tidak lengkap".to_string());
        }
        let next = out.len().checked_add(size).unwrap_or(usize::MAX);
        if next > MAX_RESPONSE_BYTES {
            return Err("Respons server terlalu besar".to_string());
        }
        out.extend_from_slice(&rest[..size]);
        input = &rest[size + 2..];
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn parse_https_base() {
        let (hp, prefix) = parse_base("https://api.example.com").unwrap();
        assert_eq!(hp, "api.example.com:443");
        assert_eq!(prefix, "");
    }

    #[test]
    fn parse_https_base_with_port_and_prefix() {
        let (hp, prefix) = parse_base("https://api.example.com:8443/v1/").unwrap();
        assert_eq!(hp, "api.example.com:8443");
        assert_eq!(prefix, "/v1");
    }

    #[test]
    fn parse_http_localhost_allowed() {
        let (hp, _) = parse_base("http://127.0.0.1:8080").unwrap();
        assert_eq!(hp, "127.0.0.1:8080");
    }

    #[test]
    fn parse_http_emulator_allowed() {
        let (hp, _) = parse_base("http://10.0.2.2:8080").unwrap();
        assert_eq!(hp, "10.0.2.2:8080");
    }

    #[test]
    fn parse_http_non_local_rejected() {
        let err = parse_base("http://api.example.com").unwrap_err();
        assert!(err.contains("https://"));
    }

    #[test]
    fn parse_rejects_unknown_scheme() {
        assert!(parse_base("ftp://example.com").is_err());
    }

    fn test_server_config(san_dns: Option<&str>, san_ip: Option<std::net::IpAddr>) -> (Arc<rustls::ServerConfig>, rustls::RootCertStore) {
        let mut ca_params = rcgen::CertificateParams::new(vec![]);
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(rcgen::DnType::CommonName, "FCP Test CA");
        let ca = rcgen::Certificate::from_params(ca_params).unwrap();
        let ca_der = ca.serialize_der().unwrap();

        let mut srv_params = rcgen::CertificateParams::new(vec![]);
        if let Some(dns) = san_dns {
            srv_params.subject_alt_names.push(rcgen::SanType::DnsName(dns.into()));
            srv_params.distinguished_name.push(rcgen::DnType::CommonName, dns);
        }
        if let Some(ip) = san_ip {
            srv_params.subject_alt_names.push(rcgen::SanType::IpAddress(ip));
            if san_dns.is_none() {
                srv_params.distinguished_name.push(rcgen::DnType::CommonName, ip.to_string());
            }
        }
        let srv = rcgen::Certificate::from_params(srv_params).unwrap();
        let srv_der = srv.serialize_der_with_signer(&ca).unwrap();
        let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(srv.serialize_private_key_der()).into();

        let cert_chain = vec![rustls::pki_types::CertificateDer::from(srv_der)];
        #[allow(deprecated)] // ring provider is the intentional crate feature selection
        let provider = rustls::crypto::ring::default_provider();
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls::pki_types::CertificateDer::from(ca_der)).unwrap();
        (Arc::new(server_cfg), roots)
    }

    fn client_cfg(roots: rustls::RootCertStore) -> Arc<ClientConfig> {
        #[allow(deprecated)] // ring provider is the intentional crate feature selection
        let provider = rustls::crypto::ring::default_provider();
        Arc::new(
            ClientConfig::builder_with_provider(provider.into())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    fn spawn_https_one_shot(server_cfg: Arc<rustls::ServerConfig>, body: &'static str, status: u16) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(server_cfg).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 4096];
            let _ = tls.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
        });
        format!("https://127.0.0.1:{}", addr.port())
    }

    #[test]
    fn https_valid_cert_works() {
        let (server_cfg, roots) = test_server_config(None, Some("127.0.0.1".parse().unwrap()));
        let base = spawn_https_one_shot(server_cfg, r#"{"status":"ok"}"#, 200);
        let res = request_with_tls_config("GET", &base, "/healthz", None, None, Some(client_cfg(roots))).unwrap();
        assert_eq!(res.status, 200);
        assert!(res.body.contains("ok"));
    }

    #[test]
    fn https_invalid_cert_is_rejected() {
        let (server_cfg, _roots) = test_server_config(None, Some("127.0.0.1".parse().unwrap()));
        let base = spawn_https_one_shot(server_cfg, r#"{"status":"ok"}"#, 200);
        // Use default webpki roots (does not trust our test CA) => must fail.
        let err = request("GET", &base, "/healthz", None, None).unwrap_err();
        let lower = err.to_ascii_lowercase();
        assert!(lower.contains("tls") || lower.contains("sertifikat") || lower.contains("certificate") || lower.contains("handshake") || lower.contains("validasi"), "unexpected err: {err}");
    }

    #[test]
    fn https_hostname_mismatch_is_rejected() {
        // Cert is for "localhost" but we connect via 127.0.0.1.
        let (server_cfg, roots) = test_server_config(Some("localhost"), None);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(server_cfg).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 1024];
            let _ = tls.read(&mut buf);
        });
        let base = format!("https://127.0.0.1:{}", addr.port());
        let err = request_with_tls_config("GET", &base, "/healthz", None, None, Some(client_cfg(roots))).unwrap_err();
        let lower = err.to_ascii_lowercase();
        assert!(lower.contains("tls") || lower.contains("sertifikat") || lower.contains("certificate") || lower.contains("dns") || lower.contains("name"));
    }

    #[test]
    fn https_connection_failure_is_reported() {
        // Port 1 on localhost should fail quickly with connection refused/denied.
        let err = request("GET", "https://localhost:1", "/healthz", None, None).unwrap_err();
        assert!(!err.trim().is_empty());
    }

    #[test]
    fn oversized_response_is_rejected() {
        struct BigReader { remaining: usize }
        impl Read for BigReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.remaining == 0 { return Ok(0); }
                let n = buf.len().min(self.remaining);
                for b in &mut buf[..n] { *b = b'A'; }
                self.remaining -= n;
                Ok(n)
            }
        }
        let mut out = Vec::new();
        let err = read_to_end_limited(&mut BigReader { remaining: MAX_RESPONSE_BYTES + 10 }, &mut out, MAX_RESPONSE_BYTES).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn exact_limit_response_is_accepted() {
        struct BigReader { remaining: usize }
        impl Read for BigReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.remaining == 0 { return Ok(0); }
                let n = buf.len().min(self.remaining);
                for b in &mut buf[..n] { *b = b'B'; }
                self.remaining -= n;
                Ok(n)
            }
        }
        let mut out = Vec::new();
        read_to_end_limited(&mut BigReader { remaining: MAX_RESPONSE_BYTES }, &mut out, MAX_RESPONSE_BYTES).unwrap();
        assert_eq!(out.len(), MAX_RESPONSE_BYTES);
    }

    #[test]
    fn chunked_decode_rejects_oversized_total() {
        // Two chunks whose decoded total exceeds MAX_RESPONSE_BYTES.
        let chunk = "A".repeat(1024);
        let mut raw = String::new();
        let mut total = 0usize;
        while total <= MAX_RESPONSE_BYTES {
            raw.push_str(&format!("{:x}\r\n{}\r\n", chunk.len(), chunk));
            total += chunk.len();
        }
        raw.push_str("0\r\n\r\n");
        let err = decode_chunked(raw.as_bytes()).unwrap_err();
        assert!(err.contains("terlalu besar"));
    }

    #[test]
    fn invalid_content_length_is_ignored_safely() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let body = r#"{"ok":true}"#;
            // Invalid Content-Length; client should still read to EOF and return body.
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: nope\r\nConnection: close\r\n\r\n{}",
                body
            );
            let _ = tcp.write_all(resp.as_bytes());
            let _ = tcp.flush();
        });
        let base = format!("http://127.0.0.1:{}", addr.port());
        let res = request("GET", &base, "/healthz", None, None).unwrap();
        assert_eq!(res.status, 200);
        assert!(res.body.contains("\"ok\":true"));
    }

    #[test]
    fn http_normal_response_works() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = tcp.read(&mut buf);
            let body = r#"{"status":"ok"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(), body
            );
            let _ = tcp.write_all(resp.as_bytes());
            let _ = tcp.flush();
        });
        let base = format!("http://127.0.0.1:{}", addr.port());
        let res = request("GET", &base, "/healthz", None, None).unwrap();
        assert_eq!(res.status, 200);
        assert_eq!(res.body, r#"{"status":"ok"}"#);
    }
}
