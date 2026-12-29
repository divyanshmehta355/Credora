use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::crypto::b64_encode;

const MAX_FAVICON_BYTES: usize = 128 * 1024; // 128 KiB
const MAX_HTML_BYTES: usize = 128 * 1024;
const MAX_REDIRECTS: usize = 3;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

// Common developer provider names -> canonical domain when no explicit URL is saved.
const PROVIDER_DOMAINS: &[(&str, &str)] = &[
    ("neon", "neon.tech"),
    ("github", "github.com"),
    ("gitlab", "gitlab.com"),
    ("supabase", "supabase.com"),
    ("aws", "aws.amazon.com"),
    ("amazon web services", "aws.amazon.com"),
    ("azure", "azure.microsoft.com"),
    ("google cloud", "cloud.google.com"),
    ("gcp", "cloud.google.com"),
    ("cloudflare", "cloudflare.com"),
    ("digitalocean", "digitalocean.com"),
    ("docker", "docker.com"),
    ("docker hub", "hub.docker.com"),
    ("postgresql", "postgresql.org"),
    ("postgres", "postgresql.org"),
    ("mongodb", "mongodb.com"),
    ("mysql", "mysql.com"),
    ("redis", "redis.io"),
    ("sqlite", "sqlite.org"),
    ("openai", "openai.com"),
    ("stripe", "stripe.com"),
    ("vercel", "vercel.com"),
    ("planetscale", "planetscale.com"),
    ("render", "render.com"),
    ("railway", "railway.app"),
    ("sentry", "sentry.io"),
    ("firebase", "firebase.google.com"),
    ("linear", "linear.app"),
    ("slack", "slack.com"),
    ("figma", "figma.com"),
    ("datadog", "datadoghq.com"),
    ("twilio", "twilio.com"),
    ("resend", "resend.com"),
    ("clerk", "clerk.com"),
    ("auth0", "auth0.com"),
];

pub fn resolve_target_domain(provider: &str, url: &str, name: &str) -> Option<String> {
    if let Some(host) = extract_host_from_url(url) {
        if validate_public_https_host(&host) {
            return Some(host);
        }
    }

    let p = provider.trim().to_lowercase();
    if !p.is_empty() {
        for (key, domain) in PROVIDER_DOMAINS {
            if p == *key || p.contains(key) {
                return Some((*domain).to_string());
            }
        }
        if let Some(host) = extract_host_from_url(&p) {
            if validate_public_https_host(&host) {
                return Some(host);
            }
        }
    }

    let n = name.trim().to_lowercase();
    if !n.is_empty() {
        for (key, domain) in PROVIDER_DOMAINS {
            if n.split(|c: char| !c.is_alphanumeric()).any(|w| w == *key) {
                return Some((*domain).to_string());
            }
        }
    }

    None
}

pub fn extract_host_from_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else if trimmed.contains("://") {
        return None;
    } else {
        trimmed
    };
    let authority = without_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    if host_port.starts_with('[') {
        return None; // Reject IPv6 literals.
    }
    let host = host_port.split(':').next()?.trim().trim_end_matches('.').to_lowercase();
    if host.is_empty() {
        return None;
    }
    Some(host)
}

pub fn validate_public_https_host(host: &str) -> bool {
    let h = host.trim().to_lowercase();
    if h.is_empty() || h.len() > 253 || !h.contains('.') {
        return false;
    }
    if h.parse::<IpAddr>().is_ok() {
        return false; // Reject raw IPv4/IPv6 addresses (SSRF guard).
    }
    if !h
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return false;
    }
    if h.starts_with('.') || h.starts_with('-') || h.contains("..") {
        return false;
    }
    let blocked_suffixes = [".local", ".localhost", ".internal", ".lan", ".home", ".arpa"];
    h != "localhost" && !blocked_suffixes.iter().any(|s| h.ends_with(s))
}

/// Validates raster image magic bytes only (rejects HTML, SVG, scripts, etc.).
pub fn detect_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 4 {
        return None;
    }
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("image/png");
    }
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        return Some("image/x-icon");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

pub fn extract_icon_href(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0;
    let mut best: Option<(u8, String)> = None;

    while let Some(rel_pos) = lower[cursor..].find("<link") {
        let start = cursor + rel_pos;
        let Some(end_rel) = lower[start..].find('>') else {
            break;
        };
        let end = start + end_rel + 1;
        let tag = &html[start..end];
        let tag_lower = &lower[start..end];
        cursor = end;

        let Some(rel_val) = extract_attr(tag, tag_lower, "rel") else {
            continue;
        };
        let rel_l = rel_val.to_ascii_lowercase();
        let priority = if rel_l.contains("apple-touch-icon") {
            3
        } else if rel_l.contains("shortcut icon") || rel_l.split_whitespace().any(|t| t == "icon") {
            2
        } else {
            continue;
        };

        let Some(href) = extract_attr(tag, tag_lower, "href") else {
            continue;
        };
        let href = href.trim();
        if href.is_empty() || href.to_ascii_lowercase().ends_with(".svg") {
            continue;
        }
        if best.as_ref().map(|(p, _)| priority > *p).unwrap_or(true) {
            best = Some((priority, href.to_string()));
        }
    }

    best.map(|(_, h)| h)
}

fn extract_attr(tag: &str, tag_lower: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=");
    let pos = tag_lower.find(&needle)?;
    let rest = tag[pos + needle.len()..].trim_start();
    let (quote, after) = match rest.chars().next()? {
        '"' => ('"', &rest[1..]),
        '\'' => ('\'', &rest[1..]),
        _ => {
            let val = rest.split_whitespace().next()?.trim_end_matches('>');
            return Some(val.to_string());
        }
    };
    let end = after.find(quote)?;
    Some(after[..end].to_string())
}

pub fn resolve_icon_url(base_host: &str, href: &str) -> Option<String> {
    let trimmed = href.trim();
    let candidate = if trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if let Some(rest) = trimmed.strip_prefix("//") {
        format!("https://{rest}")
    } else if trimmed.starts_with('/') {
        format!("https://{base_host}{trimmed}")
    } else if trimmed.contains("://") {
        return None;
    } else {
        format!("https://{base_host}/{trimmed}")
    };

    let host = extract_host_from_url(&candidate)?;
    if !validate_public_https_host(&host) {
        return None;
    }
    Some(candidate)
}

fn root_domain(host: &str) -> Option<String> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() <= 2 {
        return None;
    }
    let root = parts[parts.len() - 2..].join(".");
    if validate_public_https_host(&root) {
        Some(root)
    } else {
        None
    }
}

fn https_get_bytes(url: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let tls_connector = Arc::new(ureq::native_tls::TlsConnector::new().ok()?);
    let agent = ureq::AgentBuilder::new()
        .tls_connector(tls_connector)
        .timeout(REQUEST_TIMEOUT)
        .redirects(0)
        .build();

    let mut current = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        if !current.starts_with("https://") {
            return None;
        }
        let host = extract_host_from_url(&current)?;
        if !validate_public_https_host(&host) {
            return None;
        }

        let resp = agent
            .get(&current)
            .set("User-Agent", "Credora/0.1")
            .call()
            .ok()?;

        let status = resp.status();
        if (300..400).contains(&status) {
            let loc = resp.header("Location")?;
            current = resolve_icon_url(&host, loc)?;
            continue;
        }
        if status != 200 {
            return None;
        }

        let mut buf = Vec::with_capacity(max_bytes.min(16 * 1024));
        resp.into_reader()
            .take(max_bytes as u64 + 1)
            .read_to_end(&mut buf)
            .ok()?;
        if buf.is_empty() || buf.len() > max_bytes {
            return None;
        }
        return Some(buf);
    }

    None
}

fn try_fetch_for_host(host: &str) -> Option<String> {
    if !validate_public_https_host(host) {
        return None;
    }

    // 1. Try /favicon.ico directly.
    let ico_url = format!("https://{host}/favicon.ico");
    if let Some(bytes) = https_get_bytes(&ico_url, MAX_FAVICON_BYTES) {
        if let Some(mime) = detect_image_mime(&bytes) {
            return Some(format!("data:{mime};base64,{}", b64_encode(&bytes)));
        }
    }

    // 2. Fallback: parse <link rel="icon"> / apple-touch-icon from homepage HTML.
    let page_url = format!("https://{host}/");
    if let Some(html_bytes) = https_get_bytes(&page_url, MAX_HTML_BYTES) {
        let html = String::from_utf8_lossy(&html_bytes);
        if let Some(href) = extract_icon_href(&html) {
            if let Some(icon_url) = resolve_icon_url(host, &href) {
                if let Some(bytes) = https_get_bytes(&icon_url, MAX_FAVICON_BYTES) {
                    if let Some(mime) = detect_image_mime(&bytes) {
                        return Some(format!("data:{mime};base64,{}", b64_encode(&bytes)));
                    }
                }
            }
        }
    }

    None
}

/// Fetches a raster favicon directly from the target domain (HTTPS only).
/// Returns a `data:<mime>;base64,...` URI or `None` if unavailable/offline.
pub fn fetch_favicon_data_uri(domain: &str) -> Option<String> {
    if let Some(uri) = try_fetch_for_host(domain) {
        return Some(uri);
    }
    if let Some(root) = root_domain(domain) {
        return try_fetch_for_host(&root);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_domains_and_blocks_ssrf_targets() {
        assert_eq!(resolve_target_domain("Neon", "", "").as_deref(), Some("neon.tech"));
        assert_eq!(
            resolve_target_domain("", "https://console.neon.tech/app", "").as_deref(),
            Some("console.neon.tech")
        );
        assert_eq!(resolve_target_domain("linear.app", "", "").as_deref(), Some("linear.app"));
        assert_eq!(
            resolve_target_domain("", "http://127.0.0.1:8080/admin", ""),
            None
        );
        assert!(!validate_public_https_host("localhost"));
        assert!(!validate_public_https_host("169.254.169.254"));
        assert!(!validate_public_https_host("internal.local"));
        assert!(validate_public_https_host("neon.tech"));
    }

    #[test]
    fn builds_native_tls_connector() {
        assert!(ureq::native_tls::TlsConnector::new().is_ok());
    }

    #[test]
    fn detects_safe_raster_magic_bytes_only() {
        assert_eq!(
            detect_image_mime(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0]),
            Some("image/png")
        );
        assert_eq!(detect_image_mime(&[0x00, 0x00, 0x01, 0x00, 0x01]), Some("image/x-icon"));
        assert_eq!(detect_image_mime(b"<svg></svg>"), None);
        assert_eq!(detect_image_mime(b"<!doctype html>"), None);
    }

    #[test]
    fn extracts_and_resolves_icon_links() {
        let html = r#"<html><head><link rel="stylesheet" href="/app.css"><link rel="apple-touch-icon" href="/apple-icon.png"></head></html>"#;
        assert_eq!(extract_icon_href(html).as_deref(), Some("/apple-icon.png"));
        assert_eq!(
            resolve_icon_url("neon.tech", "/apple-icon.png").as_deref(),
            Some("https://neon.tech/apple-icon.png")
        );
        assert_eq!(resolve_icon_url("neon.tech", "http://127.0.0.1/x.png"), None);
    }
}
