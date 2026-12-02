use anyhow::{Result, ensure};
use axum::http::Uri;

/// Canonicalize the escaped path before selecting a router or invoking its middleware.
/// Keep the query byte-for-byte and avoid allocating on ordinary origin-form requests.
pub fn normalize(uri: &mut Uri) -> Result<()> {
    let path = uri.path();
    ensure!(!path.contains(['\\', '#']), "invalid path");
    if !path.contains('%')
        && !path.contains("//")
        && !path.split('/').any(|s| matches!(s, "." | ".."))
    {
        return Ok(());
    }
    let mut bytes = path.bytes();
    let mut decoded = String::with_capacity(path.len());
    while let Some(ch) = bytes.next() {
        if ch != b'%' {
            decoded.push(char::from(ch));
            continue;
        }
        let mut digit = || bytes.next().and_then(|c| char::from(c).to_digit(16));
        let (Some(hi), Some(lo)) = (digit(), digit()) else {
            anyhow::bail!("invalid path escape")
        };
        let octet = (hi * 16 + lo) as u8;
        ensure!(
            !matches!(octet, 0 | b'/' | b'\\' | b';' | b'%' | b'?' | b'#'),
            "disallowed encoded path character"
        );
        if octet.is_ascii_alphanumeric() || b"-._~".contains(&octet) {
            decoded.push(char::from(octet));
        } else {
            const HEX: &[u8] = b"0123456789ABCDEF";
            decoded.push('%');
            decoded.push(char::from(HEX[hi as usize]));
            decoded.push(char::from(HEX[lo as usize]));
        }
    }
    let mut segments = Vec::new();
    for segment in decoded.split('/') {
        match segment {
            "." | "" => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(segment),
        }
    }
    let mut target = format!("/{}", segments.join("/"));
    if decoded.ends_with('/') && target != "/" {
        target.push('/');
    }
    if let Some(query) = uri.query() {
        target.push('?');
        target.push_str(query);
    }
    *uri = target.parse()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_before_matching_and_preserves_query() {
        let mut uri = "/api//unused/%2e%2e/%61dmin/?t=%2f".parse().unwrap();
        normalize(&mut uri).unwrap();
        assert_eq!(uri, "/api/admin/?t=%2f");
        for path in ["/bad%", "/bad%xy", "/bad%2f", "/bad%25", "/bad%00"] {
            assert!(normalize(&mut path.parse().unwrap()).is_err());
        }
    }
}
