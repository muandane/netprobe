//! Text redaction for reports and exports.
//!
//! IPv4 addresses keep their first two octets. IPv6 addresses keep their first
//! two hextets. MAC addresses keep their first three octets.

use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Redaction {
    pub enabled: bool,
}

impl Redaction {
    pub const fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    pub const fn redacted() -> Self {
        Self { enabled: true }
    }

    pub fn apply<'a>(&self, text: &'a str) -> Cow<'a, str> {
        if self.enabled {
            Cow::Owned(redact(text))
        } else {
            Cow::Borrowed(text)
        }
    }
}

/// Mask address and MAC tails while leaving the rest of the text intact.
pub fn redact(text: &str) -> String {
    let mut output = String::with_capacity(text.len());

    for chunk in text.split_inclusive(char::is_whitespace) {
        let word = chunk.trim_end_matches(char::is_whitespace);
        let tail = &chunk[word.len()..];
        output.push_str(&redact_word(word));
        output.push_str(tail);
    }

    output
}

fn redact_word(word: &str) -> String {
    let word = redact_mac(word);
    let word = map_segments(
        &word,
        |c| c.is_ascii_hexdigit() || c == ':' || c == '.',
        true,
        |run| {
            let addr: Ipv6Addr = run.parse().ok()?;
            let segments = addr.segments();
            Some(format!(
                "{:x}:{:x}:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx",
                segments[0], segments[1]
            ))
        },
    );
    map_segments(
        &word,
        |c| c.is_ascii_digit() || c == '.',
        false,
        |run| {
            let addr: Ipv4Addr = run.parse().ok()?;
            let [a, b, _, _] = addr.octets();
            Some(format!("{a}.{b}.x.x"))
        },
    )
}

fn map_segments(
    input: &str,
    allowed: impl Fn(char) -> bool,
    needs_colon: bool,
    map: impl Fn(&str) -> Option<String>,
) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find(&allowed) {
        output.push_str(&rest[..start]);
        let run_len = rest[start..]
            .find(|c| !allowed(c))
            .unwrap_or(rest.len() - start);
        let run = &rest[start..start + run_len];
        match map(run) {
            Some(replacement) if !needs_colon || run.contains(':') => output.push_str(&replacement),
            _ => output.push_str(run),
        }
        rest = &rest[start + run_len..];
    }
    output.push_str(rest);
    output
}

fn redact_mac(word: &str) -> String {
    let bytes = word.as_bytes();
    for start in 0..bytes.len().saturating_sub(16) {
        let candidate = &bytes[start..start + 17];
        if !is_mac(candidate) {
            continue;
        }

        let separator = candidate[2] as char;
        let mut output = String::with_capacity(word.len());
        output.push_str(&word[..start]);
        output.push_str(&word[start..start + 8]);
        for _ in 0..3 {
            output.push(separator);
            output.push_str("xx");
        }
        output.push_str(&word[start + 17..]);
        return output;
    }

    word.to_string()
}

fn is_mac(candidate: &[u8]) -> bool {
    candidate.len() == 17
        && (0..6).all(|index| {
            candidate[index * 3].is_ascii_hexdigit()
                && candidate[index * 3 + 1].is_ascii_hexdigit()
                && (index == 5 || matches!(candidate[index * 3 + 2], b':' | b'-'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_keeps_the_network_prefix() {
        assert_eq!(redact("peer 203.0.113.7:443"), "peer 203.0.x.x:443");
        assert_eq!(redact("ip=10.1.2.3,"), "ip=10.1.x.x,");
        assert_eq!(redact("nothing 1.2.3"), "nothing 1.2.3");
    }

    #[test]
    fn ipv6_keeps_the_first_two_hextets() {
        assert_eq!(
            redact("via 2001:db8::1 done"),
            "via 2001:db8:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx done"
        );
        assert_eq!(
            redact("[::1]:443"),
            "[0:0:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx]:443"
        );
    }

    #[test]
    fn mac_keeps_the_vendor_prefix() {
        assert_eq!(redact("mac aa:bb:cc:dd:ee:ff"), "mac aa:bb:cc:xx:xx:xx");
        assert_eq!(redact("aa-bb-cc-dd-ee-ff"), "aa-bb-cc-xx-xx-xx");
    }

    #[test]
    fn mixed_text_preserves_plain_content() {
        let text = "colo ALG asn 13335 peer 9.9.9.9 mac 00:11:22:33:44:55 ok";
        let redacted = redact(text);
        assert_eq!(
            redacted,
            "colo ALG asn 13335 peer 9.9.x.x mac 00:11:22:xx:xx:xx ok"
        );
    }

    #[test]
    fn redaction_is_idempotent() {
        let once = redact("203.0.113.7 2001:db8::1 aa:bb:cc:dd:ee:ff");
        assert_eq!(redact(&once), once);
    }

    #[test]
    fn disabled_redaction_borrows_the_input() {
        let text = "203.0.113.7";
        assert!(matches!(
            Redaction::new(false).apply(text),
            Cow::Borrowed(_)
        ));
        assert_eq!(Redaction::new(false).apply(text).as_ref(), text);
        assert_eq!(Redaction::redacted().apply(text).as_ref(), "203.0.x.x");
    }
}
