// SPDX-License-Identifier: Apache-2.0
//! Validate signed policy strings without normalizing or resolving them.

use super::BrowserGrantV1;
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

struct Network {
    base: IpAddr,
    mask: u128,
}

impl Network {
    fn parse(raw: &str) -> Option<Self> {
        let (address, bits) = raw.split_once('/')?;
        let base = address.parse::<IpAddr>().ok()?;
        let bits = bits.parse::<u8>().ok()?;
        if format!("{base}/{bits}") != raw {
            return None;
        }
        let (width, min) = match base {
            IpAddr::V4(ip) => (
                32,
                match ip.octets() {
                    [10, ..] => 8,
                    [172, 16..=31, ..] => 12,
                    [192, 168, ..] => 16,
                    _ => return None,
                },
            ),
            IpAddr::V6(ip) if ip.is_unique_local() => (128, 7),
            _ => return None,
        };
        if !(min..=width).contains(&bits) {
            return None;
        }
        let mask = u128::MAX << (width - bits);
        (number(base) & !mask == 0).then_some(Self { base, mask })
    }
    fn contains(&self, ip: IpAddr) -> bool {
        self.base.is_ipv4() == ip.is_ipv4() && number(ip) & self.mask == number(self.base)
    }
}
fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v) => u32::from(v).into(),
        IpAddr::V6(v) => v.into(),
    }
}
fn literal(ip: IpAddr, nets: &[Network]) -> bool {
    let ip = ip.to_canonical();
    match ip {
        IpAddr::V4(v) if v.is_private() => nets.iter().any(|n| n.contains(ip)),
        IpAddr::V6(v) if v.is_unique_local() => nets.iter().any(|n| n.contains(ip)),
        IpAddr::V4(v) => !matches!(
            v.octets(),
            [0 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(v) => {
            let [a, b, ..] = v.segments();
            (0x2000..=0x3fff).contains(&a)
                && !matches!(
                    (a, b),
                    (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
                )
        }
    }
}
fn origin(raw: &str, nets: &[Network]) -> bool {
    let Some(authority) = raw.strip_prefix("https://") else {
        return false;
    };
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !authority.ends_with(']') => {
            if !port
                .parse::<u16>()
                .is_ok_and(|p| p != 0 && p != 443 && p.to_string() == port)
            {
                return false;
            }
            host
        }
        _ => authority,
    };
    if let Some(s) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return s.parse::<Ipv6Addr>().is_ok_and(|v| {
            // URL serialization always uses hexadecimal IPv6 segments.
            let canonical = if v.to_ipv4_mapped().is_some() {
                let [.., high, low] = v.segments();
                format!("::ffff:{high:x}:{low:x}")
            } else {
                v.to_string()
            };
            canonical == s && literal(v.into(), nets)
        });
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return literal(ip.into(), nets);
    }
    // Numeric final labels can be alternate spellings of IPv4 in URL parsers.
    let Some(last) = host.rsplit('.').next() else {
        return false;
    };
    !last.bytes().all(|b| b.is_ascii_digit())
        && !last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                })
        })
}

pub(super) fn valid(g: &BrowserGrantV1) -> bool {
    let Some(nets) = g
        .allowed_ip_cidrs
        .iter()
        .map(|s| Network::parse(s))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let mut actions = HashSet::new();
    !g.allowed_origins.is_empty()
        && g.allowed_origins
            .iter()
            .chain(&g.allowed_subresource_origins)
            .all(|s| origin(s, &nets))
        && g.allowed_read_path_prefixes.iter().all(|s| {
            s.starts_with('/')
                && !s.contains(['%', '?', '#', '\\'])
                && !s.chars().any(char::is_control)
                && !s
                    .split('/')
                    .any(|part| matches!(part.split(';').next(), Some("." | "..")))
        })
        && g.allowed_actions.iter().all(|a| {
            actions.insert(a)
                && matches!(
                    a.as_str(),
                    "browser.navigate"
                        | "browser.snapshot"
                        | "browser.scroll"
                        | "browser.wait"
                        | "browser.screenshot"
                        | "browser.click"
                        | "browser.fill"
                        | "browser.submit"
                )
        })
}
