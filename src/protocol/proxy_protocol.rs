//! HAProxy PROXY protocol v1 (text) and v2 (binary) parser for preserving real client IPs
//! behind Layer-4 load balancers (AWS NLB, HAProxy, Envoy).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// 12-byte HAProxy PROXY protocol v2 signature.
pub const PROXY_V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Maximum PROXY protocol v1 line length (HAProxy spec §2.1).
pub const PROXY_V1_MAX_LEN: usize = 107;

/// Maximum PROXY protocol v2 payload length accepted (addresses + TLVs).
pub const PROXY_V2_MAX_PAYLOAD_LEN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyHeaderDecode {
    /// Complete valid PROXY v1/v2 header decoded.
    Complete {
        /// Parsed source client address (`None` for `LOCAL` health checks or v1 `UNKNOWN`).
        client_addr: Option<SocketAddr>,
        /// Number of header bytes consumed from the start of the buffer.
        consumed: usize,
    },
    /// More bytes are required before a decision can be made.
    NeedMore,
    /// Malformed or oversized PROXY header — connection must be closed immediately.
    Invalid,
}

/// Parses an HAProxy PROXY protocol v1 or v2 header from the beginning of `buf`.
pub fn parse_proxy_header(buf: &[u8]) -> ProxyHeaderDecode {
    if buf.is_empty() {
        return ProxyHeaderDecode::NeedMore;
    }

    // Check binary v2 signature prefix.
    let sig_check = buf.len().min(PROXY_V2_SIGNATURE.len());
    if buf[..sig_check] == PROXY_V2_SIGNATURE[..sig_check] {
        return parse_v2(buf);
    }

    // Check text v1 prefix `"PROXY "`.
    const V1_PREFIX: &[u8] = b"PROXY ";
    let p_check = buf.len().min(V1_PREFIX.len());
    if buf[..p_check] == V1_PREFIX[..p_check] {
        return parse_v1(buf);
    }

    ProxyHeaderDecode::Invalid
}

fn parse_v2(buf: &[u8]) -> ProxyHeaderDecode {
    if buf.len() < 16 {
        return ProxyHeaderDecode::NeedMore;
    }
    if buf[..12] != PROXY_V2_SIGNATURE {
        return ProxyHeaderDecode::Invalid;
    }
    let ver_cmd = buf[12];
    if (ver_cmd >> 4) != 2 {
        return ProxyHeaderDecode::Invalid;
    }
    let cmd = ver_cmd & 0x0F;
    if cmd > 1 {
        // Only LOCAL (0x0) and PROXY (0x1) are defined by HAProxy v2 spec.
        return ProxyHeaderDecode::Invalid;
    }

    let fam_proto = buf[13];
    let payload_len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    if payload_len > PROXY_V2_MAX_PAYLOAD_LEN {
        return ProxyHeaderDecode::Invalid;
    }
    let total = 16 + payload_len;
    if buf.len() < total {
        return ProxyHeaderDecode::NeedMore;
    }

    if cmd == 0 {
        // LOCAL health check: preserve socket's original peer_addr.
        return ProxyHeaderDecode::Complete {
            client_addr: None,
            consumed: total,
        };
    }

    let payload = &buf[16..total];
    let family = fam_proto >> 4;
    let proto = fam_proto & 0x0F;

    match (family, proto) {
        // UNSPEC
        (0x0, 0x0) => ProxyHeaderDecode::Complete {
            client_addr: None,
            consumed: total,
        },
        // AF_INET + STREAM/DGRAM (4 src + 4 dst + 2 sport + 2 dport = 12 bytes, optional TLVs follow)
        (0x1, 0x1 | 0x2) => {
            if payload.len() < 12 {
                return ProxyHeaderDecode::Invalid;
            }
            let src_ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            let src_port = u16::from_be_bytes([payload[8], payload[9]]);
            ProxyHeaderDecode::Complete {
                client_addr: Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)),
                consumed: total,
            }
        }
        // AF_INET6 + STREAM/DGRAM (16 src + 16 dst + 2 sport + 2 dport = 36 bytes, optional TLVs follow)
        (0x2, 0x1 | 0x2) => {
            if payload.len() < 36 {
                return ProxyHeaderDecode::Invalid;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&payload[..16]);
            let src_ip = Ipv6Addr::from(octets);
            let src_port = u16::from_be_bytes([payload[32], payload[33]]);
            ProxyHeaderDecode::Complete {
                client_addr: Some(SocketAddr::new(IpAddr::V6(src_ip), src_port)),
                consumed: total,
            }
        }
        // AF_UNIX + STREAM/DGRAM (108 src + 108 dst = 216 bytes)
        (0x3, 0x1 | 0x2) => {
            if payload.len() < 216 {
                return ProxyHeaderDecode::Invalid;
            }
            ProxyHeaderDecode::Complete {
                client_addr: None,
                consumed: total,
            }
        }
        _ => ProxyHeaderDecode::Invalid,
    }
}

fn parse_v1(buf: &[u8]) -> ProxyHeaderDecode {
    let limit = buf.len().min(PROXY_V1_MAX_LEN);
    let mut crlf_pos = None;
    for i in 0..limit.saturating_sub(1) {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' {
            crlf_pos = Some(i);
            break;
        }
        if buf[i] == b'\n' || buf[i] == 0 {
            return ProxyHeaderDecode::Invalid;
        }
    }
    let Some(end) = crlf_pos else {
        return if buf.len() >= PROXY_V1_MAX_LEN {
            ProxyHeaderDecode::Invalid
        } else {
            ProxyHeaderDecode::NeedMore
        };
    };

    let Ok(line) = std::str::from_utf8(&buf[..end]) else {
        return ProxyHeaderDecode::Invalid;
    };
    let consumed = end + 2;

    // HAProxy v1 grammar: `PROXY <PROTO>[ <SRC_IP> <DST_IP> <SRC_PORT> <DST_PORT>]`
    let Some(rest) = line.strip_prefix("PROXY ") else {
        return ProxyHeaderDecode::Invalid;
    };
    let mut parts = rest.split(' ');
    let Some(proto) = parts.next() else {
        return ProxyHeaderDecode::Invalid;
    };

    match proto {
        "UNKNOWN" => ProxyHeaderDecode::Complete {
            client_addr: None,
            consumed,
        },
        "TCP4" => {
            let (Some(src), Some(dst), Some(sport), Some(dport), None) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                return ProxyHeaderDecode::Invalid;
            };
            let (Ok(src_ip), Ok(_dst_ip), Ok(sp), Ok(_dp)) = (
                src.parse::<Ipv4Addr>(),
                dst.parse::<Ipv4Addr>(),
                parse_strict_port(sport),
                parse_strict_port(dport),
            ) else {
                return ProxyHeaderDecode::Invalid;
            };
            ProxyHeaderDecode::Complete {
                client_addr: Some(SocketAddr::new(IpAddr::V4(src_ip), sp)),
                consumed,
            }
        }
        "TCP6" => {
            let (Some(src), Some(dst), Some(sport), Some(dport), None) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                return ProxyHeaderDecode::Invalid;
            };
            let (Ok(src_ip), Ok(_dst_ip), Ok(sp), Ok(_dp)) = (
                src.parse::<Ipv6Addr>(),
                dst.parse::<Ipv6Addr>(),
                parse_strict_port(sport),
                parse_strict_port(dport),
            ) else {
                return ProxyHeaderDecode::Invalid;
            };
            ProxyHeaderDecode::Complete {
                client_addr: Some(SocketAddr::new(IpAddr::V6(src_ip), sp)),
                consumed,
            }
        }
        _ => ProxyHeaderDecode::Invalid,
    }
}

fn parse_strict_port(s: &str) -> Result<u16, ()> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(());
    }
    s.parse::<u16>().map_err(|_| ())
}

/// Encodes an HAProxy PROXY protocol v2 binary header (useful for L4 proxy clients & tests).
pub fn encode_proxy_v2(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(52);
    out.extend_from_slice(&PROXY_V2_SIGNATURE);
    out.push(0x21); // version 2, command PROXY
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            out.push(0x11); // AF_INET | STREAM
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&d.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
            out.extend_from_slice(&d.port().to_be_bytes());
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            out.push(0x21); // AF_INET6 | STREAM
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&d.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
            out.extend_from_slice(&d.port().to_be_bytes());
        }
        _ => {
            out.push(0x00); // UNSPEC
            out.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    out
}

/// Encodes an HAProxy PROXY protocol v1 text header.
pub fn encode_proxy_v1(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => format!(
            "PROXY TCP4 {} {} {} {}\r\n",
            s.ip(),
            d.ip(),
            s.port(),
            d.port()
        )
        .into_bytes(),
        (SocketAddr::V6(s), SocketAddr::V6(d)) => format!(
            "PROXY TCP6 {} {} {} {}\r\n",
            s.ip(),
            d.ip(),
            s.port(),
            d.port()
        )
        .into_bytes(),
        _ => b"PROXY UNKNOWN\r\n".to_vec(),
    }
}
