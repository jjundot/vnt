use std::net::Ipv4Addr;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SVCB: u16 = 64;
pub const QTYPE_HTTPS: u16 = 65;
pub const QCLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_SERVFAIL: u8 = 2;

const HEADER_LEN: usize = 12;
const MAX_NAME_JUMPS: usize = 16;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedQuery {
    pub tx_id: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Byte offset right after the first question entry (for constructing minimal replies).
    pub question_end: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedResponse {
    pub rcode: u8,
    pub truncated: bool,
    pub a_records: Vec<Ipv4Addr>,
    pub has_any_answer: bool,
    pub min_ttl: Option<u32>,
}

/// Parses the DNS header and first question without rejecting modern QTypes
/// (such as HTTPS/65 or SVCB/64) and without panicking on malformed input.
pub fn parse_query(packet: &[u8]) -> Option<ParsedQuery> {
    if packet.len() < HEADER_LEN {
        return None;
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    // QR bit must be 0 (query).
    if (flags & 0x8000) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let (qname, offset) = read_qname(packet, HEADER_LEN)?;
    if offset + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    Some(ParsedQuery {
        tx_id,
        qname,
        qtype,
        qclass,
        question_end: offset + 4,
    })
}

/// Parses the response header and answer records, extracting IPv4 `A` records
/// and minimum TTL while safely skipping unknown RDATA types.
pub fn parse_response(packet: &[u8]) -> Option<ParsedResponse> {
    if packet.len() < HEADER_LEN {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    // QR bit must be 1 (response).
    if (flags & 0x8000) == 0 {
        return None;
    }
    let truncated = (flags & 0x0200) != 0;
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut offset = HEADER_LEN;
    for _ in 0..qdcount {
        offset = skip_name(packet, offset)?;
        if offset + 4 > packet.len() {
            return None;
        }
        offset += 4;
    }

    let mut a_records = Vec::new();
    let mut min_ttl: Option<u32> = None;

    for _ in 0..ancount {
        offset = skip_name(packet, offset)?;
        if offset + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let ttl = u32::from_be_bytes([
            packet[offset + 4],
            packet[offset + 5],
            packet[offset + 6],
            packet[offset + 7],
        ]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > packet.len() {
            return None;
        }
        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
        if rtype == QTYPE_A && rclass == QCLASS_IN && rdlength == 4 {
            a_records.push(Ipv4Addr::new(
                packet[offset],
                packet[offset + 1],
                packet[offset + 2],
                packet[offset + 3],
            ));
        }
        offset += rdlength;
    }

    Some(ParsedResponse {
        rcode,
        truncated,
        a_records,
        has_any_answer: ancount > 0,
        min_ttl,
    })
}

/// Builds a synthetic empty DNS response (e.g. NOERROR/NODATA for blocked AAAA,
/// or SERVFAIL on upstream failure) preserving the original question section.
pub fn build_empty_response(request: &[u8], parsed: &ParsedQuery, rcode: u8) -> Vec<u8> {
    let end = parsed.question_end.min(request.len());
    let mut out = Vec::with_capacity(end);
    out.extend_from_slice(&request[..end]);
    if out.len() < HEADER_LEN {
        return out;
    }
    let req_flags = u16::from_be_bytes([out[2], out[3]]);
    // Preserve RD (0x0100) and opcode (0x7800), set QR (0x8000) and RA (0x0080).
    let resp_flags = 0x8080 | (req_flags & 0x7900) | u16::from(rcode & 0x0F);
    out[2..4].copy_from_slice(&resp_flags.to_be_bytes());
    // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0.
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..8].copy_from_slice(&0u16.to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes());
    out[10..12].copy_from_slice(&0u16.to_be_bytes());
    out
}

/// Builds a minimal RFC-1035 recursive query for `(qname, qtype)` (used for
/// probing A records when a client queries AAAA first for an unknown domain).
pub fn build_simple_query(tx_id: u16, qname: &str, qtype: u16) -> Option<Vec<u8>> {
    let trimmed = qname.trim_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut out = Vec::with_capacity(HEADER_LEN + trimmed.len() + 6);
    out.extend_from_slice(&tx_id.to_be_bytes());
    // Standard recursive query (RD=1).
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    Some(out)
}

/// Rewrites the 2-byte transaction ID of a DNS packet in place.
#[inline]
pub fn set_tx_id(packet: &mut [u8], tx_id: u16) {
    if packet.len() >= 2 {
        packet[0..2].copy_from_slice(&tx_id.to_be_bytes());
    }
}

fn read_qname(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut offset = start;
    let mut jumped = false;
    let mut end_offset = start;
    let mut jumps = 0usize;

    loop {
        if offset >= packet.len() {
            return None;
        }
        let len = packet[offset];
        if len == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return None;
            }
            jumps += 1;
            if jumps > MAX_NAME_JUMPS {
                return None;
            }
            let ptr = (u16::from(len & 0x3F) << 8) | u16::from(packet[offset + 1]);
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            offset = ptr as usize;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let label_len = len as usize;
        offset += 1;
        if offset + label_len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[offset..offset + label_len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        offset += label_len;
        if labels.len() > 128 {
            return None;
        }
    }

    if labels.is_empty() {
        return None;
    }
    Some((labels.join("."), end_offset))
}

fn skip_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    let mut steps = 0usize;
    loop {
        if offset >= packet.len() {
            return None;
        }
        let len = packet[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return None;
            }
            return Some(offset + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let next = offset + 1 + (len as usize);
        if next > packet.len() {
            return None;
        }
        offset = next;
        steps += 1;
        if steps > 128 {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_standard_and_https_queries() {
        let q = build_simple_query(0x1234, "www.Google.COM.", QTYPE_A).unwrap();
        let parsed = parse_query(&q).unwrap();
        assert_eq!(parsed.tx_id, 0x1234);
        assert_eq!(parsed.qname, "www.google.com");
        assert_eq!(parsed.qtype, QTYPE_A);
        assert_eq!(parsed.qclass, QCLASS_IN);

        // Modern HTTPS record (type 65) should parse cleanly too.
        let https_q = build_simple_query(0xabcd, "example.com", 65).unwrap();
        let parsed_https = parse_query(&https_q).unwrap();
        assert_eq!(parsed_https.qtype, 65);
        assert_eq!(parsed_https.qname, "example.com");
    }

    #[test]
    fn builds_empty_noerror_for_blocked_aaaa() {
        let q = build_simple_query(0x2233, "youtube.com", QTYPE_AAAA).unwrap();
        let parsed = parse_query(&q).unwrap();
        let reply = build_empty_response(&q, &parsed, RCODE_NOERROR);
        let resp = parse_response(&reply).unwrap();
        assert_eq!(resp.rcode, RCODE_NOERROR);
        assert!(!resp.has_any_answer);
        assert!(resp.a_records.is_empty());
        assert_eq!(u16::from_be_bytes([reply[0], reply[1]]), 0x2233);
    }

    #[test]
    fn parses_response_with_a_record_and_ttl() {
        let q = build_simple_query(0x5566, "baidu.com", QTYPE_A).unwrap();
        let parsed = parse_query(&q).unwrap();
        let mut resp = build_empty_response(&q, &parsed, RCODE_NOERROR);
        // Set ANCOUNT = 1
        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        // Append pointer to question name (0xC00C), type A, class IN, TTL 120, rdlen 4, 220.181.38.148
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_A.to_be_bytes());
        resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&120u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[220, 181, 38, 148]);

        let parsed_resp = parse_response(&resp).unwrap();
        assert_eq!(parsed_resp.rcode, RCODE_NOERROR);
        assert_eq!(parsed_resp.a_records, vec![Ipv4Addr::new(220, 181, 38, 148)]);
        assert_eq!(parsed_resp.min_ttl, Some(120));
    }
}
