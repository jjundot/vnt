//! Cap the MSS advertised by either endpoint before the peer chooses its segment size.
fn word(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn segment(packet: &mut [u8]) -> Option<(&mut [u8], u16)> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 && packet[9] == 6 => {
            let header = usize::from(packet[0] & 15) * 4;
            if header < 20 || word(packet, 6) & 0x3fff != 0 {
                return None; // MF or a nonzero fragment offset
            }
            let end = usize::from(word(packet, 2));
            Some((packet.get_mut(header..end)?, 40))
        }
        6 if packet.len() >= 40 => {
            let end = 40 + usize::from(word(packet, 4));
            let mut next = packet[6];
            let mut payload = packet.get_mut(40..end)?;
            // Only follow hop-by-hop, routing and destination options. Leave
            // fragments, authenticated headers and unknown protocols untouched.
            while matches!(next, 0 | 43 | 60) {
                let len = (usize::from(*payload.get(1)?) + 1) * 8;
                next = payload[0];
                payload = payload.get_mut(len..)?;
            }
            (next == 6).then_some((payload, 60))
        }
        _ => None,
    }
}

fn mss_offset(tcp: &[u8]) -> Option<usize> {
    if tcp.len() < 24 || tcp[13] & 0x07 != 0x02 {
        return None; // SYN (including SYN-ACK), without FIN or RST
    }
    let header = tcp.get(..usize::from(tcp[12] >> 4) * 4)?;
    let mut pos = 20;
    let mut found = None;
    while pos < header.len() {
        match header[pos] {
            0 => break,
            1 => pos += 1,
            kind => {
                let len = usize::from(*header.get(pos + 1)?);
                if len < 2 || pos + len > header.len() || matches!(kind, 19 | 29) {
                    return None; // malformed option, TCP MD5 or TCP-AO
                }
                if kind == 2 {
                    if len != 4 || found.is_some() {
                        return None;
                    }
                    found = Some(pos + 2);
                }
                pos += len;
            }
        }
    }
    found
}

pub(super) fn clamp(packet: &mut [u8], mtu: u16) {
    let Some((tcp, overhead)) = segment(packet) else {
        return;
    };
    let Some(offset) = mss_offset(tcp) else {
        return;
    };
    // RFC 6691 uses the fixed headers, independent of IP/TCP options.
    let limit = mtu.saturating_sub(overhead);
    let old = word(tcp, offset);
    if limit == 0 || old <= limit {
        return;
    }

    // RFC 1624. A preceding NOP may place the MSS across two checksum
    // words. Swap byte weights in that case. Preserve any prior checksum error.
    let aligned = |value: u16| {
        if offset % 2 == 0 {
            value
        } else {
            value.swap_bytes()
        }
    };
    let mut sum = u32::from(!word(tcp, 16)) + u32::from(!aligned(old)) + u32::from(aligned(limit));
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    tcp[16..18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    tcp[offset..offset + 2].copy_from_slice(&limit.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnet_packet::tcp::{TcpPacket, ipv4_checksum, ipv6_checksum};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn checksum(tcp: &[u8], v6: bool) -> u16 {
        let t = TcpPacket::new(tcp).unwrap();
        if v6 {
            ipv6_checksum(&t, &Ipv6Addr::UNSPECIFIED, &Ipv6Addr::UNSPECIFIED)
        } else {
            ipv4_checksum(&t, &Ipv4Addr::UNSPECIFIED, &Ipv4Addr::UNSPECIFIED)
        }
    }

    fn syn(v6: bool, options: &[u8]) -> Vec<u8> {
        // Include an IP option / extension header and odd-length TCP payload.
        let start = if v6 { 48 } else { 24 };
        let mut ip = vec![0u8; start + 20 + options.len() + 3];
        let len = ip.len() as u16;
        if v6 {
            ip[0] = 0x60;
            ip[4..6].copy_from_slice(&(len - 40).to_be_bytes());
            ip[6] = 60;
            ip[40] = 6;
        } else {
            ip[0] = 0x46;
            ip[2..4].copy_from_slice(&len.to_be_bytes());
            ip[9] = 6;
        }
        let tcp = &mut ip[start..];
        tcp[12] = ((20 + options.len()) / 4) as u8 * 16;
        tcp[13] = if v6 { 0x12 } else { 2 };
        tcp[20..20 + options.len()].copy_from_slice(options);
        tcp[20 + options.len()..].copy_from_slice(b"abc");
        let sum = checksum(tcp, v6);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        ip
    }

    #[test]
    fn clamps_syn_and_syn_ack_with_aligned_or_odd_options() {
        for v6 in [false, true] {
            for padding in 0..=3 {
                let mut options = [1; 8];
                options[padding..padding + 4].copy_from_slice(&[2, 4, 5, 180]);
                let mut ip = syn(v6, &options);
                clamp(&mut ip, 1380);
                let tcp = &ip[if v6 { 48 } else { 24 }..];
                assert_eq!(word(tcp, 22 + padding), if v6 { 1320 } else { 1340 });
                assert_eq!(word(tcp, 16), checksum(tcp, v6));
                let saved = ip.clone();
                clamp(&mut ip, 1500);
                assert_eq!(ip, saved);
            }
        }
    }

    #[test]
    fn unrelated_invalid_or_authenticated_packets_are_unchanged() {
        let input = syn(false, &[2, 4, 5, 180]);
        for (index, value) in [
            (0, 0x44),
            (6, 32),
            (7, 1),
            (9, 17),
            (36, 0xf0),
            (37, 16),
            (37, 6),
            (37, 3),
        ] {
            let mut ip = input.clone();
            ip[index] = value;
            let saved = ip.clone();
            clamp(&mut ip, 1380);
            assert_eq!(ip, saved);
        }
        for opts in [
            [2, 4, 5, 180, 3, 0, 1, 1],
            [2, 4, 5, 180, 2, 4, 5, 180],
            [2, 4, 5, 180, 29, 4, 0, 0],
            [0, 2, 4, 5, 180, 1, 1, 1],
        ] {
            let mut ip = syn(false, &opts);
            let saved = ip.clone();
            clamp(&mut ip, 1380);
            assert_eq!(ip, saved);
        }
        let mut ip = syn(true, &[2, 4, 5, 180]);
        for n in 0..ip.len() {
            let mut truncated = ip[..n].to_vec();
            clamp(&mut truncated, 1380);
            assert_eq!(truncated, ip[..n]);
        }
        ip[6] = 44;
        let saved = ip.clone();
        clamp(&mut ip, 1380);
        assert_eq!(ip, saved);
    }
}
