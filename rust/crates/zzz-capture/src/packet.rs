//! Minimal IPv4/IPv6 + UDP header walking.
//!
//! WinDivert's network layer hands over an IP packet with no link-layer header,
//! so this is all the dissecting we need: find the UDP header, check the port, and
//! slice out the payload. libpcap frames are stripped by [`crate::link`] first.
//! Everything here is pure and unit tested against hand-built packets, because
//! on a live capture we only get one shot at getting it right.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

/// A parsed UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpView<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    pub payload: &'a [u8],
}

const IPPROTO_UDP: u8 = 17;
const IPV4_FLAG_MF: u16 = 0x2000;
const IPV4_FRAG_OFFSET_MASK: u16 = 0x1FFF;
const MAX_IPV4_REASSEMBLY_ENTRIES: usize = 64;
const MAX_IPV4_REASSEMBLY_PAYLOAD: usize = 65_535;
const IPV4_REASSEMBLY_TTL_SECS: i64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FragmentKey {
    src: [u8; 4],
    dst: [u8; 4],
    identification: u16,
    protocol: u8,
}

#[derive(Debug)]
struct FragmentBuffer {
    created_at_sec: i64,
    first_header: Option<Vec<u8>>,
    total_payload_len: Option<usize>,
    /// Fragment payload slices keyed by byte offset.
    fragments: BTreeMap<usize, Vec<u8>>,
}

/// Bounded pure-Rust IPv4 UDP fragment reassembler.
///
/// Non-fragmented IPv4/IPv6 packets return immediately via `Cow::Borrowed`
/// with zero allocations. Fragmented IPv4 UDP packets (e.g., over PPPoE MTU
/// 1492 or VPN tunnels) are reassembled when all fragments arrive within the
/// TTL window.
#[derive(Debug, Default)]
pub struct Ipv4Reassembler {
    entries: HashMap<FragmentKey, FragmentBuffer>,
}

impl Ipv4Reassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Processes a single IPv4 or IPv6 packet.
    ///
    /// Returns:
    /// - `Some(Cow::Borrowed(packet))` immediately for non-fragmented packets.
    /// - `Some(Cow::Owned(assembled))` when a fragmented IPv4 UDP packet
    ///   finishes reassembly.
    /// - `None` when the packet is an incomplete IPv4 fragment (buffered) or
    ///   a malformed/oversized fragment (dropped).
    pub fn process_ip<'a>(&mut self, packet: &'a [u8], now_sec: i64) -> Option<Cow<'a, [u8]>> {
        let first = *packet.first()?;
        if (first >> 4) != 4 {
            return Some(Cow::Borrowed(packet));
        }
        if packet.len() < 20 {
            return Some(Cow::Borrowed(packet));
        }
        let flags_and_offset = u16::from_be_bytes([packet[6], packet[7]]);
        let more_fragments = (flags_and_offset & IPV4_FLAG_MF) != 0;
        let frag_offset = usize::from(flags_and_offset & IPV4_FRAG_OFFSET_MASK) * 8;
        if !more_fragments && frag_offset == 0 {
            return Some(Cow::Borrowed(packet));
        }

        // Only reassemble IPv4 UDP fragments; drop other fragmented protocols
        // immediately so unrelated fragmented traffic cannot evict UDP entries.
        if packet[9] != IPPROTO_UDP {
            return None;
        }
        let header_len = usize::from(packet[0] & 0x0F) * 4;
        if header_len < 20 || packet.len() < header_len {
            return None;
        }
        let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        let end = if total_len == 0 {
            // TX offload can leave IPv4 total_len == 0; fall back to captured buffer length.
            packet.len()
        } else if total_len < header_len || total_len > packet.len() {
            // Reject malformed total_len (< header_len) and truncated fragments
            // (total_len > packet.len()) rather than reassembling garbage or short slices.
            return None;
        } else {
            total_len
        };
        let payload = &packet[header_len..end];
        if payload.is_empty() {
            return None;
        }
        // RFC 791: every non-final IPv4 fragment payload length must be a multiple of 8 bytes.
        if more_fragments && payload.len() % 8 != 0 {
            return None;
        }
        let frag_end = frag_offset.checked_add(payload.len())?;
        if frag_end > MAX_IPV4_REASSEMBLY_PAYLOAD {
            return None;
        }

        self.evict_expired(now_sec);

        let key = FragmentKey {
            src: [packet[12], packet[13], packet[14], packet[15]],
            dst: [packet[16], packet[17], packet[18], packet[19]],
            identification: u16::from_be_bytes([packet[4], packet[5]]),
            protocol: packet[9],
        };

        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_IPV4_REASSEMBLY_ENTRIES {
            // Evict the oldest entry to keep memory strictly bounded.
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, buf)| buf.created_at_sec)
                .map(|(k, _)| *k)
            {
                self.entries.remove(&oldest_key);
            }
        }

        let entry = self.entries.entry(key).or_insert_with(|| FragmentBuffer {
            created_at_sec: now_sec,
            first_header: None,
            total_payload_len: None,
            fragments: BTreeMap::new(),
        });

        if frag_offset == 0 && entry.first_header.is_none() {
            entry.first_header = Some(packet[..header_len].to_vec());
        }
        if !more_fragments {
            if let Some(existing_total) = entry.total_payload_len {
                if existing_total != frag_end {
                    return None;
                }
            } else {
                entry.total_payload_len = Some(frag_end);
            }
        }
        entry
            .fragments
            .entry(frag_offset)
            .or_insert_with(|| payload.to_vec());

        let assembled = try_assemble(entry);
        if let Some(complete_packet) = assembled {
            self.entries.remove(&key);
            return Some(Cow::Owned(complete_packet));
        }

        None
    }

    fn evict_expired(&mut self, now_sec: i64) {
        self.entries.retain(|_, buf| {
            now_sec.saturating_sub(buf.created_at_sec) <= IPV4_REASSEMBLY_TTL_SECS
        });
    }
}

fn try_assemble(entry: &FragmentBuffer) -> Option<Vec<u8>> {
    let header = entry.first_header.as_ref()?;
    let total_payload_len = entry.total_payload_len?;
    if total_payload_len == 0 || header.len() + total_payload_len > MAX_IPV4_REASSEMBLY_PAYLOAD {
        return None;
    }

    let mut assembled_payload = vec![0u8; total_payload_len];
    let mut covered_end = 0usize;
    for (&offset, data) in &entry.fragments {
        if offset > covered_end {
            // Still missing a hole before `offset`.
            return None;
        }
        let end = offset.saturating_add(data.len()).min(total_payload_len);
        if end > covered_end {
            let start_in_data = covered_end - offset;
            assembled_payload[covered_end..end].copy_from_slice(&data[start_in_data..end - offset]);
            covered_end = end;
        }
        if covered_end >= total_payload_len {
            break;
        }
    }

    if covered_end < total_payload_len {
        return None;
    }

    let mut packet = Vec::with_capacity(header.len() + total_payload_len);
    packet.extend_from_slice(header);
    // Update IPv4 total length and clear MF + fragment offset flags.
    let total_ip_len = (header.len() + total_payload_len) as u16;
    packet[2..4].copy_from_slice(&total_ip_len.to_be_bytes());
    packet[6] = 0;
    packet[7] = 0;
    packet.extend_from_slice(&assembled_payload);
    Some(packet)
}

/// Parse an IPv4 or IPv6 packet and return its UDP header, if it has one.
///
/// Returns `None` for anything that is not a complete, first-fragment UDP
/// datagram: non-IP versions, truncated headers, other protocols, and fragments
/// that do not start at the UDP header.
pub fn parse_udp(packet: &[u8]) -> Option<UdpView<'_>> {
    let first = *packet.first()?;
    match first >> 4 {
        4 => parse_ipv4(packet),
        6 => parse_ipv6(packet),
        _ => None,
    }
}

fn parse_ipv4(packet: &[u8]) -> Option<UdpView<'_>> {
    if packet.len() < 20 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0F) * 4;
    if header_len < 20 || packet.len() < header_len {
        return None;
    }
    if packet[9] != IPPROTO_UDP {
        return None;
    }

    // A fragment that is not the first one carries no UDP header; even for the
    // first fragment we only ever see a partial payload, so take what is there.
    let flags_and_offset = u16::from_be_bytes([packet[6], packet[7]]);
    if flags_and_offset & 0x1FFF != 0 {
        return None;
    }

    // Trust the header, not the buffer: the capture can be one byte short.
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let end = if total_len >= header_len {
        total_len.min(packet.len())
    } else {
        packet.len()
    };
    parse_udp_header(&packet[header_len..end])
}

fn parse_ipv6(packet: &[u8]) -> Option<UdpView<'_>> {
    const BASE_HEADER: usize = 40;
    if packet.len() < BASE_HEADER {
        return None;
    }

    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let end = (BASE_HEADER + payload_len).min(packet.len());

    let mut next_header = packet[6];
    let mut offset = BASE_HEADER;
    // Walk the extension headers we can see. A fragment header means the UDP
    // header may not be here at all, so give up rather than mis-parse.
    loop {
        match next_header {
            IPPROTO_UDP => return parse_udp_header(&packet[offset.min(end)..end]),
            0 | 43 | 60 => {
                // Hop-by-hop, routing and destination-options: length is (n+1)*8.
                let header = packet.get(offset..offset + 2)?;
                offset += (usize::from(header[1]) + 1) * 8;
                next_header = header[0];
                if offset > end {
                    return None;
                }
            }
            44 => return None,
            59 => return None, // no next header
            _ => return None,
        }
    }
}

fn parse_udp_header(datagram: &[u8]) -> Option<UdpView<'_>> {
    if datagram.len() < 8 {
        return None;
    }
    let source_port = u16::from_be_bytes([datagram[0], datagram[1]]);
    let destination_port = u16::from_be_bytes([datagram[2], datagram[3]]);
    let udp_len = usize::from(u16::from_be_bytes([datagram[4], datagram[5]]));

    // A zero length field means "unspecified" for IPv6 jumbograms; otherwise it
    // includes the 8-byte header.
    let payload_end = if udp_len >= 8 {
        udp_len.min(datagram.len())
    } else {
        datagram.len()
    };

    Some(UdpView {
        source_port,
        destination_port,
        payload: &datagram[8..payload_end],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_udp(source: u16, destination: u16, payload: &[u8], options: usize) -> Vec<u8> {
        let header_len = 20 + options;
        let total = header_len + 8 + payload.len();
        let mut packet = vec![0u8; header_len];
        packet[0] = 0x40 | ((header_len / 4) as u8);
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[9] = IPPROTO_UDP;
        packet.extend_from_slice(&source.to_be_bytes());
        packet.extend_from_slice(&destination.to_be_bytes());
        packet.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0]); // checksum
        packet.extend_from_slice(payload);
        packet
    }

    fn ipv6_udp(source: u16, destination: u16, payload: &[u8], extension: bool) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[6] = if extension { 0 } else { IPPROTO_UDP }; // hop-by-hop or UDP
        let mut body = Vec::new();
        if extension {
            body.extend_from_slice(&[IPPROTO_UDP, 0, 0, 0, 0, 0, 0, 0]);
        }
        body.extend_from_slice(&source.to_be_bytes());
        body.extend_from_slice(&destination.to_be_bytes());
        body.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(payload);
        packet[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
        packet.extend_from_slice(&body);
        packet
    }

    #[test]
    fn parses_an_ipv4_udp_datagram() {
        let packet = ipv4_udp(51000, 20501, b"payload", 0);
        let view = parse_udp(&packet).expect("parses");
        assert_eq!(view.source_port, 51000);
        assert_eq!(view.destination_port, 20501);
        assert_eq!(view.payload, b"payload");
    }

    #[test]
    fn honours_ipv4_options_when_finding_the_udp_header() {
        let packet = ipv4_udp(20501, 51000, b"with options", 12);
        let view = parse_udp(&packet).expect("parses");
        assert_eq!(view.source_port, 20501);
        assert_eq!(view.payload, b"with options");
    }

    #[test]
    fn parses_an_ipv6_udp_datagram() {
        let packet = ipv6_udp(51000, 20501, b"v6 payload", false);
        let view = parse_udp(&packet).expect("parses");
        assert_eq!(view.destination_port, 20501);
        assert_eq!(view.payload, b"v6 payload");
    }

    #[test]
    fn walks_ipv6_extension_headers() {
        let packet = ipv6_udp(51000, 20501, b"after hop-by-hop", true);
        let view = parse_udp(&packet).expect("parses");
        assert_eq!(view.destination_port, 20501);
        assert_eq!(view.payload, b"after hop-by-hop");
    }

    #[test]
    fn rejects_what_it_cannot_parse() {
        assert_eq!(parse_udp(&[]), None);
        assert_eq!(parse_udp(&[0x45, 0x00]), None);

        // IPv4 carrying TCP, not UDP.
        let mut tcp = ipv4_udp(1, 2, b"x", 0);
        tcp[9] = 6;
        assert_eq!(parse_udp(&tcp), None);

        // A non-first fragment has no UDP header at the offset we would read.
        let mut fragment = ipv4_udp(1, 2, b"x", 0);
        fragment[7] = 0x01; // fragment offset 1
        assert_eq!(parse_udp(&fragment), None);

        // IPv6 with a fragment header: the payload is incomplete by design.
        let mut fragmented = ipv6_udp(1, 2, b"x", false);
        fragmented[6] = 44;
        assert_eq!(parse_udp(&fragmented), None);

        // Truncated UDP header.
        let packet = ipv4_udp(1, 2, b"", 0);
        assert_eq!(parse_udp(&packet[..22]), None);
    }

    #[test]
    fn truncation_shrinks_the_payload_instead_of_panicking() {
        let packet = ipv4_udp(1, 2, b"0123456789", 0);
        // Drop the last four bytes of payload but leave the declared length alone.
        let view = parse_udp(&packet[..packet.len() - 4]).expect("parses what is there");
        assert_eq!(view.payload, b"012345");
    }

    #[test]
    fn a_zero_total_length_falls_back_to_the_buffer() {
        let mut packet = ipv4_udp(1, 20501, b"no length", 0);
        packet[2] = 0;
        packet[3] = 0;
        let view = parse_udp(&packet).expect("parses");
        assert_eq!(view.payload, b"no length");
    }

    fn make_ipv4_fragment(
        ip_id: u16,
        frag_offset_bytes: usize,
        more_fragments: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
        let mut flags_offset = ((frag_offset_bytes / 8) as u16) & IPV4_FRAG_OFFSET_MASK;
        if more_fragments {
            flags_offset |= IPV4_FLAG_MF;
        }
        pkt[6..8].copy_from_slice(&flags_offset.to_be_bytes());
        pkt[9] = IPPROTO_UDP;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt.extend_from_slice(payload);
        pkt
    }

    #[test]
    fn ipv4_reassembler_fast_paths_unfragmented_and_reassembles_out_of_order_udp() {
        let mut reassembler = Ipv4Reassembler::new();

        // Fast-path unfragmented packet returns Borrowed without allocation.
        let plain = ipv4_udp(20501, 51234, b"plain-kcp", 0);
        let fast = reassembler.process_ip(&plain, 100).expect("unfragmented");
        assert!(matches!(fast, Cow::Borrowed(_)));
        assert_eq!(parse_udp(&fast).unwrap().payload, b"plain-kcp");

        // Build a 24-byte UDP datagram split into 2 IPv4 fragments (16 + 8 bytes).
        let payload = b"0123456789abcdef";
        let mut udp_bytes = Vec::new();
        udp_bytes.extend_from_slice(&20501u16.to_be_bytes());
        udp_bytes.extend_from_slice(&51234u16.to_be_bytes());
        udp_bytes.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp_bytes.extend_from_slice(&[0, 0]);
        udp_bytes.extend_from_slice(payload);

        let frag1 = make_ipv4_fragment(0x4242, 0, true, &udp_bytes[..16]);
        let frag2 = make_ipv4_fragment(0x4242, 16, false, &udp_bytes[16..]);

        // Deliver out of order: frag2 first, duplicate frag2, then frag1.
        assert!(reassembler.process_ip(&frag2, 100).is_none());
        assert!(reassembler.process_ip(&frag2, 101).is_none());
        let complete = reassembler.process_ip(&frag1, 101).expect("assembled");
        assert!(matches!(complete, Cow::Owned(_)));
        let view = parse_udp(&complete).expect("valid assembled UDP");
        assert_eq!(view.source_port, 20501);
        assert_eq!(view.destination_port, 51234);
        assert_eq!(view.payload, payload);
    }

    #[test]
    fn ipv4_reassembler_evicts_expired_incomplete_fragments() {
        let mut reassembler = Ipv4Reassembler::new();
        let frag1 = make_ipv4_fragment(0x9999, 0, true, &[0u8; 16]);
        assert!(reassembler.process_ip(&frag1, 10).is_none());
        assert_eq!(reassembler.entries.len(), 1);

        // After TTL expires, an unrelated second fragment evicts the stale one.
        let frag_other = make_ipv4_fragment(0x8888, 0, true, &[1u8; 16]);
        assert!(reassembler
            .process_ip(&frag_other, 10 + IPV4_REASSEMBLY_TTL_SECS + 1)
            .is_none());
        assert_eq!(reassembler.entries.len(), 1);
    }

    #[test]
    fn ipv4_reassembler_rejects_truncated_malformed_unaligned_and_conflicting_fragments() {
        let mut reassembler = Ipv4Reassembler::new();

        // Truncated fragment (declared total_len > actual buffer length) is dropped.
        let mut truncated = make_ipv4_fragment(0x1111, 0, true, &[0u8; 16]);
        truncated.pop();
        assert!(reassembler.process_ip(&truncated, 10).is_none());
        assert!(reassembler.entries.is_empty());

        // Malformed total_len (0 < total_len < header_len) is dropped.
        let mut malformed = make_ipv4_fragment(0x1112, 0, true, &[0u8; 16]);
        malformed[2..4].copy_from_slice(&12u16.to_be_bytes());
        assert!(reassembler.process_ip(&malformed, 10).is_none());
        assert!(reassembler.entries.is_empty());

        // Non-final fragment whose payload length is not a multiple of 8 is dropped.
        let unaligned = make_ipv4_fragment(0x1113, 0, true, &[0u8; 10]);
        assert!(reassembler.process_ip(&unaligned, 10).is_none());
        assert!(reassembler.entries.is_empty());

        // Conflicting duplicate final fragment with different length does not corrupt total_payload_len.
        let payload = b"0123456789abcdef";
        let mut udp_bytes = Vec::new();
        udp_bytes.extend_from_slice(&20501u16.to_be_bytes());
        udp_bytes.extend_from_slice(&51234u16.to_be_bytes());
        udp_bytes.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp_bytes.extend_from_slice(&[0, 0]);
        udp_bytes.extend_from_slice(payload);

        let frag1 = make_ipv4_fragment(0x2222, 0, true, &udp_bytes[..16]);
        let frag2 = make_ipv4_fragment(0x2222, 16, false, &udp_bytes[16..]);
        let frag2_conflict = make_ipv4_fragment(0x2222, 16, false, &[0xAA; 4]);
        assert!(reassembler.process_ip(&frag2, 10).is_none());
        assert!(reassembler.process_ip(&frag2_conflict, 10).is_none());
        let complete = reassembler
            .process_ip(&frag1, 10)
            .expect("original frag2 intact");
        assert_eq!(parse_udp(&complete).unwrap().payload, payload);
    }
}
