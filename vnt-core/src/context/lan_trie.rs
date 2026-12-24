use super::config::LanPolicy;
use std::{net::Ipv4Addr, sync::Arc};

// Index zero is the root and also denotes a missing child. Nodes are stored
// contiguously so a snapshot can be shared without per-node allocations.
#[derive(Debug, Default, PartialEq, Eq)]
struct Node {
    child: [u32; 2],
    policy: Option<LanPolicy>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LanTrie {
    nodes: Arc<[Node]>,
    network: u32,
    mask: u32,
}

impl From<Vec<LanPolicy>> for LanTrie {
    fn from(rules: Vec<LanPolicy>) -> Self {
        if rules.is_empty() {
            return Self::default();
        }
        // Start at the common prefix of all covered addresses. Include the
        // host bits of every CIDR to avoid skipping a broader fallback rule.
        let first = u32::from(rules[0].src.network());
        let varying = rules.iter().fold(0u32, |bits, rule| {
            bits | (first ^ u32::from(rule.src.network())) | u32::from(rule.src.hostmask())
        });
        let common = varying.leading_zeros() as u8;
        let mask = u32::MAX.checked_shl(32 - u32::from(common)).unwrap_or(0);
        let mut nodes = vec![Node::default()];
        for rule in rules {
            let mut index = 0;
            let addr = u32::from(rule.src.network());
            for depth in common..rule.src.prefix_len() {
                let bit = ((addr >> (31 - depth)) & 1) as usize;
                if nodes[index].child[bit] == 0 {
                    nodes[index].child[bit] = nodes.len() as u32;
                    nodes.push(Node::default());
                }
                index = nodes[index].child[bit] as usize;
            }
            nodes[index].policy = Some(rule);
        }
        Self {
            nodes: nodes.into(),
            network: first & mask,
            mask,
        }
    }
}

impl LanTrie {
    #[inline]
    pub(crate) fn lookup(&self, ip: Ipv4Addr) -> Option<LanPolicy> {
        let addr = u32::from(ip);
        if addr & self.mask != self.network {
            return None;
        }
        let mut node = self.nodes.first()?;
        let mut best = node.policy;
        for shift in (0..self.mask.trailing_zeros()).rev() {
            let child = node.child[((addr >> shift) & 1) as usize];
            if child == 0 {
                break;
            }
            node = &self.nodes[child as usize];
            best = node.policy.or(best);
        }
        best
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::config::{LanMode, parse_lan_policies};

    #[test]
    fn ranges_lists_and_longest_prefix_match() {
        let rules = parse_lan_policies(
            &[
                "192.168.60.2-192.168.60.10 smart 10.26.0.2".into(),
                "192.168.60.2,192.168.60.6 direct".into(),
                "192.168.60.0/24 lan 10.26.0.3".into(),
            ],
            None,
        )
        .unwrap();
        // Four aligned blocks (.2/31, .4/30, .8/31, .10/32) plus three exceptions.
        assert_eq!(rules.len(), 7);
        let trie = LanTrie::from(rules.clone());
        for end in 0..=255 {
            let ip = Ipv4Addr::new(192, 168, 60, end);
            let expected = match end {
                2 | 6 => LanMode::Direct,
                3..=10 => LanMode::Smart,
                _ => LanMode::Lan,
            };
            assert_eq!(trie.lookup(ip).unwrap().mode, expected);
            assert_eq!(
                trie.lookup(ip),
                rules.iter().find(|r| r.src.contains(&ip)).copied()
            );
        }
        assert_eq!(trie.lookup(Ipv4Addr::new(192, 168, 61, 2)), None);
    }

    #[test]
    fn common_prefix_handles_single_hosts_and_opposite_halves() {
        let single = LanTrie::from(parse_lan_policies(&["10.1.1.3 direct".into()], None).unwrap());
        assert_eq!(single.nodes.len(), 1);
        assert!(single.lookup(Ipv4Addr::new(10, 1, 1, 3)).is_some());
        assert!(single.lookup(Ipv4Addr::new(10, 1, 1, 2)).is_none());
        let wide = LanTrie::from(
            parse_lan_policies(
                &[
                    "0.0.0.0/1 direct".into(),
                    "128.0.0.0/1 smart 10.26.0.2".into(),
                ],
                None,
            )
            .unwrap(),
        );
        assert_eq!(
            wide.lookup(Ipv4Addr::UNSPECIFIED).unwrap().mode,
            LanMode::Direct
        );
        assert_eq!(
            wide.lookup(Ipv4Addr::BROADCAST).unwrap().mode,
            LanMode::Smart
        );
        assert!(LanTrie::default().lookup(Ipv4Addr::LOCALHOST).is_none());
    }

    #[test]
    fn inclusive_bounds_and_invalid_sources() {
        let rules = parse_lan_policies(
            &[
                "192.168.60.2-192.168.60.10,10.0.0.1,10.5.0.0/16 direct".into(),
                "255.255.255.254-255.255.255.255 lan 10.26.0.3".into(),
            ],
            None,
        )
        .unwrap();
        let trie = LanTrie::from(rules);
        for end in 0..=12 {
            assert_eq!(
                trie.lookup(Ipv4Addr::new(192, 168, 60, end)).is_some(),
                (2..=10).contains(&end)
            );
        }
        assert_eq!(
            trie.lookup(Ipv4Addr::BROADCAST).unwrap().gateway,
            Some(Ipv4Addr::new(10, 26, 0, 3))
        );
        assert!(trie.lookup(Ipv4Addr::new(10, 0, 0, 1)).is_some());
        assert!(trie.lookup(Ipv4Addr::new(10, 0, 0, 2)).is_none());
        assert!(trie.lookup(Ipv4Addr::new(10, 5, 255, 255)).is_some());
        for source in [
            "10.0.0.3-10.0.0.2",
            "10.0.0.1-",
            "10.0.0.1,,10.0.0.2",
            "10.0.0.1,",
            "10.0.0.1,10.0.0.1/32",
            "0.0.0.0-255.255.255.255",
            "10.0.0.300",
        ] {
            assert!(
                parse_lan_policies(&[format!("{source} direct")], None).is_err(),
                "{source}"
            );
        }
    }
}
