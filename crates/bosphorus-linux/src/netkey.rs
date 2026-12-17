//! Stable, privacy-conscious Linux network identity discovery.
//!
//! The fingerprint uses the selected default-route interface, its MTU,
//! gateway/subnet, and configured DNS servers. It excludes MAC addresses,
//! hostnames, and public-IP lookups.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};

use bosphorus_core::NetworkIdentity;

const RTF_UP: u16 = 0x1;
const RTF_HOST: u16 = 0x4;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Route {
    interface: String,
    gateway: Ipv4Addr,
    destination: Ipv4Addr,
    mask: Ipv4Addr,
    metric: u32,
    flags: u16,
}

pub fn compute() -> NetworkIdentity {
    let identity = probe().unwrap_or_else(|| "nonet".to_owned());
    let key = format!("{:016x}", fnv1a(identity.as_bytes()));
    NetworkIdentity::new(identity, key)
}

fn probe() -> Option<String> {
    let routes = parse_proc_routes(&fs::read_to_string("/proc/net/route").ok()?);
    let route = routes
        .iter()
        .filter(|r| r.destination.is_unspecified() && r.mask.is_unspecified())
        .min_by_key(|r| r.metric)?;
    let mtu = fs::read_to_string(format!("/sys/class/net/{}/mtu", route.interface))
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()?;
    let dns = parse_resolv_conf(&fs::read_to_string("/etc/resolv.conf").unwrap_or_default());
    let dns = dns
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let subnet = subnet_for(&routes, &route.interface).unwrap_or_else(|| "unknown".to_owned());

    Some(format!(
        "linux-v1;if={};mtu={};gw4={};net4={};dns={}",
        route.interface, mtu, route.gateway, subnet, dns
    ))
}

fn subnet_for(routes: &[Route], interface: &str) -> Option<String> {
    routes
        .iter()
        .filter(|route| {
            route.interface == interface
                && route.gateway.is_unspecified()
                && route.flags & RTF_HOST == 0
                && prefix_len(route.mask).is_some()
        })
        .max_by_key(|route| prefix_len(route.mask))
        .and_then(|route| {
            let prefix = prefix_len(route.mask)?;
            Some(format!(
                "{}/{}",
                network(route.destination, prefix),
                prefix
            ))
        })
}

fn parse_proc_routes(contents: &str) -> Vec<Route> {
    contents
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 8 {
                return None;
            }
            let flags = u16::from_str_radix(fields[3], 16).ok()?;
            if flags & RTF_UP == 0 {
                return None;
            }
            Some(Route {
                interface: fields[0].to_owned(),
                destination: parse_proc_ipv4(fields[1])?,
                gateway: parse_proc_ipv4(fields[2])?,
                metric: fields[6].parse().ok()?,
                mask: parse_proc_ipv4(fields[7])?,
                flags,
            })
        })
        .collect()
}

/// /proc/net/route stores IPv4 values as little-endian native words.
fn parse_proc_ipv4(value: &str) -> Option<Ipv4Addr> {
    let raw = u32::from_str_radix(value, 16).ok()?;
    Some(Ipv4Addr::from(raw.to_le_bytes()))
}

fn parse_resolv_conf(contents: &str) -> Vec<IpAddr> {
    let mut servers = contents
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != "nameserver" {
                return None;
            }
            fields.next()?.parse().ok()
        })
        .collect::<Vec<_>>();
    servers.sort();
    servers.dedup();
    servers
}

/// Return a prefix only for a contiguous IPv4 netmask.
fn prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let prefix = bits.leading_ones() as u8;
    let expected = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    (bits == expected).then_some(prefix)
}

fn network(address: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let bits = u32::from(address);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Ipv4Addr::from(bits & mask)
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_route_and_ignores_non_default_routes() {
        let input = "Iface Destination Gateway Flags RefCnt Use Metric Mask\n\\
                     enp3s0 00000000 0101A8C0 0003 0 0 100 00000000\n\\
                     enp3s0 0001A8C0 00000000 0001 0 0 10 00FFFFFF\n";
        let routes = parse_proc_routes(input);
        let default = routes
            .iter()
            .find(|route| route.destination.is_unspecified())
            .unwrap();
        assert_eq!(default.interface, "enp3s0");
        assert_eq!(default.gateway, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(default.metric, 100);
    }

    #[test]
    fn subnet_selection_ignores_host_and_non_contiguous_routes() {
        let routes = vec![
            Route {
                interface: "enp3s0".into(),
                gateway: Ipv4Addr::UNSPECIFIED,
                destination: Ipv4Addr::new(192, 168, 1, 0),
                mask: Ipv4Addr::new(255, 255, 255, 0),
                metric: 0,
                flags: RTF_UP,
            },
            Route {
                interface: "enp3s0".into(),
                gateway: Ipv4Addr::UNSPECIFIED,
                destination: Ipv4Addr::new(192, 168, 1, 37),
                mask: Ipv4Addr::new(255, 255, 255, 255),
                metric: 0,
                flags: RTF_UP | RTF_HOST,
            },
            Route {
                interface: "enp3s0".into(),
                gateway: Ipv4Addr::UNSPECIFIED,
                destination: Ipv4Addr::new(192, 168, 2, 0),
                mask: Ipv4Addr::new(255, 0, 255, 0),
                metric: 0,
                flags: RTF_UP,
            },
        ];

        assert_eq!(subnet_for(&routes, "enp3s0").as_deref(), Some("192.168.1.0/24"));
    }

    #[test]
    fn rejects_non_contiguous_netmasks() {
        assert_eq!(prefix_len(Ipv4Addr::new(255, 255, 255, 0)), Some(24));
        assert_eq!(prefix_len(Ipv4Addr::new(255, 0, 255, 0)), None);
        assert_eq!(prefix_len(Ipv4Addr::UNSPECIFIED), Some(0));
    }

    #[test]
    fn parses_and_deduplicates_dns_servers() {
        let dns = parse_resolv_conf(
            "nameserver 1.1.1.1\nnameserver 2001:4860:4860::8888\nnameserver 1.1.1.1\n",
        );
        assert_eq!(dns.len(), 2);
    }

    #[test]
    fn network_prefix_math_is_correct() {
        assert_eq!(
            network(Ipv4Addr::new(192, 168, 1, 37), 24),
            Ipv4Addr::new(192, 168, 1, 0)
        );
        assert_eq!(prefix_len(Ipv4Addr::new(255, 255, 255, 0)), Some(24));
    }

    #[test]
    fn fnv1a_matches_the_64_bit_reference_vector() {
        assert_eq!(fnv1a(b"bosphorus"), 0x21c8_1270_a2f7_5736);
    }
}
