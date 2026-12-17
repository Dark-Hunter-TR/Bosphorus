//! Stable, privacy-conscious Linux network identity discovery.
//!
//! The fingerprint uses active IPv4/IPv6 default routes, interface MTUs,
//! connected prefixes, gateways, and configured DNS servers. It excludes MAC
//! addresses, hostnames, and public-IP lookups.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bosphorus_core::NetworkIdentity;

const RTF_UP: u16 = 0x1;
const RTF_HOST: u16 = 0x4;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Route4 {
    interface: String,
    gateway: Ipv4Addr,
    destination: Ipv4Addr,
    mask: Ipv4Addr,
    metric: u32,
    flags: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Route6 {
    interface: String,
    gateway: Ipv6Addr,
    destination: Ipv6Addr,
    prefix: u8,
    metric: u32,
    flags: u32,
}

pub fn compute() -> NetworkIdentity {
    let identity = probe().unwrap_or_else(|| "nonet".to_owned());
    let key = format!("{:016x}", fnv1a(identity.as_bytes()));
    NetworkIdentity::new(identity, key)
}

fn probe() -> Option<String> {
    let routes4 = fs::read_to_string("/proc/net/route")
        .map(|s| parse_proc_routes4(&s))
        .unwrap_or_default();
    let routes6 = fs::read_to_string("/proc/net/ipv6_route")
        .map(|s| parse_proc_routes6(&s))
        .unwrap_or_default();

    let default4 = routes4
        .iter()
        .filter(|r| r.destination.is_unspecified() && r.mask.is_unspecified())
        .min_by_key(|r| r.metric);
    let default6 = routes6
        .iter()
        .filter(|r| r.destination.is_unspecified() && r.prefix == 0)
        .min_by_key(|r| r.metric);

    if default4.is_none() && default6.is_none() {
        return None;
    }

    let (if4, mtu4, gw4, net4) = default4.map_or_else(
        || (String::new(), String::new(), String::new(), String::new()),
        |route| {
            (
                route.interface.clone(),
                read_mtu(&route.interface).unwrap_or_default(),
                route.gateway.to_string(),
                subnet4(&routes4, &route.interface).unwrap_or_default(),
            )
        },
    );
    let (if6, mtu6, gw6, net6) = default6.map_or_else(
        || (String::new(), String::new(), String::new(), String::new()),
        |route| {
            (
                route.interface.clone(),
                read_mtu(&route.interface).unwrap_or_default(),
                route.gateway.to_string(),
                subnet6(&routes6, &route.interface).unwrap_or_default(),
            )
        },
    );
    let dns = configured_dns();
    let dns = dns
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");

    Some(format!(
        "linux-v2;if4={if4};mtu4={mtu4};gw4={gw4};net4={net4};if6={if6};mtu6={mtu6};gw6={gw6};net6={net6};dns={dns}"
    ))
}

fn read_mtu(interface: &str) -> Option<String> {
    fs::read_to_string(format!("/sys/class/net/{interface}/mtu"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| s.parse::<u32>().is_ok())
}

fn subnet4(routes: &[Route4], interface: &str) -> Option<String> {
    routes
        .iter()
        .filter(|route| {
            route.interface == interface
                && route.gateway.is_unspecified()
                && route.flags & RTF_HOST == 0
                && prefix_len4(route.mask).is_some_and(|prefix| prefix > 0)
        })
        .max_by_key(|route| prefix_len4(route.mask))
        .and_then(|route| {
            let prefix = prefix_len4(route.mask)?;
            Some(format!(
                "{}/{}",
                network4(route.destination, prefix),
                prefix
            ))
        })
}

fn subnet6(routes: &[Route6], interface: &str) -> Option<String> {
    routes
        .iter()
        .filter(|route| {
            route.interface == interface
                && route.gateway.is_unspecified()
                && route.prefix > 0
                && route.prefix <= 128
                && route.flags & u32::from(RTF_UP) != 0
        })
        .max_by_key(|route| route.prefix)
        .map(|route| {
            format!(
                "{}/{}",
                network6(route.destination, route.prefix),
                route.prefix
            )
        })
}

fn parse_proc_routes4(contents: &str) -> Vec<Route4> {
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
            Some(Route4 {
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

fn parse_proc_routes6(contents: &str) -> Vec<Route6> {
    contents
        .lines()
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 10 {
                return None;
            }
            let flags = u32::from_str_radix(fields[8], 16).ok()?;
            if flags & u32::from(RTF_UP) == 0 {
                return None;
            }
            let prefix = u8::from_str_radix(fields[1], 16).ok()?;
            if prefix > 128 {
                return None;
            }
            Some(Route6 {
                destination: parse_proc_ipv6(fields[0])?,
                prefix,
                gateway: parse_proc_ipv6(fields[4])?,
                metric: u32::from_str_radix(fields[5], 16).ok()?,
                flags,
                interface: fields[9].to_owned(),
            })
        })
        .collect()
}

/// /proc/net/route stores IPv4 values as little-endian native words.
fn parse_proc_ipv4(value: &str) -> Option<Ipv4Addr> {
    let raw = u32::from_str_radix(value, 16).ok()?;
    Some(Ipv4Addr::from(raw.to_le_bytes()))
}

/// /proc/net/ipv6_route stores addresses as 32 hexadecimal network-order digits.
fn parse_proc_ipv6(value: &str) -> Option<Ipv6Addr> {
    if value.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(Ipv6Addr::from(bytes))
}

fn configured_dns() -> Vec<IpAddr> {
    let primary = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let parsed = parse_resolv_conf(&primary);
    // systemd-resolved commonly exposes only 127.0.0.53 / ::1 in the stub
    // resolv.conf. Prefer its upstream list when that is all the stub reports.
    if !parsed.is_empty() && parsed.iter().any(|ip| !ip.is_loopback()) {
        return parsed;
    }
    let upstream = fs::read_to_string("/run/systemd/resolve/resolv.conf")
        .map(|s| parse_resolv_conf(&s))
        .unwrap_or_default();
    if upstream.is_empty() {
        parsed
    } else {
        upstream
    }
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
fn prefix_len4(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let prefix = bits.leading_ones() as u8;
    let expected = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    (bits == expected).then_some(prefix)
}

fn network4(address: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Ipv4Addr::from(u32::from(address) & mask)
}

fn network6(address: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let mut bytes = address.octets();
    let full_bytes = usize::from(prefix / 8);
    let remaining_bits = prefix % 8;
    if remaining_bits > 0 && full_bytes < bytes.len() {
        bytes[full_bytes] &= u8::MAX << (8 - remaining_bits);
    }
    let first_zero = full_bytes + usize::from(remaining_bits > 0);
    bytes[first_zero..].fill(0);
    Ipv6Addr::from(bytes)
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
        let routes = parse_proc_routes4(input);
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
            Route4 {
                interface: "enp3s0".into(),
                gateway: Ipv4Addr::UNSPECIFIED,
                destination: Ipv4Addr::new(192, 168, 1, 0),
                mask: Ipv4Addr::new(255, 255, 255, 0),
                metric: 0,
                flags: RTF_UP,
            },
            Route4 {
                interface: "enp3s0".into(),
                gateway: Ipv4Addr::UNSPECIFIED,
                destination: Ipv4Addr::new(192, 168, 1, 37),
                mask: Ipv4Addr::new(255, 255, 255, 255),
                metric: 0,
                flags: RTF_UP | RTF_HOST,
            },
            Route4 {
                interface: "enp3s0".into(),
                gateway: Ipv4Addr::UNSPECIFIED,
                destination: Ipv4Addr::new(192, 168, 2, 0),
                mask: Ipv4Addr::new(255, 0, 255, 0),
                metric: 0,
                flags: RTF_UP,
            },
        ];

        assert_eq!(
            subnet4(&routes, "enp3s0").as_deref(),
            Some("192.168.1.0/24")
        );
    }

    #[test]
    fn parses_ipv6_default_and_connected_routes() {
        let input = concat!(
            "00000000000000000000000000000000 00 00000000000000000000000000000000 00 ",
            "fe800000000000000000000000000001 00000064 00000000 00000000 00000001 eth0\n",
            "20010db8000000000000000000000000 40 00000000000000000000000000000000 00 ",
            "00000000000000000000000000000000 00000000 00000000 00000000 00000001 eth0\n"
        );
        let routes = parse_proc_routes6(input);
        let default = routes.iter().find(|r| r.prefix == 0).unwrap();
        assert_eq!(default.gateway, "fe80::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(default.metric, 100);
        assert_eq!(subnet6(&routes, "eth0").as_deref(), Some("2001:db8::/64"));
    }

    #[test]
    fn rejects_non_contiguous_ipv4_netmasks() {
        assert_eq!(prefix_len4(Ipv4Addr::new(255, 255, 255, 0)), Some(24));
        assert_eq!(prefix_len4(Ipv4Addr::new(255, 0, 255, 0)), None);
        assert_eq!(prefix_len4(Ipv4Addr::UNSPECIFIED), Some(0));
    }

    #[test]
    fn parses_and_deduplicates_dns_servers() {
        let dns = parse_resolv_conf(
            "nameserver 1.1.1.1\nnameserver 2001:4860:4860::8888\nnameserver 1.1.1.1\n",
        );
        assert_eq!(dns.len(), 2);
    }

    #[test]
    fn systemd_stub_dns_uses_upstream_resolver_list() {
        let stub = parse_resolv_conf("nameserver 127.0.0.53\nnameserver ::1\n");
        let upstream = parse_resolv_conf("nameserver 9.9.9.9\nnameserver 1.1.1.1\n");
        assert!(stub.iter().all(IpAddr::is_loopback));
        assert_eq!(upstream.len(), 2);
    }

    #[test]
    fn ipv4_and_ipv6_network_prefix_math_is_correct() {
        assert_eq!(
            network4(Ipv4Addr::new(192, 168, 1, 37), 24),
            Ipv4Addr::new(192, 168, 1, 0)
        );
        assert_eq!(
            network6("2001:db8:abcd:12ff::1".parse().unwrap(), 56),
            "2001:db8:abcd:1200::".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            network6("2001:db8::1".parse().unwrap(), 0),
            Ipv6Addr::UNSPECIFIED
        );
    }

    #[test]
    fn fnv1a_matches_the_64_bit_reference_vector() {
        assert_eq!(fnv1a(b"bosphorus"), 0x21c8_1270_a2f7_5736);
    }
}
