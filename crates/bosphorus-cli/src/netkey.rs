//! Network fingerprint v2 for the discovery-profile store.
//!
//! Unlike v1 (`gateway IPv4 + subnet + DNS suffix`), v2 covers IPv6-only
//! networks, interface identity, the DNS server set and the MTU. All fields are
//! hashed to a short stem for the profile filename; the readable form is used
//! in logs and `--diagnose`.
//!
//! Inputs (versioned with a `v2;` prefix):
//!   * egress adapter GUID + friendly name (distinguishes two adapters on the
//!     same RFC1918 subnet),
//!   * MTU,
//!   * IPv4 default gateway + on-link subnet,
//!   * IPv6 default gateway + on-link prefix (when present),
//!   * the adapter's DNS server set (falling back to the system list),
//!   * DNS suffix.
//!
//! No public-IP lookup, MAC address or hostname is collected. Windows-only;
//! falls back to `"nonet"` when the IP Helper calls fail, in which case the
//! engine keeps discovery state in memory and never pollutes a real network's
//! profile file.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bosphorus_core::NetworkIdentity;
use windows::core::{PSTR, PWSTR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GetBestInterface, GetNetworkParams, FIXED_INFO_W2KSP1,
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};

/// `ERROR_BUFFER_OVERFLOW` (winerror.h). `GetAdaptersAddresses` returns it with
/// the required size when the caller's buffer is too small.
const ERROR_BUFFER_OVERFLOW: u32 = 111;

/// Returns a readable description and the hashed file stem.
pub fn compute() -> NetworkIdentity {
    match probe() {
        Some(human) => {
            let key = format!("{:016x}", fnv1a(human.as_bytes()));
            NetworkIdentity::new(human, key)
        }
        None => NetworkIdentity::new("nonet", "nonet"),
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// One adapter reduced to the fields the fingerprint needs.
#[derive(Debug, Default)]
struct Adapter {
    if_index: u32,
    guid: String,
    friendly: String,
    mtu: u32,
    oper_up: bool,
    metric: u32,
    v4_gateway: Option<Ipv4Addr>,
    v4_network: Option<(Ipv4Addr, u8)>,
    v6_gateway: Option<Ipv6Addr>,
    v6_prefix: Option<(Ipv6Addr, u8)>,
    dns: Vec<IpAddr>,
    dns_suffix: String,
}

impl Adapter {
    fn has_gateway(&self) -> bool {
        self.v4_gateway.is_some() || self.v6_gateway.is_some()
    }

    /// Stable, versioned identity string. Not logged verbatim by the packet
    /// path; `net_human` is emitted as a whole at startup / rebind.
    fn describe(&self, global_dns: &[IpAddr]) -> String {
        let mut dns: Vec<IpAddr> = if self.dns.is_empty() {
            global_dns.to_vec()
        } else {
            self.dns.clone()
        };
        dns.sort();
        dns.dedup();
        let dns = dns
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let net4 = self
            .v4_network
            .map(|(net, len)| format!("{net}/{len}"))
            .unwrap_or_else(|| "-".to_string());
        let net6 = match self.v6_prefix {
            Some((net, len)) => format!("{net}/{len}"),
            None => "-".to_string(),
        };
        let gw4 = self
            .v4_gateway
            .map(|g| g.to_string())
            .unwrap_or_else(|| "-".to_string());
        let gw6 = self
            .v6_gateway
            .map(|g| g.to_string())
            .unwrap_or_else(|| "-".to_string());
        format!(
            "v2;if={guid};name={name};mtu={mtu};gw4={gw4};net4={net4};\
             gw6={gw6};net6={net6};dns={dns};suffix={suffix}",
            guid = self.guid,
            name = self.friendly,
            mtu = self.mtu,
            suffix = self.dns_suffix,
        )
    }
}

fn probe() -> Option<String> {
    let want = egress_if_index();
    let global_dns = system_dns_servers();
    let adapters = read_adapters()?;
    let chosen = pick(adapters, want)?;
    Some(chosen.describe(&global_dns))
}

/// Interface index Windows would actually route public IPv4 traffic out of.
/// Used only as a preference: IPv6-only hosts have no usable answer.
fn egress_if_index() -> Option<u32> {
    // 8.8.8.8 is byte-uniform, so host/network order is moot here.
    let dest = u32::from_ne_bytes([8, 8, 8, 8]);
    let mut idx: u32 = 0;
    // SAFETY: `idx` is a valid out-param for the duration of the call.
    if unsafe { GetBestInterface(dest, &mut idx) } != 0 {
        return None;
    }
    Some(idx)
}

fn pick(adapters: Vec<Adapter>, want: Option<u32>) -> Option<Adapter> {
    let up = |a: &&Adapter| a.oper_up;
    // 1. The default-route adapter, when it actually carries a gateway.
    if let Some(want) = want {
        if let Some(a) = adapters
            .iter()
            .find(|a| a.if_index == want && a.oper_up && a.has_gateway())
        {
            return Some(clone_adapter(a));
        }
    }
    // 2. Any up adapter with a gateway (IPv6-only included), lowest metric.
    if let Some(a) = adapters
        .iter()
        .filter(|a| a.has_gateway())
        .filter(up)
        .min_by_key(|a| a.metric)
    {
        return Some(clone_adapter(a));
    }
    // 3. The default-route adapter even without a gateway (point-to-point /
    //    on-link setups), then any up adapter that has an address.
    if let Some(want) = want {
        if let Some(a) = adapters.iter().find(|a| a.if_index == want && a.oper_up) {
            return Some(clone_adapter(a));
        }
    }
    adapters
        .iter()
        .filter(up)
        .min_by_key(|a| a.metric)
        .map(clone_adapter)
}

fn clone_adapter(a: &Adapter) -> Adapter {
    Adapter {
        if_index: a.if_index,
        guid: a.guid.clone(),
        friendly: a.friendly.clone(),
        mtu: a.mtu,
        oper_up: a.oper_up,
        metric: a.metric,
        v4_gateway: a.v4_gateway,
        v4_network: a.v4_network,
        v6_gateway: a.v6_gateway,
        v6_prefix: a.v6_prefix,
        dns: a.dns.clone(),
        dns_suffix: a.dns_suffix.clone(),
    }
}

/// Read every adapter through `GetAdaptersAddresses` (family: unspecified, so
/// v4-only, v6-only and dual-stack hosts all work).
fn read_adapters() -> Option<Vec<Adapter>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut size: u32 = 16 * 1024;
    for _ in 0..3 {
        // Align the buffer to 8 bytes; `IP_ADAPTER_ADDRESSES_LH` contains u64s.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut used = (buf.len() * 8) as u32;
        let head = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        // SAFETY: `head` points at `used` writable bytes, and `used` is a valid
        // out-param. The OS only writes within that buffer.
        let rc =
            unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(head), &mut used) };
        if rc == 0 {
            // SAFETY: on success the OS filled `head` with a valid linked list
            // whose nodes live in `buf`; `buf` outlives this call.
            return Some(unsafe { collect(head) });
        }
        if rc != ERROR_BUFFER_OVERFLOW {
            return None;
        }
        size = used.max(1024);
    }
    None
}

/// # Safety
/// `head` must be null or point to a valid `IP_ADAPTER_ADDRESSES_LH` list.
unsafe fn collect(head: *mut IP_ADAPTER_ADDRESSES_LH) -> Vec<Adapter> {
    let mut out = Vec::new();
    let mut node = head;
    while !node.is_null() {
        let a = &*node;
        out.push(read_adapter(a));
        node = a.Next;
    }
    out
}

/// # Safety
/// `a` must point to a valid adapter node and its list pointers must be valid
/// for reads.
unsafe fn read_adapter(a: &IP_ADAPTER_ADDRESSES_LH) -> Adapter {
    let mut v4_gateway = None;
    let mut v6_gateway = None;
    let mut gw = a.FirstGatewayAddress;
    while !gw.is_null() {
        match sockaddr_ip((*gw).Address) {
            Some(IpAddr::V4(ip)) => {
                v4_gateway.get_or_insert(ip);
            }
            Some(IpAddr::V6(ip)) => {
                v6_gateway.get_or_insert(ip);
            }
            None => {}
        }
        gw = (*gw).Next;
    }

    let mut v4_network = None;
    let mut v6_unicast = None;
    let mut uni = a.FirstUnicastAddress;
    while !uni.is_null() {
        let u = &*uni;
        match sockaddr_ip(u.Address) {
            Some(IpAddr::V4(ip)) => {
                let len = u.OnLinkPrefixLength.min(32);
                if v4_network.is_none() || !ip.is_link_local() {
                    v4_network = Some((ipv4_network(ip, len), len));
                }
            }
            Some(IpAddr::V6(ip)) if !ip.is_loopback() && v6_unicast.is_none() => {
                v6_unicast = Some((ip, u.OnLinkPrefixLength.min(128)));
            }
            // Either a loopback/duplicate IPv6 address or a non-IP family.
            Some(IpAddr::V6(_)) | None => {}
        }
        uni = u.Next;
    }

    let mut v6_prefix = None;
    let mut p = a.FirstPrefix;
    while !p.is_null() {
        if let Some(IpAddr::V6(ip)) = sockaddr_ip((*p).Address) {
            let len = (*p).PrefixLength.min(128) as u8;
            // Prefer a globally routable / ULA prefix over fe80::/64.
            if !is_ipv6_link_local(ip) && !ip.is_loopback() {
                v6_prefix = Some((ipv6_network(ip, len), len));
                break;
            }
            v6_prefix.get_or_insert((ipv6_network(ip, len), len));
        }
        p = (*p).Next;
    }
    if v6_prefix.is_none() {
        if let Some((ip, len)) = v6_unicast {
            v6_prefix = Some((ipv6_network(ip, len), len));
        }
    }

    let mut dns = Vec::new();
    let mut d = a.FirstDnsServerAddress;
    while !d.is_null() {
        if let Some(ip) = sockaddr_ip((*d).Address) {
            dns.push(ip);
        }
        d = (*d).Next;
    }
    dns.sort();
    dns.dedup();

    Adapter {
        if_index: a.Anonymous1.Anonymous.IfIndex,
        guid: pstr(a.AdapterName),
        friendly: pwstr(a.FriendlyName),
        mtu: a.Mtu,
        oper_up: a.OperStatus == IfOperStatusUp,
        metric: a.Ipv4Metric.min(a.Ipv6Metric),
        v4_gateway,
        v4_network,
        v6_gateway,
        v6_prefix,
        dns,
        dns_suffix: pwstr(a.DnsSuffix),
    }
}

/// # Safety
/// `s` must be null or a valid NUL-terminated ANSI string.
unsafe fn pstr(s: PSTR) -> String {
    if s.is_null() {
        String::new()
    } else {
        s.to_string().unwrap_or_default()
    }
}

/// # Safety
/// `s` must be null or a valid NUL-terminated UTF-16 string.
unsafe fn pwstr(s: PWSTR) -> String {
    if s.is_null() {
        String::new()
    } else {
        s.to_string().unwrap_or_default()
    }
}

/// Read a `SOCKET_ADDRESS` into a Rust `IpAddr`. Returns `None` for families we
/// do not fingerprint (e.g. AF_UNIX).
unsafe fn sockaddr_ip(address: SOCKET_ADDRESS) -> Option<IpAddr> {
    if address.lpSockaddr.is_null() {
        return None;
    }
    let sa = address.lpSockaddr;
    match (*sa).sa_family {
        AF_INET => {
            let v4 = &*(sa as *const SOCKADDR_IN);
            Some(IpAddr::V4(Ipv4Addr::from(
                v4.sin_addr.S_un.S_addr.to_ne_bytes(),
            )))
        }
        AF_INET6 => {
            let v6 = &*(sa as *const SOCKADDR_IN6);
            Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
        }
        _ => None,
    }
}

/// System-wide DNS server list, used when an adapter reports none.
fn system_dns_servers() -> Vec<IpAddr> {
    unsafe {
        let mut len: u32 = 0;
        let _ = GetNetworkParams(None, &mut len);
        if len == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        let head = buf.as_mut_ptr() as *mut FIXED_INFO_W2KSP1;
        if GetNetworkParams(Some(head), &mut len).is_err() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut node: *const _ = &(*head).DnsServerList;
        while !node.is_null() {
            let s = c_str(bytes_of(&(*node).IpAddress.String));
            if let Ok(ip) = s.parse::<IpAddr>() {
                out.push(ip);
            }
            node = (*node).Next;
        }
        out.sort();
        out.dedup();
        out
    }
}

fn ipv4_network(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let bits = u32::from(ip);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32))
    };
    Ipv4Addr::from(bits & mask)
}

/// `fe80::/10` check without `Ipv6Addr::is_unicast_link_local` (MSRV 1.80).
fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    ip.segments()[0] & 0xffc0 == 0xfe80
}

fn ipv6_network(ip: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let bits = u128::from(ip);
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix.min(128))
    };
    Ipv6Addr::from(bits & mask)
}

/// Read a fixed-size C `CHAR` array as a Rust string (up to the first NUL).
fn c_str(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// View a `[i8; N]` / `[CHAR; N]` field as `&[u8]`.
fn bytes_of<T>(field: &[T]) -> &[u8] {
    // SAFETY: `T` here is always a 1-byte character type (i8 / CHAR newtype).
    unsafe { std::slice::from_raw_parts(field.as_ptr() as *const u8, field.len()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_math_masks_and_handles_zero_prefix() {
        assert_eq!(
            ipv4_network("192.168.1.37".parse().unwrap(), 24),
            "192.168.1.0".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(
            ipv4_network("10.20.30.40".parse().unwrap(), 0),
            Ipv4Addr::UNSPECIFIED
        );
        assert_eq!(
            ipv6_network("2001:db8:1234:5678::1".parse().unwrap(), 48),
            "2001:db8:1234::".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            ipv6_network("fe80::1".parse().unwrap(), 0),
            Ipv6Addr::UNSPECIFIED
        );
    }

    #[test]
    fn describe_is_versioned_and_deterministic() {
        let a = Adapter {
            guid: "{abc}".into(),
            friendly: "Ethernet".into(),
            mtu: 1500,
            v4_gateway: Some("192.168.1.1".parse().unwrap()),
            v4_network: Some(("192.168.1.0".parse().unwrap(), 24)),
            dns: vec!["192.168.1.1".parse().unwrap()],
            dns_suffix: "lan".into(),
            ..Default::default()
        };
        let one = a.describe(&[]);
        let two = a.describe(&[]);
        assert_eq!(one, two);
        assert!(one.starts_with("v2;"), "versioned key: {one}");
        assert!(one.contains("gw4=192.168.1.1"), "{one}");
        assert!(one.contains("net4=192.168.1.0/24"), "{one}");
        assert!(one.contains("suffix=lan"), "{one}");
    }

    #[test]
    fn ipv6_only_identity_does_not_require_ipv4() {
        let a = Adapter {
            guid: "{v6}".into(),
            friendly: "Wi-Fi".into(),
            mtu: 1280,
            v6_gateway: Some("fe80::1".parse().unwrap()),
            v6_prefix: Some(("2001:db8::".parse().unwrap(), 64)),
            ..Default::default()
        };
        let s = a.describe(&[]);
        assert!(s.contains("gw4=-"), "{s}");
        assert!(s.contains("net6=2001:db8::/64"), "{s}");
    }

    #[test]
    fn compute_never_panics_and_key_is_stable() {
        let first = compute();
        let second = compute();
        assert_eq!(first.key, second.key);
        assert!(!first.key.is_empty());
    }
}
