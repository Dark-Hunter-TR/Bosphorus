//! Marked raw IPv4/IPv6 sender for generated NFQUEUE batch packets.
//!
//! IPv4 uses IP_HDRINCL. Linux raw IPv6 sockets do not accept a complete IPv6
//! header, so the IPv6 path binds the packet's local source address and lets
//! the kernel construct the base header from the destination and socket opts.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use bosphorus_core::packet::PacketView;
use bosphorus_core::{CaptureMeta, CoreError};

pub struct RawPacketSender {
    ipv4: Option<OwnedFd>,
    ipv6: HashMap<(Ipv6Addr, u8), OwnedFd>,
    fwmark: u32,
}

impl RawPacketSender {
    pub fn new(fwmark: u32) -> Self {
        Self {
            ipv4: None,
            ipv6: HashMap::new(),
            fwmark,
        }
    }

    pub fn send(&mut self, packet: &[u8], meta: &CaptureMeta) -> Result<(), CoreError> {
        let view = PacketView::parse(packet)
            .map_err(|e| CoreError::Sink(format!("invalid generated IP packet: {e}")))?;
        let destination = view.dst_ip();

        match destination {
            IpAddr::V4(address) => {
                if self.ipv4.is_none() {
                    self.ipv4 = Some(open_ipv4_socket(self.fwmark)?);
                }
                let sockaddr = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(address.octets()),
                    },
                    sin_zero: [0; 8],
                };
                send_to(
                    self.ipv4
                        .as_ref()
                        .expect("IPv4 socket initialized")
                        .as_raw_fd(),
                    packet,
                    &sockaddr as *const _ as *const libc::sockaddr,
                    std::mem::size_of_val(&sockaddr) as libc::socklen_t,
                )
                .map_err(|e| CoreError::Sink(format!("IPv4 raw packet send failed: {e}")))
            }
            IpAddr::V6(address) => {
                if !meta.outbound {
                    return Err(CoreError::Sink(
                        "Linux raw IPv6 sender currently supports outbound generated packets only"
                            .into(),
                    ));
                }
                let l4 = view.l4_header_range();
                let protocol = view.protocol();
                if l4.start != 40 || !matches!(protocol, 6 | 17) || packet[6] != protocol {
                    return Err(CoreError::Sink(
                        "Linux raw IPv6 sender currently requires a base-header TCP/UDP packet without extension headers"
                            .into(),
                    ));
                }

                let source = match view.src_ip() {
                    IpAddr::V6(source) => source,
                    IpAddr::V4(_) => {
                        return Err(CoreError::Sink(
                            "IPv6 packet has an IPv4 source address".into(),
                        ))
                    }
                };
                let key = (source, protocol);
                if !self.ipv6.contains_key(&key) {
                    self.ipv6
                        .insert(key, open_ipv6_socket(source, protocol, self.fwmark)?);
                }

                let fd = self
                    .ipv6
                    .get(&key)
                    .expect("IPv6 socket initialized")
                    .as_raw_fd();
                let hop_limit = packet[7] as libc::c_int;
                let traffic_class =
                    (((packet[0] & 0x0f) as libc::c_int) << 4) | ((packet[1] as libc::c_int) >> 4);
                set_socket_option(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_UNICAST_HOPS,
                    &hop_limit,
                    "IPV6_UNICAST_HOPS",
                )?;
                set_socket_option(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_TCLASS,
                    &traffic_class,
                    "IPV6_TCLASS",
                )?;

                let sockaddr = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: address.octets(),
                    },
                    sin6_scope_id: 0,
                };
                send_to(
                    fd,
                    &packet[40..],
                    &sockaddr as *const _ as *const libc::sockaddr,
                    std::mem::size_of_val(&sockaddr) as libc::socklen_t,
                )
                .map_err(|e| CoreError::Sink(format!("IPv6 raw packet send failed: {e}")))
            }
        }
    }
}

fn open_ipv4_socket(fwmark: u32) -> Result<OwnedFd, CoreError> {
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::IPPROTO_RAW,
        )
    };
    if fd < 0 {
        return Err(CoreError::Sink(format!(
            "open IPv4 raw socket: {}",
            io::Error::last_os_error()
        )));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    set_mark(fd.as_raw_fd(), fwmark)?;
    let enabled: libc::c_int = 1;
    set_socket_option(
        fd.as_raw_fd(),
        libc::IPPROTO_IP,
        libc::IP_HDRINCL,
        &enabled,
        "IP_HDRINCL",
    )?;
    Ok(fd)
}

fn open_ipv6_socket(source: Ipv6Addr, protocol: u8, fwmark: u32) -> Result<OwnedFd, CoreError> {
    let fd = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            protocol as libc::c_int,
        )
    };
    if fd < 0 {
        return Err(CoreError::Sink(format!(
            "open IPv6 raw socket: {}",
            io::Error::last_os_error()
        )));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    set_mark(fd.as_raw_fd(), fwmark)?;

    let sockaddr = libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: source.octets(),
        },
        sin6_scope_id: 0,
    };
    let result = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &sockaddr as *const _ as *const libc::sockaddr,
            std::mem::size_of_val(&sockaddr) as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(CoreError::Sink(format!(
            "bind IPv6 raw socket to source {source}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(fd)
}

fn set_mark(fd: libc::c_int, fwmark: u32) -> Result<(), CoreError> {
    let mark = fwmark as libc::c_int;
    set_socket_option(fd, libc::SOL_SOCKET, libc::SO_MARK, &mark, "SO_MARK")
}

fn set_socket_option<T>(
    fd: libc::c_int,
    level: libc::c_int,
    option: libc::c_int,
    value: &T,
    label: &str,
) -> Result<(), CoreError> {
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            value as *const T as *const libc::c_void,
            std::mem::size_of_val(value) as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(CoreError::Sink(format!(
            "configure {label}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn send_to(
    fd: libc::c_int,
    packet: &[u8],
    address: *const libc::sockaddr,
    address_len: libc::socklen_t,
) -> io::Result<()> {
    let sent = unsafe {
        libc::sendto(
            fd,
            packet.as_ptr() as *const libc::c_void,
            packet.len(),
            0,
            address,
            address_len,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent as usize != packet.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            format!("sent {sent} of {} packet bytes", packet.len()),
        ));
    }
    Ok(())
}
