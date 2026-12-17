//! Raw IPv4/IPv6 packet sender for generated NFQUEUE batch packets.
//!
//! This path is intentionally separate from NFQUEUE verdicts. Generated
//! packets carry a socket mark so nftables rules can exclude them from capture.

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use bosphorus_core::packet::PacketView;
use bosphorus_core::CoreError;

pub struct RawPacketSender {
    ipv4: Option<OwnedFd>,
    ipv6: Option<OwnedFd>,
    fwmark: u32,
}

impl RawPacketSender {
    pub fn new(fwmark: u32) -> Self {
        Self {
            ipv4: None,
            ipv6: None,
            fwmark,
        }
    }

    pub fn send(&mut self, packet: &[u8]) -> Result<(), CoreError> {
        let view = PacketView::parse(packet)
            .map_err(|e| CoreError::Sink(format!("invalid generated IP packet: {e}")))?;
        let destination = view.dst_ip();

        let result = match destination {
            IpAddr::V4(address) => {
                if self.ipv4.is_none() {
                    self.ipv4 = Some(open_raw_socket(
                        libc::AF_INET,
                        libc::IPPROTO_RAW,
                        libc::IPPROTO_IP,
                        libc::IP_HDRINCL,
                        self.fwmark,
                    )?);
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
                    self.ipv4.as_ref().expect("socket initialized").as_raw_fd(),
                    packet,
                    &sockaddr as *const _ as *const libc::sockaddr,
                    std::mem::size_of_val(&sockaddr) as libc::socklen_t,
                )
            }
            IpAddr::V6(address) => {
                if self.ipv6.is_none() {
                    self.ipv6 = Some(open_raw_socket(
                        libc::AF_INET6,
                        libc::IPPROTO_RAW,
                        libc::IPPROTO_IPV6,
                        libc::IPV6_HDRINCL,
                        self.fwmark,
                    )?);
                }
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
                    self.ipv6.as_ref().expect("socket initialized").as_raw_fd(),
                    packet,
                    &sockaddr as *const _ as *const libc::sockaddr,
                    std::mem::size_of_val(&sockaddr) as libc::socklen_t,
                )
            }
        };

        result.map_err(|e| CoreError::Sink(format!("raw packet send failed: {e}")))
    }
}

fn open_raw_socket(
    domain: libc::c_int,
    protocol: libc::c_int,
    option_level: libc::c_int,
    header_option: libc::c_int,
    fwmark: u32,
) -> Result<OwnedFd, CoreError> {
    let fd = unsafe { libc::socket(domain, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol) };
    if fd < 0 {
        return Err(CoreError::Sink(format!(
            "open raw packet socket: {}",
            io::Error::last_os_error()
        )));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };

    let mark = fwmark as libc::c_int;
    set_socket_option(
        fd.as_raw_fd(),
        libc::SOL_SOCKET,
        libc::SO_MARK,
        &mark,
        "SO_MARK",
    )?;
    let enabled: libc::c_int = 1;
    set_socket_option(
        fd.as_raw_fd(),
        option_level,
        header_option,
        &enabled,
        "raw IP header inclusion",
    )?;

    Ok(fd)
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
