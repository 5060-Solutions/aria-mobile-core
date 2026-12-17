//! Preserve the interface of an IPv6 link-local DNS server from the phone.
//!
//! Hickory 0.26 configures a server by IP, without a zone. Carry the interface
//! on the wildcard client address of each connection. Restore it on the
//! destination before opening a socket. Two networks can both use fe80::1.
use super::Server;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};

use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ProtocolConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{tcp::TcpClientStream, udp::UdpClientStream, NetError};
use hickory_resolver::{ConnectionProvider, PoolContext};

pub(super) fn set_interface(server: &mut NameServerConfig, interface: u32) {
    let local = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, interface);
    for connection in &mut server.connections {
        connection.bind_addr = Some(SocketAddr::V6(local));
    }
}

fn scoped_destination(ip: IpAddr, cfg: &ConnectionConfig) -> Option<SocketAddr> {
    let (IpAddr::V6(ip), Some(SocketAddr::V6(local))) = (ip, cfg.bind_addr) else {
        return None;
    };
    if !ip.is_unicast_link_local() || local.scope_id() == 0 || !local.ip().is_unspecified() {
        return None;
    }
    Some(
        Server {
            ip: IpAddr::V6(ip),
            scope_id: local.scope_id(),
        }
        .socket_addr(cfg.port),
    )
}

#[derive(Default, Clone)]
pub(super) struct PlatformDns(TokioRuntimeProvider);

impl ConnectionProvider for PlatformDns {
    type RuntimeProvider = TokioRuntimeProvider;
    type Conn = <TokioRuntimeProvider as ConnectionProvider>::Conn;
    type FutureConn = <TokioRuntimeProvider as ConnectionProvider>::FutureConn;

    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        &self.0
    }

    fn new_connection(
        &self,
        ip: IpAddr,
        cfg: &ConnectionConfig,
        cx: &PoolContext,
    ) -> Result<Self::FutureConn, NetError> {
        // Match the standard provider's timeout, port selection and concurrency.
        // Let the OS choose a source address on the destination's interface.
        let opts = &cx.options;
        match (&cfg.protocol, scoped_destination(ip, cfg)) {
            (ProtocolConfig::Udp, Some(remote)) => {
                let udp = UdpClientStream::builder(remote, self.0.clone())
                    .with_timeout(Some(opts.timeout))
                    .with_os_port_selection(opts.os_port_selection)
                    .avoid_local_ports(opts.avoid_local_udp_ports.clone());
                Ok(Box::pin(async move { Ok(udp.exchange()) }))
            }
            (ProtocolConfig::Tcp, Some(remote)) => Ok(Box::pin(TcpClientStream::exchange(
                remote,
                None,
                opts.timeout,
                Some(opts.max_active_requests),
                self.0.clone(),
            ))),
            _ => self.0.new_connection(ip, cfg, cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::config_for;

    #[test]
    fn same_link_local_address_keeps_both_interfaces_for_udp_and_tcp() {
        let servers = ["fe80::1%7", "fe80::1%14"].map(|name| Server::parse(name).unwrap());
        let config = config_for(&servers);
        assert_eq!(config.name_servers().len(), 2);
        for (entry, server) in config.name_servers().iter().zip(&servers) {
            assert_eq!(entry.connections.len(), 2);
            assert!(matches!(entry.connections[0].protocol, ProtocolConfig::Udp));
            assert!(matches!(entry.connections[1].protocol, ProtocolConfig::Tcp));
            for conn in &entry.connections {
                assert_eq!(
                    scoped_destination(entry.ip, conn),
                    Some(server.socket_addr(53))
                );
            }
        }
    }

    #[test]
    fn ordinary_nameservers_use_the_native_runtime() {
        for name in ["192.0.2.1", "fd00::1", "fe80::1"] {
            let server = Server::parse(name).unwrap();
            let config = config_for(&[server]);
            let entry = &config.name_servers()[0];
            for conn in &entry.connections {
                assert!(conn.bind_addr.is_none());
                assert_eq!(scoped_destination(entry.ip, conn), None);
            }
        }
    }
}
