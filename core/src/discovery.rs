// SPDX-License-Identifier: Apache-2.0
//! Finding devices on the local network over mDNS (spec §6, protocol §3).
//!
//! The advertisement carries only the device ID and its socket addresses; addresses on virtual
//! and VPN interfaces (Docker, VPN tunnels, Tailscale) can be left out of it. mDNS does not keep
//! the order of addresses, so the receiver orders them: addresses on the same subnet as one of
//! its physical interfaces first, then unclassified ones, then virtual and VPN ones, loopback
//! last. Everything heard is a hint: a device ID is proven only by the handshake when dialing.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use iroh::address_lookup::AddrFilter;
use iroh::TransportAddr;
use iroh_mdns_address_lookup::{DiscoveryEvent, MdnsAddressLookup};
use n0_future::StreamExt;
use netdev::ipnet::IpNet;
use tokio::task::JoinHandle;

use crate::identity::DeviceId;
use crate::transport::IrohTransport;

/// mDNS service name: records look like `<endpoint id>._zarpa0._udp.local`.
pub const SERVICE_NAME: &str = "zarpa0";

/// How preferable an address is to dial, best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AddrRank {
    /// On a physical Ethernet or Wi-Fi interface.
    Physical,
    /// Not matched to a local interface, or not classifiable.
    Other,
    /// On a virtual, tunnel or VPN interface.
    Virtual,
    /// Loopback: only useful between daemons on the same machine.
    Loopback,
}

/// Name prefixes of interfaces that are virtual even when the OS does not say so.
const VIRTUAL_PREFIXES: &[&str] = &[
    "docker",
    "br-",
    "veth",
    "virbr",
    "vmnet",
    "vboxnet",
    "tun",
    "tap",
    "wg",
    "utun",
    "zt",
    "tailscale",
    "vEthernet",
];

/// Classifies one interface from what the OS reports about it.
pub fn classify_interface(name: &str, physical: bool, tunnel: bool, loopback: bool) -> AddrRank {
    let lower = name.to_ascii_lowercase();
    if loopback {
        AddrRank::Loopback
    } else if tunnel
        || lower.contains("vpn")
        || VIRTUAL_PREFIXES
            .iter()
            .any(|p| lower.starts_with(&p.to_ascii_lowercase()))
    {
        AddrRank::Virtual
    } else if physical {
        AddrRank::Physical
    } else {
        AddrRank::Other
    }
}

/// This machine's subnets and the rank of the interface each one is on.
pub type LocalNets = Vec<(IpNet, AddrRank)>;

/// Reads the subnets of this machine's interfaces.
pub fn local_nets() -> LocalNets {
    let mut nets = Vec::new();
    for iface in netdev::get_interfaces() {
        let rank = classify_interface(
            &iface.name,
            iface.is_physical(),
            iface.is_tun(),
            iface.is_loopback(),
        );
        nets.extend(
            iface
                .ip_addrs_with_prefix()
                .into_iter()
                .map(|net| (net, rank)),
        );
    }
    nets
}

/// Ranks an address, ours or a peer's, by the local subnet it falls in.
///
/// A peer's address on the same subnet as our Ethernet is reachable directly; one on the subnet
/// of a local VPN only through the tunnel. Tailscale's 100.64.0.0/10 counts as virtual even with
/// no local interface on it. The most specific matching subnet wins.
pub fn rank_of(addr: &SocketAddr, nets: &LocalNets) -> AddrRank {
    let ip = addr.ip();
    if ip.is_loopback() {
        return AddrRank::Loopback;
    }
    if let Some((_, rank)) = nets
        .iter()
        .filter(|(net, _)| net.contains(&ip))
        .max_by_key(|(net, _)| net.prefix_len())
    {
        return *rank;
    }
    match ip {
        IpAddr::V4(v4) if v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64 => {
            AddrRank::Virtual
        }
        _ => AddrRank::Other,
    }
}

/// Sorts `addrs` best first; drops virtual and VPN addresses if `exclude_virtual`.
///
/// The sort is stable, so the original order is kept within one rank.
pub fn order_addrs(
    addrs: &[SocketAddr],
    nets: &LocalNets,
    exclude_virtual: bool,
) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = addrs
        .iter()
        .copied()
        .filter(|a| !(exclude_virtual && rank_of(a, nets) == AddrRank::Virtual))
        .collect();
    out.sort_by_key(|a| rank_of(a, nets));
    out
}

/// Discovery settings.
#[derive(Debug, Clone, Copy, Default)]
pub struct DiscoveryOptions {
    /// Leave addresses on virtual and VPN interfaces out of the advertisement and out of the
    /// addresses kept for other devices (otherwise they are only put last).
    pub exclude_virtual: bool,
}

/// A device heard on the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presence {
    /// Advertised socket addresses, best first for this machine.
    pub addrs: Vec<SocketAddr>,
    /// When it was last heard, in seconds since the Unix epoch.
    pub last_seen: u64,
}

type Seen = Arc<RwLock<HashMap<DeviceId, Presence>>>;

/// mDNS advertisement of this device plus the devices heard around it.
///
/// Dropping it stops listening; advertising stops with the endpoint.
#[derive(Debug)]
pub struct Discovery {
    seen: Seen,
    task: JoinHandle<()>,
}

impl Drop for Discovery {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Discovery {
    /// Starts advertising `transport`'s endpoint and listening for other devices.
    ///
    /// Must run inside a tokio runtime.
    pub async fn start(
        transport: &IrohTransport,
        options: DiscoveryOptions,
    ) -> Result<Self, crate::transport::TransportError> {
        let err = |e: &dyn std::fmt::Display| crate::transport::TransportError::Bind(e.to_string());
        let exclude = options.exclude_virtual;
        let filter = AddrFilter::new(move |addrs: &Vec<TransportAddr>| {
            let nets = local_nets();
            let ips: Vec<SocketAddr> = addrs
                .iter()
                .filter_map(|a| match a {
                    TransportAddr::Ip(ip) => Some(*ip),
                    _ => None,
                })
                .collect();
            Cow::Owned(
                order_addrs(&ips, &nets, exclude)
                    .into_iter()
                    .map(TransportAddr::Ip)
                    .collect(),
            )
        });
        let endpoint = transport.endpoint();
        let mdns = MdnsAddressLookup::builder()
            .service_name(SERVICE_NAME)
            .addr_filter(filter)
            .build(endpoint.id())
            .map_err(|e| err(&e))?;
        endpoint
            .address_lookup()
            .map_err(|e| err(&e))?
            .add(mdns.clone());
        let mut events = mdns.subscribe().await;

        let me = transport.endpoint().id();
        let seen: Seen = Arc::default();
        let task = tokio::spawn({
            let seen = Arc::clone(&seen);
            async move {
                while let Some(event) = events.next().await {
                    let mut map = match seen.write() {
                        Ok(map) => map,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    match event {
                        DiscoveryEvent::Discovered { endpoint_info, .. } => {
                            if endpoint_info.endpoint_id == me {
                                continue;
                            }
                            let id = DeviceId::from_bytes(*endpoint_info.endpoint_id.as_bytes());
                            let heard: Vec<SocketAddr> =
                                endpoint_info.ip_addrs().copied().collect();
                            let addrs = order_addrs(&heard, &local_nets(), exclude);
                            map.insert(
                                id,
                                Presence {
                                    addrs,
                                    last_seen: now(),
                                },
                            );
                        }
                        DiscoveryEvent::Expired { endpoint_id } => {
                            map.remove(&DeviceId::from_bytes(*endpoint_id.as_bytes()));
                        }
                        _ => {}
                    }
                }
            }
        });
        Ok(Self { seen, task })
    }

    /// Every device currently heard, trusted or not.
    pub fn devices(&self) -> HashMap<DeviceId, Presence> {
        match self.seen.read() {
            Ok(map) => map.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn interfaces_are_classified_by_flags_and_name() {
        assert_eq!(
            classify_interface("enp2s0", true, false, false),
            AddrRank::Physical
        );
        assert_eq!(
            classify_interface("wlan0", true, false, false),
            AddrRank::Physical
        );
        assert_eq!(
            classify_interface("obscuravpn", false, true, false),
            AddrRank::Virtual
        );
        assert_eq!(
            classify_interface("tailscale0", false, true, false),
            AddrRank::Virtual
        );
        // Named like a VPN even if the OS reports hardware behind it.
        assert_eq!(
            classify_interface("myvpn0", true, false, false),
            AddrRank::Virtual
        );
        assert_eq!(
            classify_interface("docker0", false, false, false),
            AddrRank::Virtual
        );
        assert_eq!(
            classify_interface("vEthernet (WSL)", false, false, false),
            AddrRank::Virtual
        );
        assert_eq!(
            classify_interface("lo", false, false, true),
            AddrRank::Loopback
        );
        assert_eq!(
            classify_interface("eth9", false, false, false),
            AddrRank::Other
        );
    }

    fn net(s: &str, rank: AddrRank) -> (IpNet, AddrRank) {
        (s.parse().unwrap(), rank)
    }

    /// The owner's machine: Ethernet, a VPN tunnel and Tailscale.
    fn owner_nets() -> LocalNets {
        vec![
            net("192.168.0.50/24", AddrRank::Physical),
            net("10.75.76.77/16", AddrRank::Virtual),
            net("100.112.238.23/32", AddrRank::Virtual),
            net("127.0.0.1/8", AddrRank::Loopback),
        ]
    }

    #[test]
    fn peer_addresses_are_ranked_by_the_local_subnet_they_fall_in() {
        let nets = owner_nets();
        assert_eq!(rank_of(&sa("192.168.0.23:1"), &nets), AddrRank::Physical);
        assert_eq!(rank_of(&sa("10.75.3.4:1"), &nets), AddrRank::Virtual);
        assert_eq!(
            rank_of(&sa("100.70.1.2:1"), &nets),
            AddrRank::Virtual,
            "tailscale range"
        );
        assert_eq!(rank_of(&sa("172.16.0.2:1"), &nets), AddrRank::Other);
        assert_eq!(rank_of(&sa("127.0.0.1:1"), &nets), AddrRank::Loopback);
        assert_eq!(rank_of(&sa("[fe80::1]:1"), &nets), AddrRank::Other);
    }

    #[test]
    fn the_most_specific_subnet_wins() {
        let nets = vec![
            net("10.0.0.0/8", AddrRank::Physical),
            net("10.75.0.0/16", AddrRank::Virtual),
        ];
        assert_eq!(rank_of(&sa("10.75.1.1:1"), &nets), AddrRank::Virtual);
        assert_eq!(rank_of(&sa("10.1.1.1:1"), &nets), AddrRank::Physical);
    }

    #[test]
    fn physical_addresses_come_first_and_virtual_last() {
        // What mDNS delivered on the owner's machine: sorted, VPN first.
        let heard = [
            sa("10.75.76.77:4000"),
            sa("100.112.238.23:4000"),
            sa("127.0.0.1:4000"),
            sa("172.16.0.2:4000"),
            sa("192.168.0.50:4000"),
        ];
        assert_eq!(
            order_addrs(&heard, &owner_nets(), false),
            [
                sa("192.168.0.50:4000"),
                sa("172.16.0.2:4000"),
                sa("10.75.76.77:4000"),
                sa("100.112.238.23:4000"),
                sa("127.0.0.1:4000")
            ]
        );
        assert_eq!(
            order_addrs(&heard, &owner_nets(), true),
            [
                sa("192.168.0.50:4000"),
                sa("172.16.0.2:4000"),
                sa("127.0.0.1:4000")
            ]
        );
    }

    #[test]
    fn this_machine_has_a_loopback_subnet() {
        let nets = local_nets();
        assert!(
            nets.iter().any(|(_, r)| *r == AddrRank::Loopback),
            "{nets:?}"
        );
    }
}
