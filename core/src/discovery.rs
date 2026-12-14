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

use iroh::address_lookup::{AddrFilter, AddressLookup};
use iroh::endpoint_info::EndpointInfo;
use iroh::TransportAddr;
use iroh_mdns_address_lookup::{DiscoveryEvent, MdnsAddressLookup};
use n0_future::StreamExt;

use crate::pairing::parse_advertisement;
use netdev::ipnet::IpNet;
use tokio::task::JoinHandle;

use crate::identity::DeviceId;
use crate::transport::IrohTransport;

/// How often devices already heard are read again from the mDNS cache.
///
/// iroh's mDNS stops reporting changes of a device to subscribers while that device is being
/// resolved (when dialing it, for one); its cache still has them. Without this, a pairing window
/// closed during a pairing attempt would look open for good.
const REFRESH: std::time::Duration = std::time::Duration::from_secs(2);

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

/// The addresses other devices can dial to reach sockets bound at `bound`, best first.
///
/// A socket bound to a specific address (as in tests on loopback) is reachable only there; one
/// bound to `0.0.0.0` or `[::]` is reachable on every local address of that family. Link-local
/// IPv6 addresses are left out (they need a scope ID), and so is loopback unless nothing else
/// is bound.
pub fn reachable_addrs(
    bound: &[SocketAddr],
    nets: &LocalNets,
    exclude_virtual: bool,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for b in bound {
        if !b.ip().is_unspecified() {
            out.push(*b);
            continue;
        }
        for (net, _) in nets {
            let ip = net.addr();
            let link_local = matches!(ip, std::net::IpAddr::V6(v6) if v6.is_unicast_link_local());
            if ip.is_ipv4() == b.is_ipv4() && !ip.is_loopback() && !link_local {
                let addr = SocketAddr::new(ip, b.port());
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
    }
    order_addrs(&out, nets, exclude_virtual)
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
    /// Its name, only while it advertises an open pairing window (protocol §3).
    pub pairing: Option<String>,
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
                let mut refresh = tokio::time::interval(REFRESH);
                loop {
                    tokio::select! {
                        event = events.next() => match event {
                            Some(DiscoveryEvent::Discovered { endpoint_info, .. }) => {
                                if endpoint_info.endpoint_id != me {
                                    record(&seen, &endpoint_info, exclude);
                                }
                            }
                            Some(DiscoveryEvent::Expired { endpoint_id }) => {
                                write(&seen).remove(&DeviceId::from_bytes(*endpoint_id.as_bytes()));
                            }
                            Some(_) => {}
                            None => break,
                        },
                        _ = refresh.tick() => {
                            let ids: Vec<DeviceId> = read(&seen).keys().copied().collect();
                            for id in ids {
                                if let Some(info) = cached(&mdns, &id).await {
                                    record(&seen, &info, exclude);
                                }
                            }
                        }
                    }
                }
            }
        });
        Ok(Self { seen, task })
    }

    /// Every device currently heard, trusted or not.
    pub fn devices(&self) -> HashMap<DeviceId, Presence> {
        read(&self.seen).clone()
    }
}

fn read(seen: &Seen) -> std::sync::RwLockReadGuard<'_, HashMap<DeviceId, Presence>> {
    seen.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write(seen: &Seen) -> std::sync::RwLockWriteGuard<'_, HashMap<DeviceId, Presence>> {
    seen.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Stores what a device advertises; a changed advertisement counts as hearing it again.
fn record(seen: &Seen, info: &EndpointInfo, exclude_virtual: bool) {
    let id = DeviceId::from_bytes(*info.endpoint_id.as_bytes());
    let heard: Vec<SocketAddr> = info.ip_addrs().copied().collect();
    let addrs = order_addrs(&heard, &local_nets(), exclude_virtual);
    let pairing = info
        .data
        .user_data()
        .and_then(|d| parse_advertisement(d.as_ref(), &id));
    let mut map = write(seen);
    let last_seen = match map.get(&id) {
        Some(old) if old.addrs == addrs && old.pairing == pairing => old.last_seen,
        _ => now(),
    };
    map.insert(
        id,
        Presence {
            addrs,
            last_seen,
            pairing,
        },
    );
}

/// What iroh's mDNS cache holds for a device right now, if anything.
async fn cached(mdns: &MdnsAddressLookup, id: &DeviceId) -> Option<EndpointInfo> {
    let endpoint = iroh::EndpointId::from_bytes(id.as_bytes()).ok()?;
    let mut stream = mdns.resolve(endpoint)?;
    // A cached entry comes at once; anything later is a fresh lookup this does not wait for.
    let item = tokio::time::timeout(std::time::Duration::from_millis(50), stream.next())
        .await
        .ok()??
        .ok()?;
    Some(item.endpoint_info().clone())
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
    fn reachable_addrs_expand_wildcards_and_keep_specific_binds() {
        let nets: LocalNets = vec![
            ("10.75.76.77/32".parse().unwrap(), AddrRank::Virtual),
            ("192.168.0.50/24".parse().unwrap(), AddrRank::Physical),
            ("127.0.0.1/8".parse().unwrap(), AddrRank::Loopback),
            ("fe80::1/64".parse().unwrap(), AddrRank::Physical),
        ];
        let got = reachable_addrs(&[sa("0.0.0.0:7"), sa("[::]:8")], &nets, false);
        assert_eq!(got, vec![sa("192.168.0.50:7"), sa("10.75.76.77:7")]);
        let got = reachable_addrs(&[sa("0.0.0.0:7")], &nets, true);
        assert_eq!(got, vec![sa("192.168.0.50:7")]);
        assert_eq!(
            reachable_addrs(&[sa("127.0.0.1:9")], &nets, false),
            vec![sa("127.0.0.1:9")]
        );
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
