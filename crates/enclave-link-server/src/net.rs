//! What this host knows about its own network: LAN addresses, default gateways, container or not.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Interfaces of containers and virtual machines: their addresses are no use to devices.
const VIRTUAL: [&str; 10] = [
    "docker", "br-", "veth", "virbr", "lxcbr", "lxdbr", "incusbr", "podman", "cni", "flannel",
];

/// Private IPv4 addresses of this host, for `info.addr` and the setup line.
pub fn lan_ips() -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| !VIRTUAL.iter().any(|p| i.name.starts_with(p)))
        .map(|i| i.ip())
        .filter(|ip| matches!(ip, IpAddr::V4(v4) if v4.is_private()))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Docker or Podman. The interface address is then usually one only this host can reach.
pub fn in_container() -> bool {
    ["/.dockerenv", "/run/.containerenv"]
        .iter()
        .any(|p| std::path::Path::new(p).exists())
}

/// A network in CIDR notation; a bare address is a single host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u32,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Cidr> {
        let (addr, prefix) = match s.trim().split_once('/') {
            Some((a, p)) => (a.parse::<IpAddr>().ok()?, Some(p.parse::<u32>().ok()?)),
            None => (s.trim().parse::<IpAddr>().ok()?, None),
        };
        let bits = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(bits);
        (prefix <= bits).then_some(Cidr { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let diff = u32::from(a) ^ u32::from(b);
                self.prefix == 0 || diff >> (32 - self.prefix) == 0
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let diff = u128::from(a) ^ u128::from(b);
                self.prefix == 0 || diff >> (128 - self.prefix) == 0
            }
            _ => false,
        }
    }
}

/// The default gateways of this network namespace (Linux; empty elsewhere).
pub fn default_gateways() -> Vec<IpAddr> {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let mut v = gateways_v4(&read("/proc/net/route"));
    v.extend(gateways_v6(&read("/proc/net/ipv6_route")));
    v
}

/// `/proc/net/route`: interface, destination, gateway (hex, host byte order), …, mask.
fn gateways_v4(table: &str) -> Vec<IpAddr> {
    table
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let gw = u32::from_str_radix(f.get(2)?, 16).ok()?;
            (f[1] == "00000000" && *f.get(7)? == "00000000" && gw != 0)
                .then(|| IpAddr::V4(Ipv4Addr::from(gw.to_ne_bytes())))
        })
        .collect()
}

/// `/proc/net/ipv6_route`: destination, prefix, source, prefix, next hop, …
fn gateways_v6(table: &str) -> Vec<IpAddr> {
    table
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let gw = u128::from_str_radix(f.get(4)?, 16).ok()?;
            (f[0].bytes().all(|b| b == b'0') && f[1] == "00" && gw != 0)
                .then(|| IpAddr::V6(Ipv6Addr::from(gw)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr() {
        let c = |s: &str| Cidr::parse(s).unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(c("192.168.1.0/24").contains(ip("192.168.1.200")));
        assert!(c("192.168.1.77/24").contains(ip("::ffff:192.168.1.5")));
        assert!(!c("192.168.1.0/24").contains(ip("192.168.2.1")));
        assert!(c("10.0.0.5").contains(ip("10.0.0.5")) && !c("10.0.0.5").contains(ip("10.0.0.6")));
        assert!(c("0.0.0.0/0").contains(ip("8.8.8.8")) && !c("0.0.0.0/0").contains(ip("::1")));
        assert!(c("fd00:1::/32").contains(ip("fd00:1:2::3")));
        for bad in [
            "",
            "192.168.1.0/33",
            "fd00::/129",
            "192.168.1.0/",
            "lan",
            "1.2.3.4/-1",
        ] {
            assert!(Cidr::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    #[cfg(target_endian = "little")]
    fn reads_the_route_tables_of_a_container() {
        let v4 = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                  eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
                  eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";
        assert_eq!(gateways_v4(v4), ["172.18.0.1".parse::<IpAddr>().unwrap()]);
        let v6 = "fd3b48a9a83e00000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n\
                  00000000000000000000000000000000 00 00000000000000000000000000000000 00 fd3b48a9a83e00000000000000000001 00000400 00000001 00000000 00000003 eth0\n\
                  00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n";
        assert_eq!(
            gateways_v6(v6),
            ["fd3b:48a9:a83e::1".parse::<IpAddr>().unwrap()]
        );
        assert!(gateways_v4("").is_empty() && gateways_v6("garbage").is_empty());
    }
}
