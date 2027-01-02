//! Which addresses an outbound request may connect to.
//!
//! An address is public, private or never connected to. A private one,
//! loopback included, is connected to only when a network the deployment
//! lists holds it ([`PrivateNetworks`]). Nothing makes the others
//! reachable: the metadata services, the unspecified, link-local and
//! multicast addresses, the reserved and documentation ranges, and an IPv6
//! address that carries an IPv4 one which is not public.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Class {
    Public,
    Private,
    Never,
}

/// The networks of the private and loopback ranges that a deployment permits
/// requests to; none by default.
#[derive(Debug, Default, Clone)]
pub struct PrivateNetworks(Vec<Network>);

#[derive(Debug, Clone, Copy)]
struct Network {
    address: IpAddr,
    prefix: u8,
}

/// The ranges a listed network must lie inside: private and loopback ones.
const LISTABLE: [(IpAddr, u8); 7] = [
    (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
    (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
    (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
    (IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10),
    (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8),
    (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
    (IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
];

/// An entry of a list of networks that is not one: its position, from 1.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidNetwork(pub usize);

impl std::fmt::Display for InvalidNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "entry {} is not a private or loopback network such as 10.0.0.0/8 \
             or fd00::/8, with no bits set after its prefix",
            self.0
        )
    }
}

impl std::error::Error for InvalidNetwork {}

impl PrivateNetworks {
    /// The networks of `list`, comma separated; an empty text lists none.
    ///
    /// # Errors
    ///
    /// The first entry that is not `address/prefix`, whose prefix is longer
    /// than the address, whose address has bits set after it, or that does
    /// not lie inside a private or loopback range.
    pub fn parse(list: &str) -> Result<Self, InvalidNetwork> {
        if list.trim().is_empty() {
            return Ok(Self::default());
        }
        list.split(',')
            .enumerate()
            .map(|(at, entry)| Network::parse(entry.trim()).ok_or(InvalidNetwork(at + 1)))
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// Whether a request may connect to `address`.
    pub(super) fn permit(&self, address: IpAddr) -> bool {
        match class(address) {
            Class::Public => true,
            Class::Private => self.0.iter().any(|network| network.holds(address)),
            Class::Never => false,
        }
    }
}

impl Network {
    fn parse(entry: &str) -> Option<Self> {
        let (address, prefix) = entry.split_once('/')?;
        if !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let network = Self {
            address: address.parse().ok()?,
            prefix: prefix.parse().ok()?,
        };
        let (bits, width) = bits(network.address);
        let within = (1..=width).contains(&network.prefix);
        (within && bits & !mask(network.prefix) == 0 && network.is_listable()).then_some(network)
    }

    /// Whether every address of the network is in one of [`LISTABLE`].
    fn is_listable(&self) -> bool {
        LISTABLE.iter().any(|&(address, prefix)| {
            self.prefix >= prefix && Self { address, prefix }.holds(self.address)
        })
    }

    fn holds(&self, address: IpAddr) -> bool {
        let (own, width) = bits(self.address);
        let (other, other_width) = bits(address);
        width == other_width && other & mask(self.prefix) == own
    }
}

/// The address's bits, left-aligned in 128, and how many they are.
fn bits(address: IpAddr) -> (u128, u8) {
    match address {
        IpAddr::V4(v4) => (u128::from(v4.to_bits()) << 96, 32),
        IpAddr::V6(v6) => (v6.to_bits(), 128),
    }
}

/// The first `prefix` bits of 128, `prefix` from 1 to 128.
fn mask(prefix: u8) -> u128 {
    u128::MAX << (128 - u32::from(prefix))
}

fn class(address: IpAddr) -> Class {
    match address {
        IpAddr::V4(v4) => class_v4(v4),
        IpAddr::V6(v6) => class_v6(v6),
    }
}

fn class_v4(address: Ipv4Addr) -> Class {
    let [a, b, c, _] = address.octets();
    // Metadata services outside the link-local range: Alibaba's, inside the
    // shared space, and Azure's wire server, on a public address.
    if address == Ipv4Addr::new(100, 100, 100, 200) || address == Ipv4Addr::new(168, 63, 129, 16) {
        return Class::Never;
    }
    match (a, b, c) {
        (0, ..) | (169, 254, _) | (224.., ..) => Class::Never,
        (192, 0, 0 | 2) | (192, 88, 99) | (198, 18 | 19, _) => Class::Never,
        (198, 51, 100) | (203, 0, 113) => Class::Never,
        (10 | 127, ..) | (192, 168, _) => Class::Private,
        (172, 16..=31, _) | (100, 64..=127, _) => Class::Private,
        _ => Class::Public,
    }
}

fn class_v6(address: Ipv6Addr) -> Class {
    let segments = address.segments();
    let embedded = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        match class_v4(Ipv4Addr::new(a, b, c, d)) {
            Class::Public => Class::Public,
            Class::Private | Class::Never => Class::Never,
        }
    };
    // Cloud metadata and identity endpoints inside the unique local range:
    // EC2's metadata and pod identity services, and Google's metadata.
    let endpoints = [
        Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
        Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023),
        Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254),
    ];
    if endpoints.contains(&address) {
        return Class::Never;
    }
    if address.is_loopback() {
        return Class::Private;
    }
    match segments {
        // Unique local addresses.
        [first, ..] if first & 0xfe00 == 0xfc00 => Class::Private,
        // IPv4-mapped, and NAT64's well-known prefix.
        [0, 0, 0, 0, 0, 0xffff, high, low] | [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
            embedded(high, low)
        }
        // 6to4.
        [0x2002, high, low, ..] => embedded(high, low),
        // Protocol assignments (Teredo among them) and documentation.
        [0x2001, second, ..] if second < 0x0200 || second == 0x0db8 => Class::Never,
        [0x3fff, second, ..] if second < 0x1000 => Class::Never,
        // The rest of global unicast.
        [first, ..] if first & 0xe000 == 0x2000 => Class::Public,
        _ => Class::Never,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(address: &str) -> Class {
        class(address.parse().unwrap())
    }

    #[test]
    fn addresses_are_classed() {
        for (class, addresses) in [
            (
                Class::Public,
                &[
                    "1.1.1.1",
                    "140.82.112.3",
                    "172.15.255.255",
                    "172.32.0.0",
                    "100.63.255.255",
                    "100.128.0.0",
                    "2606:4700::1111",
                    "::ffff:1.1.1.1",
                    "64:ff9b::101:101",
                    "2002:101:101::1",
                ][..],
            ),
            (
                Class::Private,
                &[
                    "127.0.0.1",
                    "127.255.255.254",
                    "10.0.0.1",
                    "172.16.0.1",
                    "172.31.255.255",
                    "192.168.1.1",
                    "100.64.0.1",
                    "::1",
                    "fc00::1",
                    "fd12:3456::1",
                ][..],
            ),
            (
                Class::Never,
                &[
                    "0.0.0.0",
                    "0.1.2.3",
                    "169.254.169.254",
                    "169.254.0.1",
                    "100.100.100.200",
                    "168.63.129.16",
                    "224.0.0.1",
                    "240.0.0.1",
                    "255.255.255.255",
                    "192.0.0.1",
                    "192.0.2.1",
                    "192.88.99.1",
                    "198.18.0.1",
                    "198.51.100.1",
                    "203.0.113.1",
                    "::",
                    "::2",
                    "::127.0.0.1",
                    "fd00:ec2::254",
                    "fd00:ec2::23",
                    "fd20:ce::254",
                    "fe80::1",
                    "fec0::1",
                    "ff02::1",
                    "100::1",
                    "2001::1",
                    "2001:db8::1",
                    "3fff::1",
                    "5f00::1",
                    "::ffff:127.0.0.1",
                    "::ffff:10.0.0.1",
                    "::ffff:169.254.169.254",
                    "64:ff9b::a00:1",
                    "64:ff9b:1::1",
                    "2002:a9fe:a9fe::1",
                ][..],
            ),
        ] {
            for address in addresses {
                assert_eq!(of(address), class, "{address}");
            }
        }
    }

    #[test]
    fn a_listed_network_permits_its_private_addresses_and_no_other() {
        let listed = PrivateNetworks::parse("10.1.0.0/16, ::1/128,100.64.0.0/10,fc00::/7").unwrap();
        for (address, permitted) in [
            ("10.1.2.3", true),
            ("10.2.0.1", false),
            ("127.0.0.1", false),
            ("::1", true),
            ("fd00::1", true),
            ("1.1.1.1", true),
            ("169.254.169.254", false),
            ("169.254.1.1", false),
            ("fd00:ec2::254", false),
            ("fd00:ec2::23", false),
            ("fd20:ce::254", false),
            ("100.64.0.1", true),
            ("100.100.100.200", false),
            ("224.0.0.1", false),
            ("::", false),
            ("::ffff:10.1.2.3", false),
        ] {
            let address = address.parse().unwrap();
            assert_eq!(listed.permit(address), permitted, "{address}");
        }
        let none = PrivateNetworks::default();
        assert!(!none.permit("127.0.0.1".parse().unwrap()));
        assert!(none.permit("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn a_malformed_or_boundless_network_is_refused() {
        for list in [
            "10.0.0.0",
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/33",
            "::1/129",
            "10.0.0.1/8",
            "10.0.0.0/+8",
            "10.0.0.0/",
            "localhost/8",
            "10.0.0.0/8/8",
            // Not inside a private or loopback range.
            "0.0.0.0/1",
            "128.0.0.0/1",
            "10.0.0.0/7",
            "172.0.0.0/8",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "1.1.1.1/32",
            "::/1",
            "fc00::/6",
            "::/127",
            "::ffff:10.0.0.0/104",
        ] {
            assert_eq!(PrivateNetworks::parse(list).unwrap_err(), InvalidNetwork(1));
        }
        let second = PrivateNetworks::parse("10.0.0.0/8,").unwrap_err();
        assert_eq!(second, InvalidNetwork(2));
        assert!(PrivateNetworks::parse(" ").unwrap().0.is_empty());
    }
}
