use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ip_network_table_deps_treebitmap::IpLookupTable;

pub struct CidrTrie {
    v4: IpLookupTable<Ipv4Addr, bool>,
    v6: IpLookupTable<Ipv6Addr, bool>,
}

impl CidrTrie {
    pub fn new() -> Self {
        Self {
            v4: IpLookupTable::new(),
            v6: IpLookupTable::new(),
        }
    }

    pub fn insert(&mut self, cidr: &str) -> bool {
        if let Ok(cidr) = cidr.parse::<ipnet::IpNet>() {
            match cidr {
                ipnet::IpNet::V4(v4) => {
                    self.v4
                        .insert(v4.trunc().addr(), v4.prefix_len() as _, true);
                    true
                }
                ipnet::IpNet::V6(v6) => {
                    self.v6
                        .insert(v6.trunc().addr(), v6.prefix_len() as _, true);
                    true
                }
            }
        } else {
            false
        }
    }

    /// The smallest network that contains `ip`.
    pub fn find(&self, ip: IpAddr) -> Option<ipnet::IpNet> {
        let (addr, len): (IpAddr, _) = match ip {
            IpAddr::V4(v4) => {
                let (addr, len, _) = self.v4.longest_match(v4)?;
                (addr.into(), len)
            }
            IpAddr::V6(v6) => {
                let (addr, len, _) = self.v6.longest_match(v6)?;
                (addr.into(), len)
            }
        };
        ipnet::IpNet::new(addr, len as u8).ok()
    }
}
