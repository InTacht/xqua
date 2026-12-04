use std::{
    collections::BTreeMap,
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimDns {
    records: BTreeMap<String, Vec<IpAddr>>,
}

impl SimDns {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, host: impl Into<String>, ips: Vec<IpAddr>) {
        self.records.insert(host.into(), ips);
    }

    pub fn add_record(&mut self, host: &str, ip: IpAddr) {
        let records = self.records.entry(host.to_string()).or_default();
        if !records.contains(&ip) {
            records.push(ip);
        }
    }

    pub fn remove(&mut self, host: &str) {
        self.records.remove(host);
    }

    pub fn lookup(&self, host: &str) -> &[IpAddr] {
        self.records.get(host).map(Vec::as_slice).unwrap_or(&[])
    }
}

/// Owned socket address used by simulated bind and connect paths.
pub type SimSocketAddr = SocketAddr;

pub trait ToSimSocketAddrs {
    fn to_sim_socket_addrs(&self, dns: &SimDns) -> io::Result<Vec<SocketAddr>>;
}

impl ToSimSocketAddrs for SocketAddr {
    fn to_sim_socket_addrs(&self, _dns: &SimDns) -> io::Result<Vec<SocketAddr>> {
        Ok(vec![*self])
    }
}

impl ToSimSocketAddrs for (IpAddr, u16) {
    fn to_sim_socket_addrs(&self, _dns: &SimDns) -> io::Result<Vec<SocketAddr>> {
        Ok(vec![SocketAddr::new(self.0, self.1)])
    }
}

impl ToSimSocketAddrs for (Ipv4Addr, u16) {
    fn to_sim_socket_addrs(&self, _dns: &SimDns) -> io::Result<Vec<SocketAddr>> {
        Ok(vec![SocketAddr::from(*self)])
    }
}

impl ToSimSocketAddrs for (Ipv6Addr, u16) {
    fn to_sim_socket_addrs(&self, _dns: &SimDns) -> io::Result<Vec<SocketAddr>> {
        Ok(vec![SocketAddr::from(*self)])
    }
}

impl ToSimSocketAddrs for str {
    fn to_sim_socket_addrs(&self, dns: &SimDns) -> io::Result<Vec<SocketAddr>> {
        parse_host_port(self, dns)
    }
}

impl ToSimSocketAddrs for String {
    fn to_sim_socket_addrs(&self, dns: &SimDns) -> io::Result<Vec<SocketAddr>> {
        self.as_str().to_sim_socket_addrs(dns)
    }
}

impl<T> ToSimSocketAddrs for &T
where
    T: ToSimSocketAddrs + ?Sized,
{
    fn to_sim_socket_addrs(&self, dns: &SimDns) -> io::Result<Vec<SocketAddr>> {
        T::to_sim_socket_addrs(*self, dns)
    }
}

fn parse_host_port(input: &str, dns: &SimDns) -> io::Result<Vec<SocketAddr>> {
    let input = input.trim();
    if input.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "empty socket address",
        ));
    }
    if let Ok(addr) = input.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    let (host, port_str) = if let Some(rest) = input.strip_prefix('[') {
        let Some((host, port_str)) = rest.rsplit_once("]:") else {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "bad bracketed socket address",
            ));
        };
        (host, port_str)
    } else {
        let Some((host, port_str)) = input.rsplit_once(':') else {
            return Err(io::Error::new(ErrorKind::InvalidInput, "missing port"));
        };
        (host, port_str)
    };
    if host.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidInput, "empty host"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "bad port"))?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let ips = dns.lookup(host);
    if ips.is_empty() {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!("no dns record for {host}"),
        ));
    }
    Ok(ips
        .iter()
        .copied()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}
