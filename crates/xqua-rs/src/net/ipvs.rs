use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
};

use crate::entropy::splitmix64_hash;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpvsProtocol {
    Tcp,
    Udp,
    Endpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceAddr {
    pub protocol: IpvsProtocol,
    pub addr: SocketAddr,
}

impl ServiceAddr {
    pub fn tcp(addr: SocketAddr) -> Self {
        Self {
            protocol: IpvsProtocol::Tcp,
            addr,
        }
    }

    pub fn udp(addr: SocketAddr) -> Self {
        Self {
            protocol: IpvsProtocol::Udp,
            addr,
        }
    }

    pub fn endpoint(addr: SocketAddr) -> Self {
        Self {
            protocol: IpvsProtocol::Endpoint,
            addr,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpvsScheduler {
    RoundRobin,
    SourceHash,
}

#[derive(Clone, Debug)]
struct Service {
    scheduler: IpvsScheduler,
    backends: Vec<SocketAddr>,
    rr_cursor: usize,
}

#[derive(Clone, Debug, Default)]
pub struct SimIpvs {
    services: BTreeMap<ServiceAddr, Service>,
}

impl SimIpvs {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_service(&mut self, vip: ServiceAddr, scheduler: IpvsScheduler) {
        self.services.insert(
            vip,
            Service {
                scheduler,
                backends: Vec::new(),
                rr_cursor: 0,
            },
        );
    }

    pub fn remove_service(&mut self, vip: &ServiceAddr) -> bool {
        self.services.remove(vip).is_some()
    }

    pub fn add_server(&mut self, vip: &ServiceAddr, backend: SocketAddr) -> bool {
        let Some(service) = self.services.get_mut(vip) else {
            return false;
        };
        if !service.backends.contains(&backend) {
            service.backends.push(backend);
        }
        true
    }

    pub fn remove_server(&mut self, vip: &ServiceAddr, backend: &SocketAddr) -> bool {
        let Some(service) = self.services.get_mut(vip) else {
            return false;
        };
        let before = service.backends.len();
        service.backends.retain(|addr| addr != backend);
        service.backends.len() != before
    }

    pub fn contains(&self, vip: &ServiceAddr) -> bool {
        self.services.contains_key(vip)
    }

    pub fn select_backend(
        &mut self,
        vip: ServiceAddr,
        src: SocketAddr,
        is_node_healthy: impl Fn(IpAddr) -> bool,
    ) -> Option<SocketAddr> {
        let service = self.services.get_mut(&vip)?;
        let healthy: Vec<SocketAddr> = service
            .backends
            .iter()
            .copied()
            .filter(|backend| is_node_healthy(backend.ip()))
            .collect();
        if healthy.is_empty() {
            return None;
        }
        let index = match service.scheduler {
            IpvsScheduler::RoundRobin => {
                let index = service.rr_cursor % healthy.len();
                service.rr_cursor = service.rr_cursor.wrapping_add(1);
                index
            }
            IpvsScheduler::SourceHash => {
                let (hi, lo) = ip_parts(src.ip());
                let mixed = splitmix64_hash(hi ^ lo ^ u64::from(src.port()));
                (mixed as usize) % healthy.len()
            }
        };
        Some(healthy[index])
    }
}

fn ip_parts(ip: IpAddr) -> (u64, u64) {
    match ip {
        IpAddr::V4(v4) => (0, u64::from(u32::from(v4))),
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let hi = u64::from_be_bytes(octets[0..8].try_into().expect("ipv6 hi"));
            let lo = u64::from_be_bytes(octets[8..16].try_into().expect("ipv6 lo"));
            (hi, lo)
        }
    }
}
