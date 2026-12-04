use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use crate::{entropy::SimRng, node::NodeId};

pub const DEFAULT_BUGGIFY_PPM: u32 = 250_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidPpmError {
    pub ppm: u32,
}

impl fmt::Display for InvalidPpmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ppm {} exceeds 1_000_000", self.ppm)
    }
}

impl std::error::Error for InvalidPpmError {}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuggifyStats {
    pub evaluations: u64,
    pub activations: u64,
}

#[derive(Clone, Debug)]
pub struct BuggifyRegistry {
    enabled: bool,
    sites: BTreeMap<String, BuggifyStats>,
    disabled_nodes: BTreeSet<NodeId>,
}

impl BuggifyRegistry {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            sites: BTreeMap::new(),
            disabled_nodes: BTreeSet::new(),
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn try_fire(
        &mut self,
        site_id: &str,
        ppm: u32,
        rng: &mut SimRng,
    ) -> Result<bool, InvalidPpmError> {
        if ppm > 1_000_000 {
            return Err(InvalidPpmError { ppm });
        }
        let stats = self.sites.entry(site_id.to_string()).or_default();
        stats.evaluations = stats.evaluations.saturating_add(1);
        if !self.enabled {
            return Ok(false);
        }
        let fired = rng.chance_ppm(ppm);
        if fired {
            stats.activations = stats.activations.saturating_add(1);
        }
        Ok(fired)
    }

    pub fn fire(&mut self, site_id: &str, ppm: u32, rng: &mut SimRng) -> bool {
        self.try_fire(site_id, ppm, rng)
            .expect("buggify ppm exceeds 1_000_000")
    }

    pub fn fire_default(&mut self, site_id: &str, rng: &mut SimRng) -> bool {
        self.fire(site_id, DEFAULT_BUGGIFY_PPM, rng)
    }

    pub fn disable_node(&mut self, node: NodeId) {
        self.disabled_nodes.insert(node);
    }

    pub fn enable_node(&mut self, node: &NodeId) {
        self.disabled_nodes.remove(node);
    }

    pub fn is_node_enabled(&self, node: &NodeId) -> bool {
        self.enabled && !self.disabled_nodes.contains(node)
    }

    pub fn try_fire_on_node(
        &mut self,
        node: &NodeId,
        site_id: &str,
        ppm: u32,
        rng: &mut SimRng,
    ) -> Result<bool, InvalidPpmError> {
        if ppm > 1_000_000 {
            return Err(InvalidPpmError { ppm });
        }
        let enabled = self.is_node_enabled(node);
        let stats = self.sites.entry(site_id.to_string()).or_default();
        stats.evaluations = stats.evaluations.saturating_add(1);
        if !enabled {
            return Ok(false);
        }
        let fired = rng.chance_ppm(ppm);
        if fired {
            stats.activations = stats.activations.saturating_add(1);
        }
        Ok(fired)
    }

    pub fn fire_on_node(
        &mut self,
        node: &NodeId,
        site_id: &str,
        ppm: u32,
        rng: &mut SimRng,
    ) -> bool {
        self.try_fire_on_node(node, site_id, ppm, rng)
            .expect("buggify ppm exceeds 1_000_000")
    }

    pub fn stats(&self) -> &BTreeMap<String, BuggifyStats> {
        &self.sites
    }
}

impl Default for BuggifyRegistry {
    fn default() -> Self {
        Self::new(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entropy::SimSeed;

    #[test]
    fn try_fire_rejects_ppm_even_when_disabled_and_records_certain_hits() {
        let mut disabled = BuggifyRegistry::new(false);
        let mut rng = SimRng::new(SimSeed(1));
        let err = disabled.try_fire("disk", 1_000_001, &mut rng).unwrap_err();
        assert_eq!(err.ppm, 1_000_001);
        assert!(disabled.stats().get("disk").is_none());
        assert!(!disabled.is_enabled());
        assert!(!disabled.try_fire("disk", 1_000_000, &mut rng).unwrap());
        assert_eq!(disabled.stats()["disk"].evaluations, 1);
        assert_eq!(disabled.stats()["disk"].activations, 0);

        let mut enabled = BuggifyRegistry::default();
        assert!(enabled.is_enabled());
        enabled.set_enabled(false);
        assert!(!enabled.fire("net", 1_000_000, &mut rng));
        enabled.set_enabled(true);
        assert!(enabled.fire("net", 1_000_000, &mut rng));
        assert_eq!(enabled.stats()["net"].evaluations, 2);
        assert_eq!(enabled.stats()["net"].activations, 1);
        assert!(!enabled.fire("net", 0, &mut rng));
        assert_eq!(enabled.stats()["net"].activations, 1);
    }

    #[test]
    fn default_ppm_and_per_node_mask_skip_the_draw() {
        assert_eq!(DEFAULT_BUGGIFY_PPM, 250_000);
        let node = NodeId("n0".into());
        let mut registry = BuggifyRegistry::default();
        let mut rng = SimRng::new(SimSeed(3));
        let mut before = rng.clone();
        registry.disable_node(node.clone());
        assert!(!registry.is_node_enabled(&node));
        assert!(
            !registry
                .try_fire_on_node(&node, "disk", 1_000_000, &mut rng)
                .unwrap()
        );
        assert_eq!(rng.next_u64(), before.next_u64());
        assert_eq!(registry.stats()["disk"].evaluations, 1);
        assert_eq!(registry.stats()["disk"].activations, 0);
        let err = registry
            .try_fire_on_node(&node, "late", 1_000_001, &mut rng)
            .unwrap_err();
        assert_eq!(err.ppm, 1_000_001);
        assert!(registry.stats().get("late").is_none());
        registry.enable_node(&node);
        assert!(registry.fire_on_node(&node, "disk", 1_000_000, &mut rng));
        assert!(
            registry.fire_default("site", &mut rng) || !registry.fire_default("site", &mut rng)
        );
    }
}
