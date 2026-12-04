use std::{
    any::{Any, TypeId},
    cell::RefCell,
    fmt,
};

use crate::node::{NodeId, ShardId};

thread_local! {
    static CURRENT_NODE: RefCell<Option<NodeId>> = const { RefCell::new(None) };
    static CURRENT_SHARD: RefCell<Option<ShardId>> = const { RefCell::new(None) };
}

pub fn current_node_id() -> Option<NodeId> {
    CURRENT_NODE.with(|slot| slot.borrow().clone())
}

pub(crate) fn set_current_node(node: Option<NodeId>) {
    CURRENT_NODE.with(|slot| *slot.borrow_mut() = node);
}

pub fn current_shard_id() -> Option<ShardId> {
    CURRENT_SHARD.with(|slot| slot.borrow().clone())
}

pub(crate) fn set_current_shard(shard: Option<ShardId>) {
    CURRENT_SHARD.with(|slot| *slot.borrow_mut() = shard);
}

pub trait SimPlugin: Send + Sync + fmt::Debug + Any {
    fn name(&self) -> &'static str;
    fn on_node_create(&mut self, _node: &NodeId, _generation: u64) {}
    fn on_node_kill(&mut self, _node: &NodeId, _killed_generation: u64) {}
    fn on_node_restart(&mut self, _node: &NodeId, _new_generation: u64) {}
    fn reset_all(&mut self) {}
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

#[derive(Default)]
pub struct PluginRegistry {
    plugins: Vec<(TypeId, Box<dyn SimPlugin>)>,
}

impl PluginRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<P: SimPlugin + 'static>(&mut self, plugin: P) {
        let type_id = TypeId::of::<P>();
        if let Some((_, slot)) = self.plugins.iter_mut().find(|(id, _)| *id == type_id) {
            *slot = Box::new(plugin);
            return;
        }
        self.plugins.push((type_id, Box::new(plugin)));
    }

    pub fn get<P: SimPlugin + 'static>(&self) -> Option<&P> {
        let type_id = TypeId::of::<P>();
        self.plugins
            .iter()
            .find(|(id, _)| *id == type_id)
            .and_then(|(_, plugin)| plugin.as_any().downcast_ref::<P>())
    }

    pub fn get_mut<P: SimPlugin + 'static>(&mut self) -> Option<&mut P> {
        let type_id = TypeId::of::<P>();
        self.plugins
            .iter_mut()
            .find(|(id, _)| *id == type_id)
            .and_then(|(_, plugin)| plugin.as_any_mut().downcast_mut::<P>())
    }

    pub fn on_node_create(&mut self, node: &NodeId, generation: u64) {
        for (_, plugin) in &mut self.plugins {
            plugin.on_node_create(node, generation);
        }
    }

    pub fn on_node_kill(&mut self, node: &NodeId, killed_generation: u64) {
        for (_, plugin) in &mut self.plugins {
            plugin.on_node_kill(node, killed_generation);
        }
    }

    pub fn on_node_restart(&mut self, node: &NodeId, new_generation: u64) {
        for (_, plugin) in &mut self.plugins {
            plugin.on_node_restart(node, new_generation);
        }
    }

    pub fn reset_all(&mut self) {
        for (_, plugin) in &mut self.plugins {
            plugin.reset_all();
        }
    }

    pub fn len(&self) -> usize {
        self.plugins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }
}

impl fmt::Debug for PluginRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&'static str> = self
            .plugins
            .iter()
            .map(|(_, plugin)| plugin.name())
            .collect();
        f.debug_struct("PluginRegistry")
            .field("plugins", &names)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Debug)]
    struct Alpha {
        tag: u8,
        log: Arc<Mutex<Vec<u8>>>,
    }

    #[derive(Debug)]
    struct Beta {
        log: Arc<Mutex<Vec<u8>>>,
    }

    impl SimPlugin for Alpha {
        fn name(&self) -> &'static str {
            "alpha"
        }

        fn on_node_create(&mut self, _node: &NodeId, _generation: u64) {
            self.log.lock().expect("log").push(self.tag);
        }

        fn as_any(&self) -> &dyn Any {
            self
        }

        fn as_any_mut(&mut self) -> &mut dyn Any {
            self
        }
    }

    impl SimPlugin for Beta {
        fn name(&self) -> &'static str {
            "beta"
        }

        fn on_node_create(&mut self, _node: &NodeId, _generation: u64) {
            self.log.lock().expect("log").push(9);
        }

        fn as_any(&self) -> &dyn Any {
            self
        }

        fn as_any_mut(&mut self) -> &mut dyn Any {
            self
        }
    }

    #[test]
    fn registry_replaces_in_place_and_walks_registration_order() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut registry = PluginRegistry::new();
        registry.register(Alpha {
            tag: 1,
            log: Arc::clone(&log),
        });
        registry.register(Beta {
            log: Arc::clone(&log),
        });
        registry.register(Alpha {
            tag: 2,
            log: Arc::clone(&log),
        });
        assert_eq!(registry.len(), 2);
        assert_eq!(registry.get::<Alpha>().unwrap().tag, 2);
        registry.get_mut::<Alpha>().unwrap().tag = 3;
        let node = NodeId("n0".into());
        registry.on_node_create(&node, 1);
        assert_eq!(log.lock().expect("log").as_slice(), [3, 9]);
        assert!(current_node_id().is_none());
        set_current_node(Some(node.clone()));
        assert_eq!(current_node_id(), Some(node));
        set_current_node(None);
        assert!(current_node_id().is_none());
        let _ = format!("{registry:?}");
    }
}
