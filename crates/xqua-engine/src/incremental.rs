//! Results that stay in the checkout that made them.
//!
//! A local result may differ from what a clean compile writes under the same key.
//! It, and everything built on it, is kept from the shared store, from remotes, and
//! from gates. `Coordinator::local` says what is built on it.

#[cfg(feature = "test-hooks")]
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[cfg(feature = "test-hooks")]
use crate::graph::Target;
use crate::graph::UnitGraph;

/// Whether an output is the one a clean compile writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Origin {
    #[default]
    Clean,
    Local,
}

impl Origin {
    pub(crate) fn of(local: bool) -> Self {
        if local { Origin::Local } else { Origin::Clean }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Origin::Clean => "clean",
            Origin::Local => "local",
        }
    }

    pub(crate) fn is_clean(&self) -> bool {
        *self == Origin::Clean
    }
}

/// The two places that keep a local result out of the shared store. Each is enough
/// by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Barrier {
    /// A local unit is never placed in the store.
    Place,
    /// The finished result of a local unit is withheld.
    Finish,
}

/// The units that a test marks as local, and the barriers that it takes out.
/// Without the feature `test-hooks` there are none, and both barriers stand.
///
/// `XQUA_TEST_LOCAL_UNITS=<crate>[=<word>],..` compiles the crate with
/// `--cfg xqua_local="<word>"`, which is in no key, as `-C incremental` will be. A
/// source can so give a local result other bytes than the clean one.
/// `XQUA_TEST_NO_BARRIER=place|finish|both` takes barriers out.
#[derive(Debug, Default)]
pub(crate) struct Marks {
    #[cfg(feature = "test-hooks")]
    units: BTreeMap<String, String>,
    #[cfg(feature = "test-hooks")]
    no_barrier: String,
}

#[cfg(feature = "test-hooks")]
impl Marks {
    /// A gate makes no local result, so it reads no units.
    pub(crate) fn read(gate: bool) -> Self {
        if std::env::var("XQUA_TEST_HOOKS").ok().as_deref() != Some("1") {
            return Self::default();
        }
        let units = std::env::var("XQUA_TEST_LOCAL_UNITS").unwrap_or_default();
        let units = units.split(',').filter(|unit| !unit.is_empty() && !gate);
        Self {
            units: units
                .map(|unit| unit.split_once('=').unwrap_or((unit, "local")))
                .map(|(unit, word)| (unit.to_string(), word.to_string()))
                .collect(),
            no_barrier: std::env::var("XQUA_TEST_NO_BARRIER").unwrap_or_default(),
        }
    }

    /// True when this run may make and use local results.
    pub(crate) fn any(&self) -> bool {
        !self.units.is_empty()
    }

    /// The compiler arguments of a marked unit.
    pub(crate) fn args(&self, graph: &UnitGraph, unit: usize) -> Option<[String; 2]> {
        if matches!(
            graph.units[unit].key.target,
            Target::BuildScript | Target::Run
        ) {
            return None;
        }
        let word = self.units.get(&graph.crate_name(unit))?;
        Some(["--cfg".to_string(), format!("xqua_local=\"{word}\"")])
    }

    pub(crate) fn stands(&self, barrier: Barrier) -> bool {
        let name = match barrier {
            Barrier::Place => "place",
            Barrier::Finish => "finish",
        };
        self.no_barrier != name && self.no_barrier != "both"
    }
}

#[cfg(not(feature = "test-hooks"))]
impl Marks {
    pub(crate) fn read(_gate: bool) -> Self {
        Self::default()
    }

    pub(crate) fn any(&self) -> bool {
        false
    }

    pub(crate) fn args(&self, _graph: &UnitGraph, _unit: usize) -> Option<[String; 2]> {
        None
    }

    pub(crate) fn stands(&self, _barrier: Barrier) -> bool {
        true
    }
}
