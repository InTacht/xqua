use std::{collections::BTreeMap, fmt};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssertionKind {
    Always,
    Sometimes,
    Unreachable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssertionRecord {
    pub id: String,
    pub kind: AssertionKind,
    pub hit_count: u64,
    pub pass_count: u64,
    pub fail_count: u64,
    pub first_fail_detail: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssertionFailure {
    pub id: String,
    pub kind: AssertionKind,
    pub reason: String,
}

impl fmt::Display for AssertionFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({:?}): {}", self.id, self.kind, self.reason)
    }
}

#[derive(Clone, Debug, Default)]
pub struct AssertionCatalog {
    records: BTreeMap<String, AssertionRecord>,
    conflicts: Vec<AssertionFailure>,
}

impl AssertionCatalog {
    pub fn declare(&mut self, id: &str, kind: AssertionKind) -> Result<(), AssertionFailure> {
        if let Some(existing) = self.records.get(id) {
            if existing.kind != kind {
                let failure = AssertionFailure {
                    id: id.to_string(),
                    kind,
                    reason: format!(
                        "assertion kind conflict: declared {:?} after {:?}",
                        kind, existing.kind
                    ),
                };
                self.conflicts.push(failure.clone());
                return Err(failure);
            }
            return Ok(());
        }
        self.records.insert(
            id.to_string(),
            AssertionRecord {
                id: id.to_string(),
                kind,
                hit_count: 0,
                pass_count: 0,
                fail_count: 0,
                first_fail_detail: None,
            },
        );
        Ok(())
    }

    pub fn record(
        &mut self,
        id: &str,
        kind: AssertionKind,
        cond: bool,
        detail: &str,
    ) -> Result<(), AssertionFailure> {
        if let Some(existing) = self.records.get(id)
            && existing.kind != kind
        {
            let failure = AssertionFailure {
                id: id.to_string(),
                kind,
                reason: format!(
                    "assertion kind conflict: recorded {:?} after {:?}",
                    kind, existing.kind
                ),
            };
            self.conflicts.push(failure.clone());
            return Err(failure);
        }
        let record = self
            .records
            .entry(id.to_string())
            .or_insert_with(|| AssertionRecord {
                id: id.to_string(),
                kind,
                hit_count: 0,
                pass_count: 0,
                fail_count: 0,
                first_fail_detail: None,
            });
        record.hit_count = record.hit_count.saturating_add(1);
        if cond {
            record.pass_count = record.pass_count.saturating_add(1);
        } else {
            record.fail_count = record.fail_count.saturating_add(1);
        }
        let capture = !cond || kind == AssertionKind::Unreachable;
        if capture && record.first_fail_detail.is_none() {
            record.first_fail_detail = Some(detail.to_string());
        }
        Ok(())
    }

    pub fn evaluate(&self) -> Result<Vec<AssertionRecord>, Vec<AssertionFailure>> {
        let mut failures = self.conflicts.clone();
        for record in self.records.values() {
            match record.kind {
                AssertionKind::Always => {
                    if record.fail_count > 0 {
                        failures.push(AssertionFailure {
                            id: record.id.clone(),
                            kind: record.kind,
                            reason: record
                                .first_fail_detail
                                .clone()
                                .unwrap_or_else(|| "always assertion failed".to_string()),
                        });
                    }
                }
                AssertionKind::Sometimes => {
                    if record.pass_count == 0 {
                        failures.push(AssertionFailure {
                            id: record.id.clone(),
                            kind: record.kind,
                            reason: "sometimes assertion never satisfied".to_string(),
                        });
                    }
                }
                AssertionKind::Unreachable => {
                    if record.hit_count > 0 {
                        failures.push(AssertionFailure {
                            id: record.id.clone(),
                            kind: record.kind,
                            reason: record
                                .first_fail_detail
                                .clone()
                                .unwrap_or_else(|| "unreachable assertion was hit".to_string()),
                        });
                    }
                }
            }
        }
        if failures.is_empty() {
            Ok(self.records.values().cloned().collect())
        } else {
            Err(failures)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn always_sometimes_and_unreachable_fail_deterministically() {
        let mut always = AssertionCatalog::default();
        always.declare("safe", AssertionKind::Always).unwrap();
        always
            .record("safe", AssertionKind::Always, false, "boom")
            .unwrap();
        let always_err = always.evaluate().unwrap_err();
        assert_eq!(always_err.len(), 1);
        assert_eq!(always_err[0].id, "safe");
        assert_eq!(always_err[0].reason, "boom");

        let mut sometimes = AssertionCatalog::default();
        sometimes
            .declare("reached", AssertionKind::Sometimes)
            .unwrap();
        let sometimes_err = sometimes.evaluate().unwrap_err();
        assert_eq!(
            sometimes_err[0].reason,
            "sometimes assertion never satisfied"
        );

        let mut unreachable = AssertionCatalog::default();
        unreachable
            .declare("never", AssertionKind::Unreachable)
            .unwrap();
        unreachable
            .record("never", AssertionKind::Unreachable, true, "hit")
            .unwrap();
        let unreachable_err = unreachable.evaluate().unwrap_err();
        assert_eq!(unreachable_err[0].id, "never");
        assert_eq!(unreachable_err[0].kind, AssertionKind::Unreachable);
        assert_eq!(unreachable_err[0].reason, "hit");
    }

    #[test]
    fn kind_mismatch_is_recorded_without_panic_or_corruption() {
        let mut catalog = AssertionCatalog::default();
        catalog.declare("x", AssertionKind::Always).unwrap();
        let err = catalog
            .record("x", AssertionKind::Sometimes, true, "")
            .unwrap_err();
        assert_eq!(err.id, "x");
        assert_eq!(err.kind, AssertionKind::Sometimes);
        let existing = catalog.records.get("x").unwrap();
        assert_eq!(existing.kind, AssertionKind::Always);
        assert_eq!(existing.hit_count, 0);
        let failures = catalog.evaluate().unwrap_err();
        assert!(failures.iter().any(|failure| failure == &err));
    }

    #[test]
    fn satisfied_sometimes_and_always_return_ok() {
        let mut catalog = AssertionCatalog::default();
        catalog.declare("safe", AssertionKind::Always).unwrap();
        catalog
            .declare("reached", AssertionKind::Sometimes)
            .unwrap();
        catalog
            .record("safe", AssertionKind::Always, true, "")
            .unwrap();
        catalog
            .record("reached", AssertionKind::Sometimes, true, "ok")
            .unwrap();
        let records = catalog.evaluate().unwrap();
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|record| record.fail_count == 0));
    }
}
