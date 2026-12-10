//! Byte-budget evaluators across prompts, skills, agents, rules, AGENTS.md/CLAUDE.md,
//! and total pack size.
//!
//! All comparisons are strictly inclusive (`actual_bytes > budget_bytes` is a
//! violation). Every violation is collected and sorted deterministically by
//! `(category, path)` without short-circuiting.

use std::collections::BTreeMap;

use crate::model::{BudgetCategory, BudgetViolation, ByteBudgets, RelPosixPath};

/// Check all pack-level byte budgets against canonical normalized payload files.
pub fn check_pack_budgets(
    files: &BTreeMap<RelPosixPath, Vec<u8>>,
    budgets: &ByteBudgets,
) -> Vec<BudgetViolation> {
    let mut violations = Vec::new();
    let mut skill_totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut pack_total: u64 = 0;

    for (rel, bytes) in files {
        let len = bytes.len() as u64;
        pack_total = pack_total.saturating_add(len);
        let p = rel.as_str();

        if rel.under("prompts") && p.ends_with(".md") {
            check_one(
                &mut violations,
                p,
                BudgetCategory::Prompt,
                len,
                budgets.max_prompt_bytes.get(),
            );
        } else if rel.under("skills") {
            let mut segs = rel.segments();
            let _skills = segs.next();
            if let Some(skill_name) = segs.next() {
                let entry = skill_totals.entry(skill_name.to_string()).or_insert(0);
                *entry = entry.saturating_add(len);
                if segs.next() == Some("SKILL.md") && segs.next().is_none() {
                    check_one(
                        &mut violations,
                        p,
                        BudgetCategory::Skill,
                        len,
                        budgets.max_skill_bytes.get(),
                    );
                }
            }
        } else if rel.under("agents") && p.ends_with(".md") {
            check_one(
                &mut violations,
                p,
                BudgetCategory::Agent,
                len,
                budgets.max_agent_bytes.get(),
            );
        } else if rel.under("rules") && p.ends_with(".md") {
            check_one(
                &mut violations,
                p,
                BudgetCategory::Rule,
                len,
                budgets.max_rule_bytes.get(),
            );
        } else if p == "AGENTS.md" {
            check_one(
                &mut violations,
                p,
                BudgetCategory::AgentsMd,
                len,
                budgets.max_agents_md_bytes.get(),
            );
        }
    }

    for (skill_name, total) in skill_totals {
        check_one(
            &mut violations,
            &format!("skills/{skill_name}"),
            BudgetCategory::SkillTotal,
            total,
            budgets.max_skill_total_bytes.get(),
        );
    }

    check_one(
        &mut violations,
        "<pack>",
        BudgetCategory::PackTotal,
        pack_total,
        budgets.max_pack_total_bytes.get(),
    );

    sort_violations(&mut violations);
    violations
}

/// Record one budget violation if `actual_bytes > budget_bytes`.
pub fn check_one(
    out: &mut Vec<BudgetViolation>,
    path: &str,
    category: BudgetCategory,
    actual_bytes: u64,
    budget_bytes: u64,
) {
    if actual_bytes > budget_bytes {
        out.push(BudgetViolation {
            path: path.to_string(),
            category,
            actual_bytes,
            budget_bytes,
        });
    }
}

/// Sort violations deterministically by `(category, path)` and deduplicate exact matches.
pub fn sort_violations(violations: &mut Vec<BudgetViolation>) {
    violations.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| a.path.cmp(&b.path))
    });
    violations.dedup();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::BudgetBytes;

    #[test]
    fn test_inclusive_ceiling_and_sorted_collection() {
        let mut files = BTreeMap::new();
        files.insert(RelPosixPath::parse("prompts/p.md").unwrap(), vec![b'a'; 10]);
        files.insert(RelPosixPath::parse("rules/r.md").unwrap(), vec![b'b'; 11]);
        files.insert(
            RelPosixPath::parse("skills/s/SKILL.md").unwrap(),
            vec![b'c'; 10],
        );
        files.insert(
            RelPosixPath::parse("skills/s/references/ref.md").unwrap(),
            vec![b'd'; 11],
        );
        files.insert(RelPosixPath::parse("agents/a.md").unwrap(), vec![b'e'; 11]);
        files.insert(RelPosixPath::parse("AGENTS.md").unwrap(), vec![b'f'; 11]);

        let budgets = ByteBudgets {
            max_prompt_bytes: BudgetBytes::from_const(10), // exact match -> allowed
            max_skill_bytes: BudgetBytes::from_const(10),  // exact match -> allowed
            max_skill_total_bytes: BudgetBytes::from_const(20), // 21 > 20 -> violation
            max_agent_bytes: BudgetBytes::from_const(10),  // 11 > 10 -> violation
            max_rule_bytes: BudgetBytes::from_const(10),   // 11 > 10 -> violation
            max_agents_md_bytes: BudgetBytes::from_const(10), // 11 > 10 -> violation
            max_pack_total_bytes: BudgetBytes::from_const(60), // 64 > 60 -> violation
        };

        let v = check_pack_budgets(&files, &budgets);
        let cats: Vec<BudgetCategory> = v.iter().map(|x| x.category).collect();
        assert_eq!(
            cats,
            vec![
                BudgetCategory::SkillTotal,
                BudgetCategory::Agent,
                BudgetCategory::Rule,
                BudgetCategory::AgentsMd,
                BudgetCategory::PackTotal,
            ]
        );
    }
}
