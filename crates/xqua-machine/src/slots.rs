//! The decision which waiting job gets the next free slot. Pure: no clock, no I/O.

use crate::{MachineConfig, Trust};

/// A queued job that asks for a runner of this machine. Times are Unix seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitingJob {
    pub org: String,
    /// `owner/name`.
    pub repo: String,
    pub trust: Trust,
    pub job_id: u64,
    pub labels: Vec<String>,
    pub queued_at: u64,
}

/// A slot in use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveJob {
    pub org: String,
    pub trust: Trust,
    /// Whether its runner has a job. Until then it covers one waiting job.
    pub running: bool,
}

/// A job for which a runner waited in vain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Untaken {
    pub job_id: u64,
    pub times: u32,
    /// Unix seconds of the last time.
    pub last: u64,
}

impl Untaken {
    /// When the job counts again: after 10, 20, then always 40 minutes.
    fn retry_at(&self) -> u64 {
        let minutes = 10 << self.times.saturating_sub(1).min(2);
        self.last.saturating_add(minutes * 60)
    }
}

/// The job for which the next runner is registered, or `None` when nothing should
/// start. Untrusted jobs are never chosen.
///
/// A runner may take another job than this one. So per organization and class
/// only the number counts: each runner without a job covers one waiting job, the
/// oldest first.
pub fn next_job<'a>(
    config: &MachineConfig,
    live: &[LiveJob],
    waiting: &'a [WaitingJob],
    untaken: &[Untaken],
    now: u64,
) -> Option<&'a WaitingJob> {
    if live.len() >= config.jobs {
        return None;
    }
    let mut best: Option<(usize, &WaitingJob)> = None;
    for org in &config.github {
        let load = live.iter().filter(|slot| org.is(&slot.org)).count();
        if org.max_jobs.is_some_and(|max| load >= max) {
            continue;
        }
        for trust in [Trust::Private, Trust::Public] {
            let covered = live
                .iter()
                .filter(|slot| org.is(&slot.org) && slot.trust == trust && !slot.running)
                .count();
            let mut jobs: Vec<_> = waiting
                .iter()
                .filter(|job| org.is(&job.org) && job.trust == trust)
                .filter(|job| config.missing_labels(job).is_empty())
                .filter(|job| {
                    let resting = |u: &Untaken| u.job_id == job.job_id && now < u.retry_at();
                    !untaken.iter().any(resting)
                })
                .collect();
            jobs.sort_by_key(|job| (job.queued_at, job.job_id));
            let next = jobs.get(covered).map(|job| (load, *job));
            best = best
                .into_iter()
                .chain(next)
                .min_by_key(|(load, job)| (*load, job.queued_at, job.job_id));
        }
    }
    best.map(|(_, job)| job)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GithubOrg;

    const NOW: u64 = 100_000;

    fn config(jobs: usize) -> MachineConfig {
        MachineConfig {
            id: "0a1b2c3d".to_string(),
            name: "m".to_string(),
            pool: "mini".to_string(),
            jobs,
            job_minutes: 120,
            tools: vec!["rust".to_string()],
            github: ["a", "b", "c"]
                .map(|org| GithubOrg {
                    org: org.to_string(),
                    app_id: 1,
                    installation_id: 1,
                    group: "Default".to_string(),
                    private_group: None,
                    public_group: None,
                    max_jobs: None,
                })
                .to_vec(),
        }
    }

    fn job(org: &str, job_id: u64, queued_at: u64) -> WaitingJob {
        WaitingJob {
            org: org.to_string(),
            repo: format!("{org}/repo"),
            trust: Trust::Public,
            job_id,
            labels: vec!["Self-Hosted".to_string(), "mini".to_string()],
            queued_at,
        }
    }

    fn private(mut job: WaitingJob) -> WaitingJob {
        job.trust = Trust::Private;
        job.labels = vec!["mini-private".to_string()];
        job
    }

    /// Slots of public jobs: organizations whose runner waits, and that run a job.
    fn pick(
        config: &MachineConfig,
        assigned: &[&str],
        running: &[&str],
        waiting: &[WaitingJob],
    ) -> Option<u64> {
        let slot = |running| {
            move |org: &&str| LiveJob {
                org: org.to_string(),
                trust: Trust::Public,
                running,
            }
        };
        let live: Vec<_> = assigned
            .iter()
            .map(slot(false))
            .chain(running.iter().map(slot(true)))
            .collect();
        next_job(config, &live, waiting, &[], NOW).map(|job| job.job_id)
    }

    #[test]
    fn next_job_is_none_when_all_slots_run() {
        let waiting = [job("a", 1, 10)];
        assert_eq!(pick(&config(2), &[], &["a"], &waiting), Some(1));
        assert_eq!(pick(&config(2), &[], &["a", "b"], &waiting), None);
        assert_eq!(pick(&config(2), &["b"], &["a"], &waiting), None);
        assert_eq!(pick(&config(2), &[], &[], &[]), None);
    }

    #[test]
    fn three_orgs_share_two_slots_fairly() {
        // `a` has many old jobs and must not keep the others away.
        let mut waiting: Vec<_> = (1..=9).map(|n| job("a", n, n)).collect();
        waiting.extend([job("b", 20, 50), job("c", 30, 40)]);
        let config = config(2);
        assert_eq!(pick(&config, &[], &[], &waiting), Some(1));
        // The oldest job of the organizations without a slot.
        assert_eq!(pick(&config, &[], &["A"], &waiting), Some(30));
        assert_eq!(pick(&config, &[], &["c"], &waiting), Some(1));
        waiting.retain(|job| job.org != "c");
        assert_eq!(pick(&config, &["a"], &[], &waiting), Some(20));
        waiting.retain(|job| job.org != "b");
        assert_eq!(
            pick(&config, &[], &["a"], &waiting),
            Some(1),
            "no slot stays idle"
        );
    }

    #[test]
    fn org_limit_holds() {
        let mut config = config(2);
        config.github[0].max_jobs = Some(1);
        let mut waiting = vec![job("a", 1, 10), job("a", 2, 11)];
        assert_eq!(pick(&config, &[], &[], &waiting), Some(1));
        assert_eq!(pick(&config, &["a"], &[], &waiting), None);
        assert_eq!(pick(&config, &[], &["a"], &waiting), None);
        waiting.push(job("b", 3, 12));
        assert_eq!(pick(&config, &[], &["a"], &waiting), Some(3));
    }

    #[test]
    fn job_with_unknown_label_is_never_taken() {
        let mut other = job("a", 1, 10);
        other.labels.push("rust".to_string());
        assert_eq!(pick(&config(1), &[], &[], &[other.clone()]), Some(1));
        other.labels.push("android".to_string());
        assert_eq!(pick(&config(1), &[], &[], &[other]), None);
        let mut wrong_class = job("a", 1, 10);
        wrong_class.trust = Trust::Private;
        assert_eq!(pick(&config(1), &[], &[], &[wrong_class]), None);
        assert_eq!(pick(&config(1), &[], &[], &[job("gone", 1, 10)]), None);
    }

    #[test]
    fn one_waiting_job_gets_one_slot() {
        let mut waiting = vec![job("a", 1, 10)];
        assert_eq!(pick(&config(2), &["a"], &[], &waiting), None);
        // The second runner is for the second job, whatever the order of the list.
        waiting.insert(0, job("a", 2, 11));
        assert_eq!(pick(&config(2), &["a"], &[], &waiting), Some(2));
        // A runner covers only jobs of its own class.
        let waiting = [private(job("a", 3, 12))];
        assert_eq!(pick(&config(2), &["a"], &[], &waiting), Some(3));
    }

    #[test]
    fn untrusted_job_is_never_chosen() {
        for mut fork in [job("a", 1, 10), private(job("a", 1, 10))] {
            assert_eq!(pick(&config(1), &[], &[], &[fork.clone()]), Some(1));
            fork.trust = Trust::Untrusted;
            assert_eq!(pick(&config(1), &[], &[], &[fork.clone()]), None);
            fork.labels.clear();
            assert_eq!(pick(&config(1), &[], &[], &[fork]), None);
        }
    }

    #[test]
    fn untaken_job_backs_off_and_others_go_first() {
        let config = config(1);
        let waiting = [job("a", 1, 10), job("b", 2, 20)];
        let pick = |waiting: &[WaitingJob], times, now| {
            let untaken = [Untaken {
                job_id: 1,
                times,
                last: NOW,
            }];
            next_job(&config, &[], waiting, &untaken, now).map(|job| job.job_id)
        };
        for (times, minutes) in [(1, 10), (2, 20), (3, 40), (9, 40)] {
            let end = NOW + minutes * 60;
            assert_eq!(pick(&waiting, times, end - 1), Some(2), "{times}");
            assert_eq!(pick(&waiting[..1], times, end - 1), None, "{times}");
            assert_eq!(pick(&waiting, times, end), Some(1), "{times}");
        }
    }
}
