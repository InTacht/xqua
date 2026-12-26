use xqua_home::MapEnv;

use super::*;
use crate::{HostFacts, Source, Trust};

const NOW: u64 = 1_000_000;

#[test]
fn each_fact_must_be_known_and_good() {
    let good = HostStatus {
        version: env!("CARGO_PKG_VERSION").to_string(),
        users: Default::default(),
        facts: HostFacts {
            free_bytes: Some(20 << 30),
            network_checked_at: Some(NOW - 3600),
            tools: None,
            tools_read_only: Some(true),
        },
    };
    let program = Program {
        version: "2.1.0".to_string(),
        sha256: String::new(),
        archive: Default::default(),
        checked_at: NOW - 24 * 3600,
    };
    assert_eq!(findings(&good, Some(&program), NOW), []);

    let codes = |change: &dyn Fn(&mut HostStatus)| {
        let mut status = good.clone();
        change(&mut status);
        let found = findings(&status, Some(&program), NOW);
        found.into_iter().map(|f| f.code).collect::<Vec<_>>()
    };
    let disk = ["machine.low_disk"];
    assert_eq!(codes(&|s| s.facts.free_bytes = Some((20 << 30) - 1)), disk);
    assert_eq!(codes(&|s| s.facts.free_bytes = None), disk);
    let network = ["machine.network_open"];
    assert_eq!(codes(&|s| s.facts.network_checked_at = None), network);
    // It is measured every hour.
    let old = Some(NOW - 3 * 3600);
    assert_eq!(codes(&|s| s.facts.network_checked_at = old), network);
    let tools = ["machine.tool_writable"];
    assert_eq!(codes(&|s| s.facts.tools_read_only = Some(false)), tools);
    assert_eq!(codes(&|s| s.facts.tools_read_only = None), tools);
    let version = ["machine.helper_version"];
    assert_eq!(codes(&|s| s.version = "0.0.1".to_string()), version);

    let codes = |program| {
        let found = findings(&good, program, NOW);
        found.into_iter().map(|f| f.code).collect::<Vec<_>>()
    };
    assert_eq!(codes(None), ["machine.no_program"]);
    let old = Program {
        checked_at: 0,
        ..program
    };
    let found = findings(&good, Some(&old), 60 * 24 * 3600);
    assert!(found.iter().any(|f| f.code == "machine.old_program"));
}

#[test]
fn only_jobs_of_the_class_and_organization_are_allowed() {
    let user = |trust| UserIdentity {
        source: Source::Gh,
        trust,
        org: "Org".to_string(),
        slot: 1,
    };
    let job = |trust, repo: &str| TakenJob {
        runner: "r".to_string(),
        repo: repo.to_string(),
        trust,
        job_id: 1,
        event: None,
        branch: None,
        default_branch: None,
        started_at: 0,
    };
    for trust in [Trust::Private, Trust::Public] {
        verdict(&user(trust), &job(trust, "org/r")).expect("own class");
        verdict(&user(trust), &job(trust, "other/r")).expect_err("other organization");
        verdict(&user(trust), &job(trust, "org")).expect_err("no repository");
        let why = verdict(&user(trust), &job(Trust::Untrusted, "org/r")).expect_err("fork");
        assert!(why.contains("GitHub's own runners"), "{why}");
    }
    verdict(&user(Trust::Private), &job(Trust::Public, "org/r")).expect_err("public");
    verdict(&user(Trust::Public), &job(Trust::Private, "org/r")).expect_err("private");
    verdict(&user(Trust::Untrusted), &job(Trust::Untrusted, "org/r")).expect_err("untrusted");
}

#[test]
fn key_must_be_readable_by_the_supervisor_only() {
    let root = xqua_test_support::home("mc-key");
    let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve");
    let error = read_key(&home, &host, "Org", 7).expect_err("missing");
    assert_eq!(error.code, "machine.no_key");
    let path = key_path(&home, "ORG", 7);
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    let private = xqua_os::FileMode::Private;
    host.fs.write_new(&path, b"key", private).expect("write");
    assert_eq!(read_key(&home, &host, "Org", 7).expect("key"), b"key");
    #[cfg(unix)]
    for mode in [0o640, 0o604] {
        host.fs.set_file_mode(&path, mode).expect("mode");
        let error = read_key(&home, &host, "Org", 7).expect_err("open");
        assert_eq!(error.code, "machine.key_exposed");
        assert!(!error.message.contains("key\n"));
    }
}
