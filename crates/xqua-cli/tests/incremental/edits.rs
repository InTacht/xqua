//! Random edits, built incrementally in one home and clean in another.

use std::{collections::BTreeSet, process::Stdio, time::Duration};

use super::*;

/// The sources as numbers and words. [`State::write`] makes files of them.
#[derive(Clone, Debug)]
struct State {
    word: String,
    data: String,
    /// Functions of `mid` that `app` adds up.
    functions: Vec<(u32, u32)>,
    /// The name of a function of `base`.
    renamed: bool,
    unused: bool,
    broken: bool,
    loud: bool,
    env: u32,
}

impl State {
    fn write(&self, ws: &Path) {
        let put = |name: &str, text: String| {
            let path = ws.join(name);
            if std::fs::read_to_string(&path).ok().as_deref() != Some(&text) {
                write(&path, &text);
            }
        };
        let name = if self.renamed { "length" } else { "size" };
        let unused = if self.unused { "fn unused() {}\n" } else { "" };
        let broken = if self.broken {
            "pub fn bad() -> u32 {\n    \"\"\n}\n"
        } else {
            ""
        };
        put(
            "base/src/say.rs",
            format!("pub fn who() -> &'static str {{\n    {:?}\n}}\n", self.word),
        );
        put(
            "base/src/lib.rs",
            format!(
                "mod say;\npub use say::who;\npub fn {name}<T: AsRef<str>>(text: T) -> usize {{\n    text.as_ref().len()\n}}\n{unused}#[test]\nfn is_short() {{\n    assert!({name}(who()) < 8, \"too long\");\n}}\n"
            ),
        );
        let functions = self
            .functions
            .iter()
            .map(|(id, value)| format!("#[inline]\npub fn f{id}() -> u32 {{\n    {value}\n}}\n"));
        put(
            "mid/src/lib.rs",
            format!(
                "pub fn who() -> String {{\n    format!(\"{{}}{{}}\", base::who(), base::{name}(base::who()))\n}}\n{broken}{}",
                functions.collect::<String>()
            ),
        );
        let sum = self
            .functions
            .iter()
            .map(|(id, _)| format!(" + mid::f{id}()"));
        put(
            "app/src/main.rs",
            format!(
                "fn main() {{\n    let sum = 0{};\n    let loud = cfg!(feature = \"loud\");\n    println!(\"{{}} {{}} {{sum}} {{loud}} {{:?}}\", mid::who(), mac::data!(), option_env!(\"WORD\"));\n}}\n",
                sum.collect::<String>()
            ),
        );
        put(
            "app/tests/it.rs",
            "#[test]\nfn runs() {\n    let out = std::process::Command::new(env!(\"CARGO_BIN_EXE_app\")).output().unwrap();\n    let text = String::from_utf8(out.stdout).unwrap();\n    assert!(out.status.success() && text.contains(&mid::who()), \"{text}\");\n}\n"
                .to_string(),
        );
        put("data.txt", self.data.clone());
    }
}

/// xorshift, so that a printed seed gives the same steps.
struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// What a developer sees of a build and of the tests.
#[derive(Debug, PartialEq)]
struct Seen {
    exits: Vec<Option<i32>>,
    diagnostics: BTreeSet<[String; 3]>,
    program: Option<String>,
    tests: Vec<String>,
}

fn look(fx: &Fx, state: &State, mark: &str) -> (Seen, Vec<Value>) {
    let mut seen = Seen {
        exits: Vec::new(),
        diagnostics: BTreeSet::new(),
        program: None,
        tests: Vec::new(),
    };
    let mut receipts = Vec::new();
    for verb in ["build", "test"] {
        let mut args = vec![verb, "--workspace", "--json"];
        if state.loud {
            args.extend(["--features", "app/loud"]);
        }
        if verb == "test" {
            args.push("--no-fail-fast");
        }
        let mut cmd = fx.hooked_command(&args, mark, "");
        let out = cmd.env("WORD", state.env.to_string()).output();
        let out = out.expect("run xqua");
        seen.exits.push(out.status.code());
        let data = common::first_json(&out)["data"].clone();
        if data["diagnostics"]["total_raw"] != 0 {
            let items = data["diagnostics"]["items"].as_array().expect("items");
            seen.diagnostics.extend(items.iter().map(|item| {
                ["level", "code", "primary_message"].map(|name| item[name].to_string())
            }));
        }
        for suite in data["tests"]["suite_reports"]
            .as_array()
            .into_iter()
            .flatten()
        {
            seen.tests.push(format!(
                "{} {} {}",
                suite["suite"], suite["passed"], suite["failed"]
            ));
        }
        receipts.push(data["receipt"].clone());
    }
    seen.tests.sort();
    if seen.exits[0] == Some(0) {
        seen.program = Some(fx.program(&fx.ws));
    }
    (seen, receipts)
}

/// Fill every object that a compile could use again with zeros.
fn damage(dir: &Path) {
    for entry in std::fs::read_dir(dir).into_iter().flatten() {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            damage(&path);
        } else if path.extension().is_some_and(|ext| ext == "o") {
            let size = std::fs::metadata(&path).expect("size").len();
            std::fs::write(&path, vec![0; size as usize]).expect("zero");
        }
    }
}

/// Before this step the objects are damaged, and the step edits `base` beside its module
/// `say`, so that a link needs a damaged object. The first three steps edit that
/// module, so that there is one.
const DAMAGE: usize = 4;

/// Returns how many repeats there were.
fn random_edits(seed: u64, steps: usize) -> usize {
    println!("seed {seed}, {steps} steps");
    let auto = Fx::empty(&format!("incr-random-{seed}"));
    let clean = Fx::empty(&format!("incr-random-{seed}-clean"));
    let mut state = State {
        word: "word".to_string(),
        data: "data".to_string(),
        functions: vec![(0, 1)],
        renamed: false,
        unused: false,
        broken: false,
        loud: false,
        env: 0,
    };
    for fx in [&auto, &clean] {
        compile::small(&fx.ws);
        state.write(&fx.ws);
    }
    let mut random = Random(seed | 1);
    let mut older = vec![state.clone()];
    let (mut incremental, mut repeats, mut compared) = (0, 0, 0);
    // A damaged object can show several steps later, when a link needs it.
    let mut damaged = false;
    for step in 0..steps {
        let mut act = "";
        // Mostly small edits, as at work.
        let kind = match step {
            0..=2 => 0,
            DAMAGE => 15,
            _ => random.below(16),
        };
        match kind {
            0..=2 => {
                let length = 1 + random.below(9) as usize;
                let letter = char::from(b'a' + random.below(26) as u8);
                state.word = String::from(letter).repeat(length);
            }
            3 | 4 => {
                let n = random.below(state.functions.len() as u64) as usize;
                state.functions[n].1 = random.below(1000) as u32;
            }
            5 | 6 => state.functions.push((step as u32 + 1, 7)),
            7 if state.functions.len() > 1 => {
                let n = random.below(state.functions.len() as u64) as usize;
                state.functions.remove(n);
            }
            8 => state.renamed = !state.renamed,
            9 => state.unused = !state.unused,
            10 => state.data = format!("data{}", random.below(100)),
            11 => state.loud = !state.loud,
            12 => state.env += 1,
            13 => {
                let n = random.below(older.len() as u64) as usize;
                state = older[n].clone();
                act = "an older state";
            }
            14 => {
                act = "kill";
                state.word = format!("k{}", step % 100);
                state.write(&auto.ws);
                let mut cmd = auto.hooked_command(&["build", "--workspace"], compile::AUTO, "");
                let cmd = cmd.env("WORD", state.env.to_string());
                let child = cmd.stdout(Stdio::null()).stderr(Stdio::null()).spawn();
                let mut child = child.expect("spawn");
                std::thread::sleep(Duration::from_millis(random.below(900)));
                child.kill().expect("kill");
                child.wait().expect("wait");
            }
            _ => {
                act = "damage";
                damaged = true;
                damage(&auto.home.join("build/engine/dirs"));
                state.functions[0].1 += 1;
                state.unused = !state.unused;
            }
        }
        if step != DAMAGE && random.below(10) == 0 {
            // It is repaired in the next step.
            act = "an error";
            state.broken = true;
        }
        for fx in [&auto, &clean] {
            state.write(&fx.ws);
        }
        let what = format!("seed {seed}, step {step} {act}: {state:?}");
        let ((mut ours, receipts), (expected, _)) = std::thread::scope(|scope| {
            let clean = scope.spawn(|| look(&clean, &state, ""));
            (
                look(&auto, &state, compile::AUTO),
                clean.join().expect("clean"),
            )
        });
        if state.broken && damaged {
            // With an error in the source there is no repeat, so an error from the damage
            // is shown beside it.
            let clean = &expected.diagnostics;
            ours.diagnostics.retain(|found| clean.contains(found));
        }
        assert_eq!(ours, expected, "{what}");
        compared += ours.diagnostics.len();
        for receipt in &receipts {
            let units = receipt["units"].as_array().into_iter().flatten();
            incremental += units
                .filter(|unit| unit["placement"] == "fallback:incremental")
                .count();
            if !receipt["incremental"]["repeat"].is_null() {
                repeats += 1;
                assert!(damaged, "{what}: {receipt}");
                damaged = false;
            }
        }
        state.broken = false;
        older.push(state.clone());
    }
    println!(
        "seed {seed}: {incremental} incremental compiles, {repeats} repeats, {compared} diagnostics"
    );
    assert!(
        incremental >= steps,
        "seed {seed}: too few were incremental"
    );
    assert!(compared > 0, "seed {seed}: no diagnostics were compared");
    repeats
}

/// The steps of this seed also have an older state, a feature, an environment variable, a
/// compile error, and a kill.
#[test]
fn test_random_edits_match_clean_builds() {
    assert!(random_edits(3911, 8) > 0, "the damage made no repeat");
}

/// `XQUA_TEST_EDIT_SEED` and `XQUA_TEST_EDIT_STEPS` say which steps, and how many. Without
/// them the clock gives the seed.
#[test]
#[ignore = "takes minutes, for before a release"]
fn test_long_random_edits_match_clean_builds() {
    let number = |name: &str| std::env::var(name).ok().and_then(|text| text.parse().ok());
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let seed = number("XQUA_TEST_EDIT_SEED").unwrap_or(now.expect("time").as_secs() % 100_000);
    let steps = number("XQUA_TEST_EDIT_STEPS").unwrap_or(200);
    random_edits(seed, steps as usize);
}
