//! A run with the network off has its own network, where Linux allows one.
//!
//! These tests need user namespaces. A machine without them runs only those that
//! make the limit themselves, and CI must have them.

use std::{
    fs,
    net::{TcpListener, UdpSocket},
    os::{
        fd::OwnedFd,
        linux::net::SocketAddrExt,
        unix::{fs::MetadataExt, net::UnixListener, process::CommandExt},
    },
    path::Path,
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

use serde_json::Value;

use super::{BIN, Daemon, Fixture, command, fixture, json_stdout, output, resolve_home, run_json};

const REFUSED: &str = "TCP refused, loopback included";

/// Whether this machine lets a normal user make a network namespace. Not asked from
/// xqua, and never `false` in CI, so that these tests cannot pass there by accident.
fn available(test: &str) -> bool {
    let works = private_network(test);
    if !works {
        eprintln!("SKIP {test}");
    }
    works
}

/// Like [`available`], for a test that also has something to check without one.
fn private_network(test: &str) -> bool {
    let probe = Command::new("unshare").args(["-Un", "-r", "true"]).output();
    let works = probe.as_ref().is_ok_and(|out| out.status.success());
    let user = fs::metadata("/proc/self").expect("proc").uid();
    if works && user != 0 {
        return true;
    }
    assert!(
        std::env::var_os("CI").is_none(),
        "{test}: CI must allow private networks to a normal user: {probe:?}"
    );
    eprintln!("{test}: this machine allows no private network: {probe:?}");
    false
}

/// Run a Python script in the fixture. It must succeed.
fn python(fx: &Fixture, flags: &[&str], script: &str) -> Value {
    let (out, value) = try_python(fx, flags, script);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{flags:?}: {value}\n{stderr}");
    value
}

fn try_python(fx: &Fixture, flags: &[&str], script: &str) -> (Output, Value) {
    let mut args = vec!["--sandbox", "require", "--no-cache"];
    args.extend(flags);
    args.extend(["--", "python3", "-S", "-c", script]);
    run_json(fx, &args)
}

fn read(fx: &Fixture, name: &str) -> String {
    fs::read_to_string(fx.worktree.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < deadline, "waited too long for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Writes the network namespace it runs in to `ns`.
const NAMESPACE: &str = "import os; open('ns', 'w').write(os.readlink('/proc/self/ns/net'))";

fn own_namespace() -> String {
    let link = fs::read_link("/proc/self/ns/net").expect("ns");
    link.to_str().expect("utf-8").to_string()
}

/// `errno` names what a TCP connect to `port` on loopback gives.
fn connect_script(port: u16) -> String {
    format!(
        "import errno, socket\ns = socket.socket()\ns.settimeout(5)\n\
         rc = s.connect_ex(('127.0.0.1', {port}))\n\
         open('connect', 'w').write(errno.errorcode.get(rc, 'OK'))"
    )
}

/// What a bind on loopback gives.
const BIND: &str = "import errno, socket\n\
     try:\n    socket.socket().bind(('127.0.0.1', 0)); got = 'OK'\n\
     except OSError as e:\n    got = errno.errorcode[e.errno]\n\
     open('bind', 'w').write(got)";

#[test]
fn own_loopback_connects() {
    if !available("own_loopback_connects") {
        return;
    }
    let fx = fixture("own-connects");
    let v6 = TcpListener::bind("[::1]:0").is_ok();
    if !v6 {
        eprintln!("own_loopback_connects: TCP over IPv6 left out, this machine has none");
    }
    let script = format!(
        r#"
import os, socket
def pair(family, kind, address):
    server = socket.socket(family, kind)
    server.settimeout(10)
    server.bind(address)
    if kind == socket.SOCK_STREAM:
        server.listen()
    child = os.fork()
    if child == 0:
        client = socket.socket(family, kind)
        client.connect(server.getsockname())
        client.send(b'hello')
        os._exit(0)
    peer = server.accept()[0] if kind == socket.SOCK_STREAM else server
    assert peer.recv(5) == b'hello'
    assert os.waitpid(child, 0)[1] == 0
S, D = socket.SOCK_STREAM, socket.SOCK_DGRAM
pair(socket.AF_INET, S, ('127.0.0.1', 0))
pair(socket.AF_INET, D, ('127.0.0.1', 0))
if {v6}:
    pair(socket.AF_INET6, S, ('::1', 0))
os.chdir(os.environ['TMPDIR'])
pair(socket.AF_UNIX, S, 'path.sock')
pair(socket.AF_UNIX, S, '\0xqua-own-loopback')
"#,
        v6 = if v6 { "True" } else { "False" }
    );
    let value = python(&fx, &[], &script);
    assert_eq!(value["data"]["own_loopback"], true, "{value}");
    assert_eq!(value["data"]["network"], false, "{value}");
}

#[test]
fn own_loopback_hides_host_udp_and_abstract() {
    if !available("own_loopback_hides_host_udp_and_abstract") {
        return;
    }
    let fx = fixture("own-hides");
    let udp = UdpSocket::bind("127.0.0.1:0").expect("udp");
    udp.set_nonblocking(true).expect("nonblocking");
    let name = format!("xqua-host-{}", std::process::id());
    let address = std::os::unix::net::SocketAddr::from_abstract_name(&name).expect("name");
    let unix = UnixListener::bind_addr(&address).expect("abstract");
    unix.set_nonblocking(true).expect("nonblocking");
    let port = udp.local_addr().expect("addr").port();
    let script = format!(
        "import socket\n\
         socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('127.0.0.1', {port}))\n\
         rc = socket.socket(socket.AF_UNIX).connect_ex('\\0{name}')\n\
         open('sent', 'w').write(str(rc))"
    );
    // The same program reaches both with the network open.
    for (flags, reaches) in [(&["--network"][..], true), (&[][..], false)] {
        let value = python(&fx, flags, &script);
        assert_eq!(value["data"]["own_loopback"], !reaches, "{value}");
        assert_eq!(read(&fx, "sent") == "0", reaches, "{flags:?}");
        fs::remove_file(fx.worktree.join("sent")).expect("sent");
        // Both arrive before the program ends.
        assert_eq!(udp.recv(&mut [0; 8]).is_ok(), reaches, "{flags:?}");
        assert_eq!(unix.accept().is_ok(), reaches, "{flags:?}");
    }
}

#[test]
fn own_loopback_has_no_route() {
    if !available("own_loopback_has_no_route") {
        return;
    }
    let fx = fixture("own-route");
    let script = "import errno, socket\n\
         got = [socket.socket(socket.AF_INET, k).connect_ex(('192.0.2.1', 9))\n\
                for k in (socket.SOCK_STREAM, socket.SOCK_DGRAM)]\n\
         open('route', 'w').write(' '.join(errno.errorcode.get(e, 'OK') for e in got))";
    python(&fx, &[], script);
    assert_eq!(read(&fx, "route"), "ENETUNREACH ENETUNREACH");
}

#[test]
fn two_runs_same_port() {
    if !available("two_runs_same_port") {
        return;
    }
    let fx = fixture("own-two");
    // A port that was free a moment ago. Nothing has to hold it in the host network.
    let port = {
        let free = TcpListener::bind("127.0.0.1:0").expect("bind");
        free.local_addr().expect("addr").port()
    };
    let script = |me: &str, other: &str| {
        format!(
            "import os, socket, time\n\
             server = socket.socket(); server.bind(('127.0.0.1', {port})); server.listen()\n\
             open('up-{me}', 'w').close()\n\
             end = time.monotonic() + 30\n\
             while not os.path.exists('up-{other}'):\n\
             \x20   assert time.monotonic() < end\n\
             \x20   time.sleep(0.01)\n\
             client = socket.create_connection(('127.0.0.1', {port}), 5)\n\
             server.settimeout(5)\n\
             server.accept()[0].send(b'{me}')\n\
             open('got-{me}', 'wb').write(client.recv(1))\n\
             open('done-{me}', 'w').close()\n\
             while not os.path.exists('done-{other}'):\n\
             \x20   assert time.monotonic() < end\n\
             \x20   time.sleep(0.01)\n\
             server.settimeout(0.2)\n\
             try:\n    server.accept(); extra = 'yes'\n\
             except TimeoutError:\n    extra = 'no'\n\
             open('extra-{me}', 'w').write(extra)"
        )
    };
    std::thread::scope(|scope| {
        scope.spawn(|| python(&fx, &[], &script("a", "b")));
        scope.spawn(|| python(&fx, &[], &script("b", "a")));
    });
    for me in ["a", "b"] {
        assert_eq!(read(&fx, &format!("got-{me}")), me, "its own server");
        assert_eq!(read(&fx, &format!("extra-{me}")), "no", "nobody else came");
    }
}

/// `--read-patch off` starts the program behind a plain supervisor and `require`
/// behind the tracing one. The path without a supervisor is tested in `xqua-os`.
#[test]
fn own_loopback_on_every_spawn_path() {
    if !available("own_loopback_on_every_spawn_path") {
        return;
    }
    let fx = fixture("own-paths");
    let serve = |fx: &Fixture, daemon: bool| {
        for (mode, status) in [("off", "off"), ("require", "verified")] {
            let flags = ["--read-patch", mode];
            let value = python(fx, &flags, BIND);
            let what = format!("{mode}, daemon {daemon}: {value}");
            assert_eq!(value["data"]["own_loopback"], true, "{what}");
            assert_eq!(value["data"]["read_patch_status"], status, "{what}");
            assert_eq!(read(fx, "bind"), "OK", "{what}");

            python(fx, &flags, NAMESPACE);
            assert_ne!(read(fx, "ns"), own_namespace(), "{what}");

            let (out, _) = try_python(fx, &flags, "raise SystemExit(7)");
            assert_eq!(out.status.code(), Some(7), "{what}");
            let (out, value) = try_python(fx, &flags, "import os; os.abort()");
            assert_eq!(out.status.code(), Some(134), "{what}");
            assert_eq!(value["data"]["state"], "signaled", "{what}");
        }
    };
    serve(&fx, false);

    // Ctrl-C and the death of xqua both end the program.
    for mode in ["off", "require"] {
        for signal in ["-INT", "-KILL"] {
            let script = "import os, time\nopen('tmp', 'w').write(str(os.getpid()))\n\
                          os.rename('tmp', 'pid')\ntime.sleep(60)";
            let mut child = command(&fx.home, &fx.worktree)
                .args(["run", "--in", &fx.session, "--sandbox", "require"])
                .args(["--no-cache", "--read-patch", mode, "--"])
                .args(["python3", "-S", "-c", script])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()
                .expect("spawn");
            let file = fx.worktree.join("pid");
            wait_for("the program", || file.exists());
            let program = format!("/proc/{}", read(&fx, "pid"));
            assert!(Path::new(&program).exists(), "it runs");
            fs::remove_file(&file).expect("pid");
            let killed = Command::new("kill")
                .args([signal, &child.id().to_string()])
                .status();
            assert!(killed.expect("kill").success());
            assert!(!child.wait().expect("wait").success());
            wait_for("the end of the program", || !Path::new(&program).exists());
        }
    }

    daemon_on(&fx);
    let daemon = Daemon::start(&fx.home);
    serve(&fx, true);
    // The program of a run is then below the daemon.
    let parents = "import os\npid = os.getpid(); seen = []\n\
         while pid > 1:\n    seen.append(str(pid))\n\
         \x20   pid = int(open(f'/proc/{pid}/stat').read().rpartition(')')[2].split()[1])\n\
         open('above', 'w').write(' '.join(seen))";
    python(&fx, &["--read-patch", "off"], parents);
    let id = daemon.0.id().to_string();
    let above = read(&fx, "above");
    assert!(above.split(' ').any(|pid| pid == id), "{id}: {above}");
}

/// Let `xqua run` in this fixture use the daemon.
fn daemon_on(fx: &Fixture) {
    let config = fx.home.join("config.toml");
    let text = fs::read_to_string(&config).expect("config");
    let text = text.replace("enabled = false", "enabled = true");
    fs::write(&config, text).expect("config");
}

/// Run `script` with `sh` as root of an outer user namespace, whose limits it can
/// change. In it, `as_user COMMAND` runs a command with the own ids again.
fn in_outer_namespace(fx: &Fixture, script: &str) -> Output {
    let home = fs::metadata(&fx.home).expect("home");
    let (user, group) = (home.uid(), home.gid());
    let script = format!(
        "limit() {{ echo \"$1\" > /proc/sys/user/max_net_namespaces; }}\n\
         as_user() {{ unshare -U --map-user={user} --map-group={group} \"$@\"; }}\nset -e\n{script}"
    );
    Command::new("unshare")
        .args(["-Ur", "sh", "-c", &script])
        .args([BIN, &fx.session])
        .current_dir(&fx.worktree)
        .env("XQUA_HOME", &fx.home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .stdin(Stdio::null())
        .output()
        .expect("unshare")
}

#[test]
fn unavailable_namespace_keeps_tcp_closed() {
    if !available("unavailable_namespace_keeps_tcp_closed") {
        return;
    }
    let fx = fixture("own-unavailable");
    let host = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = host.local_addr().expect("addr").port();
    fs::write(fx.worktree.join("bind.py"), BIND).expect("script");
    fs::write(fx.worktree.join("connect.py"), connect_script(port)).expect("script");
    let runs = "for script in bind connect; do\n\
                as_user \"$0\" run --json --in \"$1\" --sandbox require --no-cache \
                -- python3 -S $script.py > $script.json; done\n\
                as_user \"$0\" doctor > doctor.txt || true";
    // The outer namespace alone changes nothing.
    let out = in_outer_namespace(&fx, runs);
    assert!(out.status.success(), "{out:?}");
    let run = |name: &str| -> Value {
        serde_json::from_str(&read(&fx, &format!("{name}.json"))).expect("json")
    };
    assert_eq!(run("bind")["data"]["own_loopback"], true);
    assert_eq!(read(&fx, "bind"), "OK");
    assert_eq!(read(&fx, "connect"), "ECONNREFUSED");

    let out = in_outer_namespace(&fx, &format!("limit 0\n{runs}"));
    assert!(out.status.success(), "{out:?}");
    for name in ["bind", "connect"] {
        let value = run(name);
        assert_eq!(value["data"]["own_loopback"], false, "{value}");
        assert_eq!(value["data"]["network"], false, "{value}");
        assert_eq!(read(&fx, name), "EACCES", "{name}");
    }
    let doctor = read(&fx, "doctor.txt");
    assert!(doctor.contains(REFUSED), "{doctor}");
    assert!(doctor.contains("(unshare: No space left"), "{doctor}");
}

/// A daemon that has seen a good probe meets the limit at a later start. The run goes
/// on with TCP refused, never with the network of the machine. `off` and `require`
/// start the program in different ways.
#[test]
fn failed_start_runs_again_with_tcp_closed() {
    if !available("failed_start_runs_again_with_tcp_closed") {
        return;
    }
    let host = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = host.local_addr().expect("addr").port();
    for mode in ["off", "require"] {
        let fx = fixture(&format!("own-late-{mode}"));
        daemon_on(&fx);
        let script = format!(
            "open('starts', 'a').write('x')\n{BIND}\n{}",
            connect_script(port)
        );
        fs::write(fx.worktree.join("probe.py"), script).expect("script");
        // The daemon and its clients share one namespace, because it refuses others.
        let inner = r#"
"$1" --xqua-internal-daemon > /dev/null 2>&1 & daemon=$!
trap 'kill $daemon' EXIT
until "$1" daemon status --json | grep -q '"running":true'; do sleep 0.05; done
run() {
  "$1" run --json --in "$2" --sandbox require --no-cache --read-patch "$3" \
    -- python3 -S probe.py > "$4.json"
  for name in bind connect starts; do mv $name "$4-$name"; done
}
run "$1" "$2" "$3" before
: > probed
until [ -e limited ]; do sleep 0.01; done
run "$1" "$2" "$3" after
run "$1" "$2" "$3" later
"#;
        fs::write(fx.worktree.join("inner.sh"), inner).expect("script");
        let outer = format!(
            "as_user sh -e inner.sh \"$0\" \"$1\" {mode} & inner=$!\n\
             until [ -e probed ]; do kill -0 $inner; sleep 0.01; done\n\
             limit 0; : > limited; wait $inner"
        );
        let out = in_outer_namespace(&fx, &outer);
        assert!(out.status.success(), "{mode}: {out:?}");
        for (run, own, bind, connect) in [
            ("before", true, "OK", "ECONNREFUSED"),
            ("after", false, "EACCES", "EACCES"),
            ("later", false, "EACCES", "EACCES"),
        ] {
            let what = format!("{mode}, {run}");
            let value: Value =
                serde_json::from_str(&read(&fx, &format!("{run}.json"))).expect("json");
            assert_eq!(value["data"]["own_loopback"], own, "{what}: {value}");
            assert_eq!(value["data"]["exit"], 0, "{what}: {value}");
            assert_eq!(read(&fx, &format!("{run}-bind")), bind, "{what}");
            assert_eq!(read(&fx, &format!("{run}-connect")), connect, "{what}");
            assert_eq!(
                read(&fx, &format!("{run}-starts")),
                "x",
                "{what}: started once"
            );
        }
    }
}

/// Only for a machine with `kernel.apparmor_restrict_unprivileged_userns` on, which a
/// step in CI makes.
#[test]
#[ignore = "needs a system that restricts user namespaces"]
fn restricted_system_keeps_tcp_closed() {
    let setting = fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    assert_eq!(setting.expect("setting").trim(), "1");
    let fx = fixture("own-restricted");
    let host = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = host.local_addr().expect("addr").port();
    for (name, script) in [("bind", BIND), ("connect", &connect_script(port))] {
        let value = python(&fx, &[], script);
        assert_eq!(value["data"]["own_loopback"], false, "{value}");
        assert_eq!(read(&fx, name), "EACCES", "{name}");
    }
    let doctor = output(&fx.home, &fx.worktree, &["doctor"]);
    let text = String::from_utf8_lossy(&doctor.stdout);
    assert!(text.contains(REFUSED), "{text}");
    assert!(text.contains("(setgroups: Permission denied"), "{text}");
}

#[test]
fn inherited_ip_socket_keeps_todays_rule() {
    if !available("inherited_ip_socket_keeps_todays_rule") {
        return;
    }
    let fx = fixture("own-inherited");
    let run = |stdin: Stdio| {
        let out = command(&fx.home, &fx.worktree)
            .args(["run", "--json", "--in", &fx.session, "--no-cache"])
            .args(["--sandbox", "require", "--", "python3", "-S", "-c", BIND])
            .stdin(stdin)
            .output()
            .expect("run");
        (json_stdout(&out), read(&fx, "bind"))
    };
    let (own, bound) = run(Stdio::null());
    assert_eq!(own["data"]["own_loopback"], true, "{own}");
    assert_eq!(bound, "OK");
    let socket = TcpListener::bind("127.0.0.1:0").expect("bind");
    let (closed, bound) = run(Stdio::from(OwnedFd::from(socket)));
    assert_eq!(closed["data"]["own_loopback"], false, "{closed}");
    assert_eq!(bound, "EACCES");
}

/// Versions up to 0.11.2 stored failures that came only from a refused loopback.
#[test]
fn loopback_failure_without_the_field_reruns() {
    if !available("loopback_failure_without_the_field_reruns") {
        return;
    }
    let fx = fixture("own-replay");
    let run = |exit: &str| {
        let script = format!("raise SystemExit({exit})");
        let args = ["--sandbox", "require", "--read-patch", "off"];
        let program = ["--", "python3", "-S", "-c", script.as_str()];
        let (_, value) = run_json(&fx, &[&args[..], &program[..]].concat());
        assert_eq!(value["data"]["exit"].to_string(), exit, "{value}");
        value["data"].clone()
    };
    let home = resolve_home(&fx.home);
    let host = xqua_os::Host::real();
    let cas = xqua_cas::Cas::new(&home, &host);
    for (exit, runs_again) in [("3", true), ("0", false)] {
        let first = run(exit);
        assert_eq!(first["own_loopback"], true, "{first}");
        assert_eq!(run(exit)["replayed"], true, "the new record is good");

        let key = first["key"].as_str().expect("key");
        let mut old = xqua_build::load_result(&cas, key)
            .expect("load")
            .expect("record");
        assert!(old.own_loopback);
        old.own_loopback = false;
        let text = serde_json::to_string(&old).expect("json");
        assert!(!text.contains("own_loopback"), "as 0.11.2 wrote it: {text}");
        xqua_build::store_result(&cas, &old).expect("store");
        assert_eq!(run(exit)["replayed"], !runs_again, "exit {exit}");
        assert_eq!(run(exit)["replayed"], true, "exit {exit}, only once");
    }
}

#[test]
fn open_network_stays_in_the_host_namespace() {
    let fx = fixture("own-open");
    for flags in [
        &["--network"][..],
        &["--network", "--read-patch", "off"][..],
    ] {
        let value = python(&fx, flags, NAMESPACE);
        assert_eq!(read(&fx, "ns"), own_namespace(), "{flags:?}");
        assert_eq!(value["data"]["own_loopback"], false, "{value}");
    }
}

#[test]
fn compile_units_get_own_namespace() {
    if !available("compile_units_get_own_namespace") {
        return;
    }
    let dir = super::unique("own-units");
    let build_rs = "fn main() { let ns = std::fs::read_link(\"/proc/self/ns/net\").unwrap();\n\
         let tcp = std::net::TcpListener::bind(\"127.0.0.1:0\").is_ok();\n\
         println!(\"cargo:warning=ns={} tcp={tcp}\", ns.display()); }\n";
    let (home, ws) = super::script_package(&dir, build_rs);
    let out = output(&home, &ws, &["build"]);
    let text = [out.stdout, out.stderr].concat();
    let text = String::from_utf8_lossy(&text);
    let own = format!("ns={}", own_namespace());
    assert!(!text.contains(&own), "should not share host {own}: {text}");
    assert!(
        text.contains("tcp=true"),
        "own_loopback allows local tcp: {text}"
    );
}

/// Without any setting, for a task and for the programs of `xqua exec`.
#[test]
fn own_loopback_is_the_default() {
    if !available("own_loopback_is_the_default") {
        return;
    }
    let dir = super::unique("own-default");
    let (home, ws) = super::script_package(&dir, "fn main() {}\n");
    fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");
    super::adopt_toolchain(&home, &ws);
    fs::write(ws.join("bind.py"), BIND).expect("script");
    let task = |name: &str, extra: &str| {
        format!(
            "[[tasks]]\nname = \"{name}\"\nargv = [\"python3\", \"-S\", \"bind.py\"]\n{extra}\n"
        )
    };
    let tasks = task("t", "") + &task("uncached", "cache = false");
    let head = "[workspace]\nschema = 1\nname = \"d\"\nmembers = []\n\n";
    fs::write(ws.join("xqua.toml"), format!("{head}{tasks}")).expect("xqua.toml");
    for name in ["t", "uncached"] {
        let out = output(&home, &ws, &["task", "run", name, "--json"]);
        let value = json_stdout(&out);
        assert!(out.status.success(), "{value}");
        assert!(
            value.to_string().contains("\"own_loopback\":true"),
            "{value}"
        );
        assert_eq!(fs::read_to_string(ws.join("bind")).expect("bind"), "OK");
        fs::remove_file(ws.join("bind")).expect("bind");
    }
    let main = "fn main() { std::net::TcpListener::bind(\"127.0.0.1:0\").unwrap(); }\n";
    fs::write(ws.join("src/main.rs"), main).expect("main");
    let out = output(&home, &ws, &["exec", "--json"]);
    let value = json_stdout(&out);
    assert!(out.status.success(), "{value}");
    assert_eq!(value["data"]["own_loopback"], true, "{value}");

    let doctor = output(&home, &ws, &["doctor"]);
    let text = String::from_utf8_lossy(&doctor.stdout);
    assert!(text.contains("closed_network: own loopback"), "{text}");
    assert!(text.contains("nothing outside it over IP;"), "{text}");
}

/// A task that runs `xqua` natively has no sandbox around it. It reports what the
/// suites or the binary in it had.
#[test]
fn native_task_reports_the_loopback_of_its_suites() {
    let own = private_network("native_task_reports_the_loopback_of_its_suites");
    let dir = super::unique("own-native");
    let (home, ws) = super::script_package(&dir, "fn main() {}\n");
    fs::write(ws.join("src/main.rs"), "fn main() {}\n").expect("main");
    fs::create_dir(ws.join("tests")).expect("tests");
    fs::write(ws.join("tests/plain.rs"), "#[test]\nfn plain() {}\n").expect("test");
    let task = |name: &str, args: &str, extra: &str| {
        let argv: Vec<&str> = ["xqua"].into_iter().chain(args.split(' ')).collect();
        format!("[[tasks]]\nname = \"{name}\"\nargv = {argv:?}\n{extra}\n")
    };
    let tasks = [
        task("test", "test", "sandbox = \"auto\"\nnetwork = false"),
        task("exec", "exec", ""),
        task("check", "check", ""),
        task("unknown", "test --test missing", ""),
    ]
    .concat();
    let head = "[workspace]\nschema = 1\nname = \"d\"\nmembers = []\n\n";
    fs::write(ws.join("xqua.toml"), format!("{head}{tasks}")).expect("xqua.toml");
    for (name, exit, want) in [
        ("test", 0, Value::from(own)),
        ("exec", 0, Value::from(own)),
        // Compilers get no loopback of their own.
        ("check", 0, Value::from(false)),
        // It stops before it knows which suites run, so nothing is said.
        ("unknown", 2, Value::Null),
    ] {
        let out = output(&home, &ws, &["task", "run", name, "--json"]);
        let value = json_stdout(&out);
        let entry = &value["data"]["waves"][0]["tasks"][0];
        assert_eq!(entry["name"], name, "{value}");
        assert_eq!(entry["exit"], exit, "{value}");
        assert_eq!(entry["own_loopback"], want, "{name}: {value}");
        assert_eq!(entry.get("own_loopback").is_none(), want.is_null());
    }
}
