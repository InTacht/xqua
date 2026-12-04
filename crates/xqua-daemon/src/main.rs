//! `xquad`: run the optional xqua scheduler daemon until shutdown.

fn main() {
    // Hidden mode: this process was re-executed as an action supervisor.
    xqua_os::run_supervisor_if_requested();
    let code = xqua_daemon::serve();
    if code != 0 {
        std::process::exit(code);
    }
}
