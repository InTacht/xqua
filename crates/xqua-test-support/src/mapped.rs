//! A program with a writable mapping of a file.

use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

/// Keeps a file mapped writable after it closed it. A store into a page that it
/// has already changed does not move the times of the file.
pub struct MappedFile {
    child: Child,
    to: ChildStdin,
    from: BufReader<ChildStdout>,
}

impl MappedFile {
    /// `None` without Python.
    pub fn new(path: &Path) -> Option<Self> {
        const PROGRAM: &str = "import mmap, sys\nf = open(sys.argv[1], 'r+b')\nm = mmap.mmap(f.fileno(), 0)\nf.close()\nprint('ok', flush=True)\nfor line in sys.stdin:\n    at, text = line.rstrip('\\n').split(' ', 1)\n    m[int(at):int(at) + len(text)] = text.encode()\n    print('ok', flush=True)\n";
        let child = Command::new("python3")
            .args(["-S", "-c", PROGRAM])
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn();
        let Ok(mut child) = child else {
            eprintln!("skipped: no python3");
            return None;
        };
        let to = child.stdin.take().expect("stdin");
        let from = BufReader::new(child.stdout.take().expect("stdout"));
        let mut mapped = Self { child, to, from };
        mapped.wait_until_done();
        Some(mapped)
    }

    /// Write `text` at the offset `at`. It is there when this returns.
    pub fn store(&mut self, at: usize, text: &str) {
        writeln!(self.to, "{at} {text}").expect("store");
        self.wait_until_done();
    }

    fn wait_until_done(&mut self) {
        let mut line = String::new();
        self.from.read_line(&mut line).expect("answer");
        assert_eq!(line, "ok\n");
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
