//! How much memory this process may use: the physical memory, or less under a
//! cgroup limit.

#[cfg(target_os = "linux")]
use std::path::Path;

/// Bytes of memory this process may use, or `None` when that is unknown. A
/// limit that may exist but cannot be read makes it unknown.
///
/// `ceiling: a memory limit on a Windows job object, as in a container, does not
/// count, revisit: when xqua is used in Windows containers`.
pub fn usable_memory() -> Option<u64> {
    let physical = crate::sys::physical_memory()?;
    #[cfg(target_os = "linux")]
    let physical = physical.min(cgroup::limit(
        Path::new("/proc/self/cgroup"),
        Path::new("/sys/fs/cgroup"),
    )?);
    Some(physical)
}

#[cfg(any(target_os = "linux", test))]
mod cgroup {
    use std::{
        fs, io,
        path::{Component, Path},
    };

    /// The smallest memory limit of the cgroup named in `own` and of those
    /// above it, `u64::MAX` without one, or `None` when that is unknown.
    ///
    /// `ceiling: cgroups mounted elsewhere than in /sys/fs/cgroup count as
    /// unknown, revisit: when a distribution does that`.
    pub(super) fn limit(own: &Path, mount: &Path) -> Option<u64> {
        let own = match fs::read_to_string(own) {
            Ok(text) => text,
            // A kernel without cgroups.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Some(u64::MAX),
            Err(_) => return None,
        };
        let groups = || {
            own.lines()
                .filter_map(|line| line.split_once(':')?.1.split_once(':'))
        };
        let v1 = groups().find(|(names, _)| names.split(',').any(|name| name == "memory"));
        let (top, file, always_there, group) = match v1 {
            Some((_, group)) => {
                let file = "memory.limit_in_bytes";
                (mount.join("memory"), file, file, group)
            }
            None => {
                let (_, group) = groups().find(|(names, _)| names.is_empty())?;
                (
                    mount.to_path_buf(),
                    "memory.max",
                    "cgroup.controllers",
                    group,
                )
            }
        };
        if !top.join(always_there).exists() {
            return None;
        }
        // A group outside of what is mounted here.
        if Path::new(group)
            .components()
            .any(|part| part == Component::ParentDir)
        {
            return None;
        }
        // In a container the group can be named as the host sees it. Then only
        // the top is found here, which is the group of the container.
        let mut dir = top.clone();
        dir.extend(
            Path::new(group)
                .components()
                .filter(|part| matches!(part, Component::Normal(_))),
        );
        let mut limit = u64::MAX;
        loop {
            match fs::read_to_string(dir.join(file)) {
                Ok(text) if text.trim() == "max" => {}
                Ok(text) => limit = limit.min(text.trim().parse().ok()?),
                // The top of the whole machine has no such file.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return None,
            }
            if v1.is_none() {
                match fs::read_to_string(dir.join("memory.high")) {
                    Ok(text) if text.trim() == "max" => {}
                    Ok(text) => limit = limit.min(text.trim().parse().ok()?),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(_) => return None,
                }
            }
            if dir == top {
                return Some(limit);
            }
            dir.pop();
        }
    }

    #[cfg(test)]
    mod tests {
        use std::path::PathBuf;

        use super::*;

        const GIB: u64 = 1024 * 1024 * 1024;

        /// A cgroup mount with `files`, and the limit for a process in `own`.
        fn limit_of(tag: &str, own: &str, files: &[(&str, &str)]) -> (PathBuf, Option<u64>) {
            let dir = xqua_test_support::scratch(&format!("cgroup-{tag}"));
            for (file, text) in files {
                let path = dir.join("mount").join(file);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, text).unwrap();
            }
            fs::write(dir.join("own"), own).unwrap();
            let limit = limit(&dir.join("own"), &dir.join("mount"));
            (dir, limit)
        }

        #[test]
        fn test_cgroup_limit_v2_smallest_level_counts() {
            let (three, nine) = ((3 * GIB).to_string(), format!("{}\n", 9 * GIB));
            let files = [
                ("cgroup.controllers", "cpu memory\n"),
                ("a/memory.max", three.as_str()),
                ("a/b/memory.max", "max\n"),
                ("a/b/c/memory.max", nine.as_str()),
                ("d/memory.max", "max\n"),
            ];
            for (tag, own, want) in [
                ("above", "0::/a/b/c\n", 3 * GIB),
                ("none", "0::/d\n", u64::MAX),
                ("top", "0::/\n", u64::MAX),
            ] {
                assert_eq!(limit_of(tag, own, &files).1, Some(want), "{own}");
            }
        }

        #[test]
        fn test_cgroup_limit_in_a_container() {
            // The group is named as on the host, but the mount starts at it.
            let two = (2 * GIB).to_string();
            let files = [
                ("cgroup.controllers", "memory\n"),
                ("memory.max", two.as_str()),
            ];
            for own in ["0::/\n", "0::/docker/1f\n"] {
                assert_eq!(limit_of("container", own, &files).1, Some(2 * GIB));
            }
        }

        #[test]
        fn test_cgroup_limit_v1() {
            let four = (4 * GIB).to_string();
            let none = "9223372036854771712\n";
            let files = [
                ("memory/memory.limit_in_bytes", none),
                ("memory/a/memory.limit_in_bytes", four.as_str()),
                ("memory/a/b/memory.limit_in_bytes", none),
            ];
            let own = "5:cpu,cpuacct:/x\n4:memory:/a/b\n1:name=systemd:/y\n0::/z\n";
            assert_eq!(limit_of("v1", own, &files).1, Some(4 * GIB));
        }

        #[test]
        fn test_cgroup_limit_unknown() {
            let v2 = ("cgroup.controllers", "memory\n");
            for (tag, own, files) in [
                ("no-mount", "0::/a\n", &[][..]),
                ("no-v1-mount", "4:memory:/a\n0::/\n", &[v2][..]),
                ("no-number", "0::/a\n", &[v2, ("a/memory.max", "?\n")][..]),
                ("empty", "", &[v2][..]),
                ("outside", "0::/../a\n", &[v2, ("a/memory.max", "1\n")][..]),
                (
                    "outside-v1",
                    "4:memory:/a/../..\n",
                    &[("memory/memory.limit_in_bytes", "1\n")][..],
                ),
            ] {
                assert_eq!(limit_of(tag, own, files).1, None, "{tag}");
            }
            // A file that is there but cannot be read.
            let (dir, _) = limit_of("unreadable", "0::/a\n", &[v2]);
            fs::create_dir_all(dir.join("mount/a/memory.max")).unwrap();
            assert_eq!(limit(&dir.join("own"), &dir.join("mount")), None);
            // cgroup v2 memory.high < memory.max caps the effective limit.
            let seven = (7u64 << 30).to_string();
            let nine = (9u64 << 30).to_string();
            assert_eq!(
                limit_of(
                    "v2-high",
                    "0::/a/b\n",
                    &[
                        v2,
                        ("a/memory.max", nine.as_str()),
                        ("a/memory.high", "max\n"),
                        ("a/b/memory.max", nine.as_str()),
                        ("a/b/memory.high", seven.as_str()),
                    ],
                )
                .1,
                Some(7u64 << 30)
            );
            // No cgroups at all.
            assert_eq!(limit(&dir.join("none"), &dir), Some(u64::MAX));
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_physical_memory_is_found() {
        let bytes = crate::sys::physical_memory();
        if cfg!(any(target_os = "linux", target_os = "macos", windows)) {
            let bytes = bytes.expect("known here");
            assert!((1 << 28..1 << 50).contains(&bytes), "{bytes}");
        }
        assert!(super::usable_memory() <= bytes);
    }
}
