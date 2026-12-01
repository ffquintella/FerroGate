//! Informational labels about a container caller (F19 origin 5): the
//! container id in its cgroup path, its mount and PID namespace inodes and
//! the first line of its `uid_map`. **Hints for the approver, never
//! identity**: a process can influence its cgroup path, and no label feeds a
//! decision, a dedup key or an allowlist entry.

//! Labels are read between two reads of the process start time and kept
//! only when it did not change and `/proc/<pid>/exe` still names the hashed
//! image, so a reused pid never lends its labels. The parsers are pure and
//! tested everywhere; only [`LinuxProc`] touches `/proc`.

use ferro_svid::app_docs::{CallerContext, MAX_CONTAINER_ID_LEN, MAX_UID_MAP_LEN};

/// Where the labels of one process come from: `/proc/<pid>` on Linux
/// ([`LinuxProc`]), a script in tests.
pub trait ProcSource {
    /// `/proc/<pid>/stat`.
    fn stat(&self) -> Option<String>;
    /// `/proc/<pid>/cgroup`.
    fn cgroup(&self) -> Option<String>;

    /// The target of `/proc/<pid>/ns/<name>`, e.g. `mnt:[4026531840]`.
    fn ns_link(&self, name: &str) -> Option<String>;
    /// `/proc/<pid>/uid_map`.
    fn uid_map(&self) -> Option<String>;
    /// Whether `/proc/<pid>/exe` still names the image that was hashed.
    fn same_image(&self) -> bool;
}

/// The labels of the process behind `src`, or `None` when its start time
/// changed during the read (or could not be read), its image changed, or no
/// label was found.
#[must_use]
pub fn collect(src: &impl ProcSource) -> Option<CallerContext> {
    let before = start_time(&src.stat()?)?;
    let ctx = CallerContext {
        container_id: src.cgroup().as_deref().and_then(container_id),
        mnt_ns: src.ns_link("mnt").as_deref().and_then(ns_inode),
        pid_ns: src.ns_link("pid").as_deref().and_then(ns_inode),
        uid_map: src.uid_map().as_deref().and_then(uid_map_line),
    };
    let after = start_time(&src.stat()?)?;
    if before != after || !src.same_image() {
        return None;
    }
    (!ctx.is_empty()).then_some(ctx)
}

/// Field 22 (`starttime`, clock ticks since boot) of a `/proc/<pid>/stat`
/// line. The command name (field 2) may hold spaces and parentheses, so the
/// fields are counted after its last `)`.
#[must_use]
pub fn start_time(stat: &str) -> Option<u64> {
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    // `rest` starts with field 3 (state): field 22 is the 20th token.
    rest.split_ascii_whitespace().nth(19)?.parse().ok()
}

/// The innermost container id of a `/proc/<pid>/cgroup` text: the last run
/// of exactly [`MAX_CONTAINER_ID_LEN`] lowercase hex digits (Docker,
/// containerd, CRI-O and Podman name scopes and directories after the
/// 64-digit id). `None` when there is none (a private cgroup namespace shows
/// only `0::/`).
#[must_use]
pub fn container_id(cgroup: &str) -> Option<String> {
    cgroup
        .split(|c: char| !matches!(c, '0'..='9' | 'a'..='f'))
        .rfind(|run| run.len() == MAX_CONTAINER_ID_LEN)
        .map(str::to_string)
}

/// The inode of a namespace link target such as `mnt:[4026531840]`.
#[must_use]
pub fn ns_inode(link: &str) -> Option<u64> {
    let (_, rest) = link.split_once(":[")?;
    rest.strip_suffix(']')?.parse().ok()
}

/// The first line of a `uid_map` (`inside outside count`), whitespace
/// collapsed, when it has exactly three numeric fields and fits
/// [`MAX_UID_MAP_LEN`].
#[must_use]
pub fn uid_map_line(text: &str) -> Option<String> {
    let fields: Vec<&str> = text.lines().next()?.split_ascii_whitespace().collect();
    if fields.len() != 3 || !fields.iter().all(|f| f.parse::<u32>().is_ok()) {
        return None;
    }
    let line = fields.join(" ");
    (line.len() <= MAX_UID_MAP_LEN).then_some(line)
}

/// Linux: the labels of process `pid`, whose image `image` (opened through
/// `/proc/<pid>/exe`) was hashed.
#[cfg(all(unix, not(target_os = "macos")))]
pub struct LinuxProc<'a> {
    dir: String,
    image: &'a std::fs::File,
}

#[cfg(all(unix, not(target_os = "macos")))]
impl<'a> LinuxProc<'a> {
    /// Largest `/proc` file read for a label.
    const MAX_READ: u64 = 16 * 1024;

    /// The source for process `pid` and its hashed `image`.
    #[must_use]
    pub fn new(pid: u32, image: &'a std::fs::File) -> Self {
        Self {
            dir: format!("/proc/{pid}"),
            image,
        }
    }

    fn read(&self, name: &str) -> Option<String> {
        use std::io::Read as _;
        let file = std::fs::File::open(format!("{}/{name}", self.dir)).ok()?;
        let mut text = String::new();
        file.take(Self::MAX_READ).read_to_string(&mut text).ok()?;
        Some(text)
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
impl ProcSource for LinuxProc<'_> {
    fn stat(&self) -> Option<String> {
        self.read("stat")
    }

    fn cgroup(&self) -> Option<String> {
        self.read("cgroup")
    }

    fn ns_link(&self, name: &str) -> Option<String> {
        let target = std::fs::read_link(format!("{}/ns/{name}", self.dir)).ok()?;
        target.to_str().map(str::to_string)
    }

    fn uid_map(&self) -> Option<String> {
        self.read("uid_map")
    }

    fn same_image(&self) -> bool {
        use crate::helper::exe_path::FileKey;
        matches!(
            (
                FileKey::of_target(format!("{}/exe", self.dir)),
                FileKey::of_file(self.image),
            ),
            (Some(a), Some(b)) if a == b
        )
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    const ID: &str = "3f2a9c1b7d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5061728394a5b6c7d8e";

    fn stat_line(start: u64) -> String {
        // comm with a space and a parenthesis, as a process may name itself.
        format!("4242 (api (x) y) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 4 0 {start} 1000 50")
    }

    /// A scripted `/proc/<pid>`: the start time moves to `second_start`
    /// after the first `stat` read.
    struct Script {
        first_start: u64,
        second_start: u64,
        stats: Cell<u32>,
        same_image: bool,
    }

    impl Script {
        fn stable(start: u64) -> Self {
            Self {
                first_start: start,
                second_start: start,
                stats: Cell::new(0),
                same_image: true,
            }
        }
    }

    impl ProcSource for Script {
        fn stat(&self) -> Option<String> {
            let n = self.stats.get();
            self.stats.set(n + 1);
            Some(stat_line(if n == 0 {
                self.first_start
            } else {
                self.second_start
            }))
        }

        fn cgroup(&self) -> Option<String> {
            Some(format!("0::/system.slice/docker-{ID}.scope\n"))
        }

        fn ns_link(&self, name: &str) -> Option<String> {
            Some(match name {
                "mnt" => "mnt:[4026532513]".into(),
                _ => "pid:[4026532516]".into(),
            })
        }

        fn uid_map(&self) -> Option<String> {
            Some("         0     100000      65536\n".into())
        }

        fn same_image(&self) -> bool {
            self.same_image
        }
    }

    #[test]
    fn labels_are_read_when_the_process_stayed_the_same() {
        let ctx = collect(&Script::stable(777)).unwrap();
        assert_eq!(ctx.container_id.as_deref(), Some(ID));
        assert_eq!(ctx.mnt_ns, Some(4_026_532_513));
        assert_eq!(ctx.pid_ns, Some(4_026_532_516));
        assert_eq!(ctx.uid_map.as_deref(), Some("0 100000 65536"));
    }

    #[test]
    fn labels_are_dropped_when_the_start_time_changed() {
        let moved = Script {
            second_start: 778,
            ..Script::stable(777)
        };
        assert_eq!(collect(&moved), None, "the pid was reused during the read");
        let other_image = Script {
            same_image: false,
            ..Script::stable(777)
        };
        assert_eq!(collect(&other_image), None, "the pid runs another image");
    }

    #[test]
    fn the_parsers_take_only_well_formed_values() {
        assert_eq!(start_time(&stat_line(123_456)), Some(123_456));
        assert_eq!(start_time("4242 (api"), None);
        assert_eq!(start_time("4242 (a) S 1 2"), None);

        assert_eq!(
            container_id(&format!("12:memory:/docker/{ID}\n0::/\n")).as_deref(),
            Some(ID)
        );
        assert_eq!(
            container_id(&format!(
                "0::/kubepods/burstable/pod1234/cri-containerd-{ID}.scope"
            ))
            .as_deref(),
            Some(ID)
        );
        assert_eq!(container_id("0::/\n"), None);
        assert_eq!(container_id(&format!("0::/x/{ID}0")), None, "65 digits");
        assert_eq!(container_id(&ID.to_ascii_uppercase()), None);

        assert_eq!(ns_inode("mnt:[4026531840]"), Some(4_026_531_840));
        assert_eq!(ns_inode("mnt:4026531840"), None);
        assert_eq!(ns_inode("mnt:[x]"), None);

        assert_eq!(
            uid_map_line("0 0 4294967295").as_deref(),
            Some("0 0 4294967295")
        );
        assert_eq!(uid_map_line("0 100000"), None);
        assert_eq!(uid_map_line("0 1 2 3"), None);
        assert_eq!(uid_map_line("a b c"), None);
        assert_eq!(uid_map_line(""), None);
    }
}
