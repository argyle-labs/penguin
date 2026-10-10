//! Repairs for Steam downloading during gameplay.
//!
//! Steam has no command to pause downloads, so the transient step drops every
//! thread of the user's Steam processes to nice 19 and the idle I/O class. The
//! original values are saved first; the next diagnose after the game exits
//! offers `download-contention-restore`. Raising priority back can need
//! `RLIMIT_NICE` or root, so restore may report threads it could not reset.
//! Entries are keyed by pid, tid and the thread's start time, so a tid reused
//! by an unrelated thread is never touched. Threads Steam started after the
//! repair inherit the lowered priority; restore resets those to their
//! process's saved main-thread values.
//!
//! The durable step flips an existing `"AllowDownloadsDuringGameplay" "1"` to
//! `"0"`. Steam rewrites its vdfs on exit, so it runs only while Steam is not
//! running, re-checked right before each write.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Everything the repair touches, injectable for tests.
pub(crate) struct Env<'a> {
    pub proc_root: PathBuf,
    pub uid: u32,
    pub steam_root: Option<PathBuf>,
    pub state_file: PathBuf,
    pub run: &'a dyn Fn(&str, &[&str]) -> Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Saved {
    pub pid: u32,
    pub tid: u32,
    /// `starttime` from `stat`, in clock ticks since boot.
    pub start: u64,
    pub nice: i32,
    /// `ionice -c` class (0 none, 1 realtime, 2 best-effort, 3 idle) and level.
    pub io_class: u8,
    pub io_prio: u8,
}

fn read(p: &Path) -> Option<String> {
    fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

fn real_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// The current user's processes named `steam`.
pub(crate) fn steam_pids(env: &Env) -> Vec<u32> {
    let Ok(rd) = fs::read_dir(&env.proc_root) else {
        return Vec::new();
    };
    let mut pids: Vec<u32> = rd
        .flatten()
        .filter_map(|e| {
            let pid: u32 = e.file_name().to_str()?.parse().ok()?;
            let p = e.path();
            (read(&p.join("comm"))? == "steam" && real_uid(&read(&p.join("status"))?)? == env.uid)
                .then_some(pid)
        })
        .collect();
    pids.sort_unstable();
    pids
}

/// Thread ids under `/proc/<pid>/task`.
pub(crate) fn threads(env: &Env, pid: u32) -> Vec<u32> {
    let Ok(rd) = fs::read_dir(env.proc_root.join(pid.to_string()).join("task")) else {
        return Vec::new();
    };
    let mut t: Vec<u32> = rd
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    t.sort_unstable();
    t
}

/// Nice value: field 19 of `stat`, counted after the `(comm)` field.
pub(crate) fn nice_of(stat: &str) -> Option<i32> {
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(16)?.parse().ok()
}

/// Start time: field 22 of `stat`.
pub(crate) fn start_of(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// One live thread of this user's Steam: `(pid, tid, start, nice)`.
fn live_threads(env: &Env) -> Vec<(u32, u32, u64, i32)> {
    steam_pids(env)
        .into_iter()
        .flat_map(|pid| {
            threads(env, pid).into_iter().filter_map(move |tid| {
                let stat = task_stat(env, pid, tid)?;
                Some((pid, tid, start_of(&stat)?, nice_of(&stat)?))
            })
        })
        .collect()
}

/// Absolute nice. util-linux `renice -n` is absolute unless `POSIXLY_CORRECT`
/// is set, which turns it into an increment, so that is cleared.
fn set_nice(env: &Env, tid: u32, nice: i32) -> bool {
    let (n, t) = (nice.to_string(), tid.to_string());
    (env.run)(
        "env",
        &["-u", "POSIXLY_CORRECT", "renice", "-n", &n, "-p", &t],
    )
    .is_some()
}

fn set_io(env: &Env, tid: u32, class: u8, prio: u8) -> bool {
    let (c, n, t) = (class.to_string(), prio.to_string(), tid.to_string());
    let args: Vec<&str> = if matches!(class, 1 | 2) {
        vec!["-c", &c, "-n", &n, "-p", &t]
    } else {
        vec!["-c", &c, "-p", &t]
    };
    (env.run)("ionice", &args).is_some()
}

fn thread_exists(env: &Env, pid: u32, tid: u32) -> bool {
    env.proc_root
        .join(pid.to_string())
        .join("task")
        .join(tid.to_string())
        .is_dir()
}

/// `ionice -p` output: `idle`, `best-effort: prio 4`, `none: prio 4`, ...
pub(crate) fn parse_ionice(out: &str) -> Option<(u8, u8)> {
    let out = out.trim();
    let (class, prio) = out.split_once(": prio ").unwrap_or((out, "0"));
    let c = match class {
        "none" => 0,
        "realtime" => 1,
        "best-effort" => 2,
        "idle" => 3,
        _ => return None,
    };
    Some((c, prio.trim().parse().ok()?))
}

fn task_stat(env: &Env, pid: u32, tid: u32) -> Option<String> {
    read(
        &env.proc_root
            .join(pid.to_string())
            .join("task")
            .join(tid.to_string())
            .join("stat"),
    )
}

fn load_saved(env: &Env) -> Vec<Saved> {
    fs::read_to_string(&env.state_file)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub(crate) fn restore_pending(env: &Env) -> bool {
    !load_saved(env).is_empty()
}

fn config_files(env: &Env) -> Vec<PathBuf> {
    let Some(root) = &env.steam_root else {
        return Vec::new();
    };
    let mut files = vec![root.join("config/config.vdf")];
    if let Ok(rd) = fs::read_dir(root.join("userdata")) {
        files.extend(
            rd.flatten()
                .map(|e| e.path().join("config/localconfig.vdf")),
        );
    }
    files.retain(|f| f.is_file());
    files.sort();
    files
}

/// `text` with every `"AllowDownloadsDuringGameplay" "1"` set to `"0"`, or
/// `None` when no line enables it.
pub(crate) fn disallow_gameplay_downloads(text: &str) -> Option<String> {
    let mut changed = false;
    let out: Vec<String> = text
        .split_inclusive('\n')
        .map(|line| {
            let q: Vec<&str> = line.split('"').skip(1).step_by(2).collect();
            if q.as_slice() == ["AllowDownloadsDuringGameplay", "1"] {
                changed = true;
                let i = line.rfind("\"1\"").unwrap_or(0);
                format!("{}\"0\"{}", &line[..i], &line[i + 3..])
            } else {
                line.to_string()
            }
        })
        .collect();
    changed.then(|| out.concat())
}

pub(crate) fn repair(env: &Env, confirm: bool) -> (bool, String) {
    let pids = steam_pids(env);
    let files: Vec<PathBuf> = config_files(env)
        .into_iter()
        .filter(|f| {
            fs::read_to_string(f)
                .map(|t| disallow_gameplay_downloads(&t).is_some())
                .unwrap_or(false)
        })
        .collect();
    let mut plan = Vec::new();
    if !pids.is_empty() {
        let n: usize = pids.iter().map(|p| threads(env, *p).len()).sum();
        plan.push(format!(
            "nice 19 + idle I/O for {n} thread(s) of Steam pid(s) {pids:?}, saving current values to restore after the game"
        ));
    }
    if !files.is_empty() {
        let list: Vec<String> = files.iter().map(|f| f.display().to_string()).collect();
        plan.push(if pids.is_empty() {
            format!("set AllowDownloadsDuringGameplay 0 in {}", list.join(", "))
        } else {
            format!(
                "AllowDownloadsDuringGameplay is on in {}; close Steam and re-run to turn it off",
                list.join(", ")
            )
        });
    }
    if plan.is_empty() {
        return (
            true,
            "nothing to do: no Steam of this user running and gameplay downloads already off"
                .into(),
        );
    }
    if !confirm {
        return (
            true,
            format!("dry run (confirm to apply): {}", plan.join("; ")),
        );
    }
    let mut done = Vec::new();
    if !pids.is_empty() {
        let mut saved = load_saved(env);
        let mut targets = Vec::new();
        for (pid, tid, start, nice) in live_threads(env) {
            let Some((io_class, io_prio)) = (env.run)("ionice", &["-p", &tid.to_string()])
                .as_deref()
                .and_then(parse_ionice)
            else {
                continue;
            };
            // Keep the first saved value: a second repair must not record
            // the already-lowered priority as the original.
            if !saved
                .iter()
                .any(|s| (s.pid, s.tid, s.start) == (pid, tid, start))
            {
                saved.push(Saved {
                    pid,
                    tid,
                    start,
                    nice,
                    io_class,
                    io_prio,
                });
            }
            targets.push((pid, tid));
        }
        if let Err(e) = save(env, &saved) {
            return (false, format!("save original priorities: {e}"));
        }
        let mut lowered = 0;
        for (pid, tid) in &targets {
            if set_nice(env, *tid, 19) && set_io(env, *tid, 3, 0) {
                lowered += 1;
            } else if thread_exists(env, *pid, *tid) {
                return (false, format!("could not deprioritize Steam thread {tid}"));
            }
        }
        done.push(format!("deprioritized {lowered} Steam thread(s)"));
    } else {
        for f in &files {
            if !steam_pids(env).is_empty() {
                done.push("Steam started; stopped before editing its config".into());
                return (false, done.join("; "));
            }
            let Some(new) = fs::read_to_string(f)
                .ok()
                .and_then(|t| disallow_gameplay_downloads(&t))
            else {
                continue;
            };
            if let Err(e) = crate::saves::fsx::atomic_write(
                f,
                new.as_bytes(),
                crate::saves::fsx::NewMode::Umask,
            ) {
                return (false, format!("write {}: {e}", f.display()));
            }
            done.push(format!(
                "turned off downloads during gameplay in {}",
                f.display()
            ));
        }
    }
    (true, done.join("; "))
}

fn save(env: &Env, saved: &[Saved]) -> std::io::Result<()> {
    if let Some(dir) = env.state_file.parent() {
        fs::create_dir_all(dir)?;
    }
    let json = serde_json::to_vec(saved).map_err(std::io::Error::other)?;
    crate::saves::fsx::atomic_write(&env.state_file, &json, crate::saves::fsx::NewMode::Private)
}

/// Put saved priorities back on threads that still exist, and reset threads
/// Steam started since the repair that still run at nice 19 / idle. Entries
/// whose thread is gone (or whose tid now names another thread) are dropped;
/// threads that could not be reset stay recorded for the next attempt.
pub(crate) fn restore(env: &Env, confirm: bool) -> (bool, String) {
    let saved = load_saved(env);
    if saved.is_empty() {
        return (true, "nothing to restore".into());
    }
    if !confirm {
        return (
            true,
            format!(
                "dry run (confirm to apply): restore priorities of {} Steam thread(s)",
                saved.len()
            ),
        );
    }
    let live = live_threads(env);
    let mut failed = Vec::new();
    let mut restored = 0;
    let apply = |pid: u32, tid: u32, s: &Saved, failed: &mut Vec<Saved>| -> bool {
        if set_nice(env, tid, s.nice) && set_io(env, tid, s.io_class, s.io_prio) {
            return true;
        }
        // A thread that exited between the read and the write is not a failure.
        if thread_exists(env, pid, tid) {
            failed.push(Saved {
                pid,
                tid,
                ..s.clone()
            });
        }
        false
    };
    for s in &saved {
        if live
            .iter()
            .any(|l| (l.0, l.1, l.2) == (s.pid, s.tid, s.start))
            && apply(s.pid, s.tid, s, &mut failed)
        {
            restored += 1;
        }
    }
    for &(pid, tid, start, nice) in &live {
        if nice != 19
            || saved
                .iter()
                .any(|s| (s.pid, s.tid, s.start) == (pid, tid, start))
        {
            continue;
        }
        // Only processes this repair lowered; their main thread's original is
        // the value a new thread would have inherited.
        let Some(main) = saved.iter().find(|s| s.pid == pid && s.tid == pid) else {
            continue;
        };
        let idle = (env.run)("ionice", &["-p", &tid.to_string()])
            .as_deref()
            .and_then(parse_ionice)
            .is_some_and(|(c, _)| c == 3);
        if idle {
            let entry = Saved {
                start,
                ..main.clone()
            };
            if apply(pid, tid, &entry, &mut failed) {
                restored += 1;
            }
        }
    }
    if let Err(e) = save(env, &failed) {
        return (false, format!("update saved priorities: {e}"));
    }
    if failed.is_empty() {
        (true, format!("restored {restored} Steam thread(s)"))
    } else {
        (
            false,
            format!(
                "restored {restored}; {} thread(s) could not be raised back (needs RLIMIT_NICE or root)",
                failed.len()
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saves::testutil::{TempDir, write};
    use std::cell::RefCell;

    fn proc_task(root: &Path, pid: u32, uid: u32, comm: &str, tids: &[(u32, i32)]) {
        proc_task_at(root, pid, uid, comm, tids, 500);
    }

    fn proc_task_at(root: &Path, pid: u32, uid: u32, comm: &str, tids: &[(u32, i32)], start: u64) {
        let p = root.join(pid.to_string());
        write(&p.join("comm"), &format!("{comm}\n"));
        write(
            &p.join("status"),
            &format!("Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        );
        for (tid, nice) in tids {
            write(
                &p.join("task").join(tid.to_string()).join("stat"),
                &format!(
                    "{tid} (steam web) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 {nice} 1 0 {start}\n"
                ),
            );
        }
    }

    struct Fake {
        calls: RefCell<Vec<String>>,
        idle: Vec<String>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                calls: RefCell::new(vec![]),
                idle: vec![],
            }
        }

        fn run(&self, bin: &str, args: &[&str]) -> Option<String> {
            let call = if bin == "env" {
                assert_eq!(&args[..2], ["-u", "POSIXLY_CORRECT"]);
                args[2..].join(" ")
            } else {
                format!("{bin} {}", args.join(" "))
            };
            self.calls.borrow_mut().push(call);
            Some(if bin == "ionice" && args.len() == 2 {
                if self.idle.iter().any(|t| t == args[1]) {
                    "idle".into()
                } else {
                    "best-effort: prio 4".into()
                }
            } else {
                String::new()
            })
        }
    }

    fn env<'a>(t: &TempDir, run: &'a dyn Fn(&str, &[&str]) -> Option<String>) -> Env<'a> {
        Env {
            proc_root: t.path().join("proc"),
            uid: 1000,
            steam_root: Some(t.path().join("Steam")),
            state_file: t.path().join("state/steam-priority.json"),
            run,
        }
    }

    #[test]
    fn stat_and_ionice_parsing() {
        assert_eq!(
            nice_of("12 (a b) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 5 1"),
            Some(5)
        );
        assert_eq!(parse_ionice("idle"), Some((3, 0)));
        assert_eq!(parse_ionice("best-effort: prio 4"), Some((2, 4)));
        assert_eq!(parse_ionice("none: prio 4"), Some((0, 4)));
        assert_eq!(parse_ionice("weird"), None);
        assert_eq!(
            start_of("12 (a b) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 5 1 0 777"),
            Some(777)
        );
    }

    #[test]
    fn only_this_users_steam_and_every_thread() {
        let t = TempDir::new();
        let root = t.path().join("proc");
        proc_task(&root, 100, 1000, "steam", &[(100, 0), (101, 0)]);
        proc_task(&root, 200, 1001, "steam", &[(200, 0)]);
        proc_task(&root, 300, 1000, "bash", &[(300, 0)]);
        let fake = Fake::new();
        let run = |b: &str, a: &[&str]| fake.run(b, a);
        let e = env(&t, &run);
        assert_eq!(steam_pids(&e), vec![100]);
        let (ok, msg) = repair(&e, false);
        assert!(
            ok && msg.starts_with("dry run") && msg.contains("2 thread"),
            "{msg}"
        );
        assert!(fake.calls.borrow().is_empty());
        let (ok, msg) = repair(&e, true);
        assert!(ok, "{msg}");
        let calls = fake.calls.borrow().clone();
        for tid in ["100", "101"] {
            assert!(
                calls.contains(&format!("renice -n 19 -p {tid}")),
                "{calls:?}"
            );
            assert!(calls.contains(&format!("ionice -c 3 -p {tid}")));
        }
        assert!(!calls.iter().any(|c| c.ends_with(" 200")));
        assert!(restore_pending(&e));
    }

    #[test]
    fn restore_puts_saved_values_back_once() {
        let t = TempDir::new();
        proc_task(&t.path().join("proc"), 100, 1000, "steam", &[(100, 3)]);
        let fake = Fake::new();
        let run = |b: &str, a: &[&str]| fake.run(b, a);
        let e = env(&t, &run);
        repair(&e, true);
        // A second repair must keep the first saved originals.
        repair(&e, true);
        fake.calls.borrow_mut().clear();
        let (ok, msg) = restore(&e, true);
        assert!(ok, "{msg}");
        let calls = fake.calls.borrow().clone();
        assert!(
            calls.contains(&"renice -n 3 -p 100".to_string()),
            "{calls:?}"
        );
        assert!(calls.contains(&"ionice -c 2 -n 4 -p 100".to_string()));
        assert!(!restore_pending(&e));
    }

    #[test]
    fn restore_keeps_threads_it_could_not_reset() {
        let t = TempDir::new();
        proc_task(&t.path().join("proc"), 100, 1000, "steam", &[(100, 0)]);
        let fake = Fake::new();
        let run = |b: &str, a: &[&str]| fake.run(b, a);
        repair(&env(&t, &run), true);
        let deny = |b: &str, a: &[&str]| (b != "env" || a[4] == "19").then(String::new);
        let (ok, msg) = restore(&env(&t, &deny), true);
        assert!(!ok && msg.contains("RLIMIT_NICE"), "{msg}");
        assert!(restore_pending(&env(&t, &deny)));
    }

    #[test]
    fn config_is_edited_only_while_steam_is_down() {
        let t = TempDir::new();
        let cfg = t.path().join("Steam/config/config.vdf");
        write(&cfg, "\t\"AllowDownloadsDuringGameplay\"\t\t\"1\"\n");
        let none = |_: &str, _: &[&str]| Some(String::new());
        let (ok, msg) = repair(&env(&t, &none), true);
        assert!(ok, "{msg}");
        assert!(fs::read_to_string(&cfg).unwrap().contains("\"0\""));
        write(&cfg, "\t\"AllowDownloadsDuringGameplay\"\t\t\"1\"\n");
        proc_task(&t.path().join("proc"), 100, 1000, "steam", &[(100, 0)]);
        let (_, msg) = repair(&env(&t, &none), false);
        assert!(msg.contains("close Steam"), "{msg}");
    }

    #[test]
    fn gameplay_download_toggle_is_flipped_in_place() {
        let vdf = "\t\t\"AllowDownloadsDuringGameplay\"\t\t\"1\"\n\t\t\"Other\"\t\t\"1\"\n";
        assert_eq!(
            disallow_gameplay_downloads(vdf).unwrap(),
            "\t\t\"AllowDownloadsDuringGameplay\"\t\t\"0\"\n\t\t\"Other\"\t\t\"1\"\n"
        );
        assert!(disallow_gameplay_downloads("\"AllowDownloadsDuringGameplay\" \"0\"\n").is_none());
    }

    #[test]
    fn restore_skips_reused_tids_and_resets_new_lowered_threads() {
        let t = TempDir::new();
        let root = t.path().join("proc");
        proc_task(&root, 100, 1000, "steam", &[(100, 2), (101, 2)]);
        let mut fake = Fake::new();
        {
            let run = |b: &str, a: &[&str]| fake.run(b, a);
            repair(&env(&t, &run), true);
        }
        // 101 exited and its tid now names a thread with another start time;
        // 102 started after the repair and inherited nice 19 / idle.
        fs::remove_dir_all(root.join("100/task/101")).unwrap();
        proc_task_at(&root, 100, 1000, "steam", &[(101, 19)], 900);
        proc_task(&root, 100, 1000, "steam", &[(102, 19)]);
        fake.idle = vec!["101".into(), "102".into()];
        fake.calls.borrow_mut().clear();
        let run = |b: &str, a: &[&str]| fake.run(b, a);
        let (ok, msg) = restore(&env(&t, &run), true);
        assert!(ok, "{msg}");
        let calls = fake.calls.borrow().clone();
        assert!(
            calls.contains(&"renice -n 2 -p 100".to_string()),
            "{calls:?}"
        );
        assert!(
            calls.contains(&"renice -n 2 -p 102".to_string()),
            "{calls:?}"
        );
        assert!(
            calls.contains(&"renice -n 2 -p 101".to_string()),
            "new thread at 19/idle: {calls:?}"
        );
        assert!(!restore_pending(&env(&t, &run)));
    }

    #[test]
    fn a_thread_gone_before_its_write_is_not_a_failure() {
        let t = TempDir::new();
        let root = t.path().join("proc");
        proc_task(&root, 100, 1000, "steam", &[(100, 0)]);
        let fake = Fake::new();
        let run = |b: &str, a: &[&str]| fake.run(b, a);
        repair(&env(&t, &run), true);
        let vanish = |b: &str, a: &[&str]| {
            if b == "env" && a[4] != "19" {
                fs::remove_dir_all(root.join("100/task/100")).ok();
                return None;
            }
            Some(String::new())
        };
        let (ok, msg) = restore(&env(&t, &vanish), true);
        assert!(ok, "{msg}");
        assert!(!restore_pending(&env(&t, &vanish)));
    }
}
