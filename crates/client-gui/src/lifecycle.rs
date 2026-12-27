//! Supervisor stress fixture. The two children per cycle are this test
//! executable, never a real daemon. No profile, network or desktop is needed.

use super::{
    parse_status, stop_client, Arc, DaemonState, Duration, FileCheck, InstanceId, Instant,
    Ordering, Profile, RunningClient, Shared,
};
use std::io::{self, Read};
use std::process::{Child, Command, Stdio};
use std::thread;

const LIMIT: Duration = Duration::from_secs(10);
const MARKER: &str = "MIRAGE_TEST_CHILD";

// Keep the helper alive until the parent closes stdin or cancels the job.
// The extra deadline also bounds its lifetime if the supervisor fails.
#[test]
#[ignore = "private subprocess fixture for the lifecycle tests"]
fn gated_child() {
    if std::env::var_os(MARKER).is_none() {
        return;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = std::io::stdin().read(&mut [0]);
        let _ = tx.send(());
    });
    eprintln!("ready-{}", std::process::id());
    let _ = rx.recv_timeout(3 * LIMIT);
}

#[cfg(windows)]
fn hidden(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    command.creation_flags(0x08000000); // CREATE_NO_WINDOW
}

fn spawn_gated_child() -> Child {
    let mut command = Command::new(std::env::current_exe().unwrap());
    #[cfg(windows)]
    hidden(&mut command);
    command
        .args([
            "--ignored",
            "--exact",
            "lifecycle::gated_child",
            "--nocapture",
        ])
        .env(MARKER, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn until(deadline: Instant, stage: &str, mut ready: impl FnMut() -> bool) {
    while !ready() {
        assert!(Instant::now() < deadline, "deadline expired at {stage}");
        thread::sleep(Duration::from_millis(1));
    }
}

struct Supervisor(Arc<Shared>);

impl Drop for Supervisor {
    fn drop(&mut self) {
        // An assertion between installing the two children and their normal
        // retirement must still cancel validation and reap the active child.
        stop_client(&self.0);
    }
}

// A cleared slot does not prove that the OS returned an exit status. Keep
// only one receipt, in memory, and never write a process ID to the report.
#[derive(Default)]
pub(super) struct Reaped(std::sync::Mutex<Option<(u32, bool)>>);

impl Reaped {
    pub(super) fn record(&self, id: u32, status: std::process::ExitStatus) {
        *self.0.lock().unwrap() = Some((id, status.success()));
    }

    fn take_unsuccessful(&self, expected: u32) -> bool {
        self.0.lock().unwrap().take() == Some((expected, false))
    }
}

#[derive(Default)]
struct Completions {
    readers: usize,
    validations: usize,
    client_reaps: usize,
    validation_reaps: usize,
}

// Return a late thread to the caller. A dropped Arc alone cannot show
// that the reader actually returned, or that it returned without a panic.
fn join_before<T>(
    handle: thread::JoinHandle<T>,
    deadline: Instant,
) -> Result<T, thread::JoinHandle<T>> {
    while !handle.is_finished() {
        if Instant::now() >= deadline {
            return Err(handle);
        }
        thread::sleep(Duration::from_millis(1));
    }
    if Instant::now() >= deadline {
        return Err(handle);
    }
    Ok(handle.join().expect("supervisor thread panicked"))
}

impl Completions {
    fn reader(&mut self, handle: thread::JoinHandle<()>, deadline: Instant) {
        join_before(handle, deadline).expect("log reader did not finish");
        self.readers += 1;
    }
}

fn exercise(shared: &Arc<Shared>, cycles: usize) -> Completions {
    let mut joins = Completions::default();
    let status = parse_status(include_str!("../../../.github/fixtures/status-v1.json")).unwrap();
    let mut previous = shared.generation.load(Ordering::Acquire);
    for _ in 0..cycles {
        let deadline = Instant::now() + LIMIT;
        shared.activity.clear();
        let profile = Profile::from_fields("Fixture", "", "", "synthetic.json").unwrap();
        let instance = InstanceId::generate().unwrap();
        let mut active = spawn_gated_child();
        let active_id = active.id();
        let ready = format!("ready-{active_id}");
        shared
            .activity
            .attach(instance, active.stdout.take(), active.stderr.take());
        *shared.child.lock().unwrap() = Some(RunningClient {
            child: active,
            instance,
            profile,
        });
        shared.set_state(DaemonState::Starting);
        let generation = shared.generation.fetch_add(1, Ordering::Release) + 1;
        // The previous launch's last queued status must not promote this one.
        assert!(shared.after_status(previous, true).is_none());
        assert!(shared.poll_child(previous).is_none());
        until(deadline, "active child", || {
            shared.activity.contains(&ready)
        });
        assert!(matches!(shared.poll_child(generation), Some((_, Some(id))) if id == instance));
        assert!(matches!(
            shared.after_status(generation, true),
            Some(DaemonState::Running)
        ));
        shared
            .support
            .lock()
            .unwrap()
            .record(generation, Some(&status), Instant::now());

        let job = Arc::new(FileCheck::default());
        *shared.file_check.lock().unwrap() = Some(Arc::clone(&job));
        let mut pending = spawn_gated_child();
        let check_errors = shared
            .activity
            .reader(instance, pending.stderr.take().unwrap());
        let pending_id = pending.id();
        let checking = format!("ready-{pending_id}");
        let worker = {
            let job = Arc::clone(&job);
            thread::spawn(move || job.wait(pending, deadline))
        };
        until(deadline, "pending check", || {
            shared.activity.contains(&checking) && job.child.lock().unwrap().is_some()
        });
        assert!(Instant::now() < deadline);
        assert!(shared.cancel_check());
        let retry = Arc::new(FileCheck::default());
        *shared.file_check.lock().unwrap() = Some(Arc::clone(&retry));
        let result = join_before(worker, deadline).expect("cancelled validation did not finish");
        assert!(result.is_err());
        assert!(job.cancelled.load(Ordering::Acquire));
        assert!(job.finished_child.take_unsuccessful(pending_id));
        joins.validation_reaps += 1;
        joins.validations += 1;
        joins.reader(check_errors, deadline);
        assert!(job.child.lock().unwrap().is_none());
        assert!(!shared.finish_check(&job));
        assert!(shared.finish_check(&retry));
        assert_eq!(shared.active_profile(), "Fixture");
        assert!(matches!(shared.poll_child(generation), Some((_, Some(id))) if id == instance));
        assert!(shared
            .support
            .lock()
            .unwrap()
            .preview(generation, Instant::now())
            .is_some());

        shared.begin_stop();
        assert!(shared.after_status(generation, true).is_none());
        let stopped = stop_client(shared);
        assert!(shared.stopped_child.take_unsuccessful(active_id));
        joins.client_reaps += 1;
        assert!(shared.child.lock().unwrap().is_none());
        assert!(shared.file_check.lock().unwrap().is_none());
        assert!(shared
            .support
            .lock()
            .unwrap()
            .preview(generation, Instant::now())
            .is_none());
        assert!(matches!(
            shared.after_status(stopped, false),
            Some(DaemonState::Stopped)
        ));
        let mut completed = 0;
        until(deadline, "client readers", || {
            completed += shared.activity.collect_finished();
            shared.activity.readers_idle()
        });
        assert_eq!(completed, 2);
        joins.readers += completed;
        assert_eq!(Arc::strong_count(shared), 1);
        assert!(
            Instant::now() < deadline,
            "supervisor cycle exceeded deadline"
        );
        previous = generation;
    }
    assert_eq!(joins.readers, 3 * cycles);
    assert_eq!(joins.validations, cycles);
    assert_eq!(joins.client_reaps, cycles);
    assert_eq!(joins.validation_reaps, cycles);
    joins
}

#[test]
fn releasing_shared_state_is_not_thread_completion() {
    let shared = Arc::new(Shared::new());
    let held = Arc::clone(&shared);
    let (release, gate) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        drop(held);
        gate.recv_timeout(LIMIT).unwrap();
    });
    until(Instant::now() + LIMIT, "release reference", || {
        Arc::strong_count(&shared) == 1
    });
    let late = join_before(handle, Instant::now()).expect_err("gate must still be closed");
    release.send(()).unwrap();
    join_before(late, Instant::now() + LIMIT).unwrap();
}

#[test]
#[should_panic(expected = "supervisor thread panicked")]
fn a_panicking_reader_does_not_count_as_joined() {
    let reader = thread::spawn(|| panic!("synthetic reader error"));
    Completions::default().reader(reader, Instant::now() + LIMIT);
}

#[test]
fn a_late_finished_thread_misses_the_deadline() {
    let handle = thread::spawn(|| {});
    until(Instant::now() + LIMIT, "finished", || handle.is_finished());
    let late = join_before(handle, Instant::now()).unwrap_err();
    late.join().unwrap();
}

#[test]
fn reap_requires_the_matching_unsuccessful_exit_once() {
    let observed = Reaped::default();
    assert!(!observed.take_unsuccessful(1));
    observed.record(1, std::process::ExitStatus::default());
    assert!(!observed.take_unsuccessful(1));
    *observed.0.lock().unwrap() = Some((2, false));
    assert!(!observed.take_unsuccessful(1));
    assert!(!observed.take_unsuccessful(2));
    *observed.0.lock().unwrap() = Some((1, false));
    assert!(observed.take_unsuccessful(1));
    assert!(!observed.take_unsuccessful(1));
}

#[test]
fn cancellation_preserves_a_live_child_across_restarts() {
    let supervisor = Supervisor(Arc::new(Shared::new()));
    exercise(&supervisor.0, 2);
}

struct Delayed(std::sync::mpsc::Receiver<()>);

impl Read for Delayed {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self.0.recv_timeout(LIMIT) {
            Ok(()) => b"late line\n".as_slice().read(out),
            Err(_) => Err(io::Error::other("late pipe error")),
        }
    }
}

#[test]
fn only_a_current_reader_may_report_a_pipe_failure() {
    for stopped in [false, true] {
        let shared = Arc::new(Shared::new());
        let instance = InstanceId::generate().unwrap();
        let (send, recv) = std::sync::mpsc::channel();
        shared
            .activity
            .attach(instance, None::<io::Empty>, Some(Delayed(recv)));
        if stopped {
            shared.begin_stop();
        }
        drop(send);
        until(Instant::now() + LIMIT, "broken reader", || {
            shared.activity.collect_finished() == 1
        });
        let text = shared.activity.text(true);
        if stopped {
            assert!(text.is_empty());
        } else {
            assert_eq!(text, "WARN Could not read more output from the client.");
        }
    }
}

#[test]
fn a_retired_reader_cannot_append_a_line_or_warning_after_replacement() {
    use std::sync::mpsc;

    let shared = Arc::new(Shared::new());
    let old = InstanceId::generate().unwrap();
    let new = InstanceId::generate().unwrap();
    let (send, recv) = mpsc::channel();
    let deadline = Instant::now() + LIMIT;
    shared.activity.push("previous entry".into());
    shared
        .activity
        .attach(old, Some(Delayed(recv)), None::<io::Empty>);
    shared.begin_stop();
    stop_client(&shared);
    assert_eq!(shared.activity.collect_finished(), 0);
    shared
        .activity
        .attach(new, Some(b"current entry\n".as_slice()), None::<io::Empty>);
    until(deadline, "current reader", || {
        shared.activity.collect_finished() == 1
    });
    send.send(()).unwrap();
    drop(send);
    until(deadline, "retired reader", || {
        shared.activity.collect_finished() == 1
    });
    assert!(shared.activity.readers_idle());
    assert_eq!(shared.activity.text(false), "current entry\nprevious entry");
}

#[cfg(windows)]
enum Control {
    Threads,
    Helpers,
}

// Keep both helpers alive together. Unwind also covers failure to spawn
// the second helper, a failed readiness check or a missed deadline.
#[cfg(windows)]
fn wait_for_helpers(deadline: Instant) -> usize {
    struct Pending(Vec<Child>);
    impl Drop for Pending {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let mut pending = Pending(Vec::with_capacity(2));
    for _ in 0..2 {
        pending.0.push(spawn_gated_child());
    }
    let mut waits = 0;
    while let Some(child) = pending.0.last_mut() {
        drop(child.stdin.take()); // EOF releases the gate without cancellation.
        until(deadline, "helper exit", || {
            let Some(status) = child.try_wait().unwrap() else {
                return false;
            };
            assert!(status.success(), "helper failed");
            true
        });
        // A stale --exact filter can also exit successfully. Read the short
        // marker only after exit, without a parent log reader thread.
        let expected = format!("ready-{}", child.id());
        let mut marker = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .take(64)
            .read_to_string(&mut marker)
            .unwrap();
        assert!(marker.trim_end() == expected, "helper readiness mismatch");
        pending.0.pop();
        waits += 1;
    }
    waits
}

#[cfg(windows)]
fn control_cycles(control: Control, cycles: usize) -> (usize, usize) {
    let (mut joins, mut waits) = (0, 0);
    for _ in 0..cycles {
        let deadline = Instant::now() + LIMIT;
        match control {
            Control::Threads => {
                for handle in [(); 4].map(|()| thread::spawn(|| {})) {
                    join_before(handle, deadline).expect("control thread did not finish");
                    joins += 1;
                }
            }
            Control::Helpers => waits += wait_for_helpers(deadline),
        }
        assert!(Instant::now() < deadline, "control cycle exceeded deadline");
    }
    (joins, waits)
}

#[cfg(windows)]
#[test]
fn controls_count_only_their_own_work() {
    assert_eq!(control_cycles(Control::Threads, 2), (8, 0));
    assert_eq!(control_cycles(Control::Helpers, 2), (0, 4));
}

// The observer holds every test process open on identical pipes.
// A fixed reader thread is present in both endpoint windows, including
// during the idle arm. A closed pipe or missed deadline aborts the worker.
#[cfg(windows)]
#[test]
#[ignore = "private worker for tools/observe_supervisors.ps1"]
fn observed_supervisor() {
    use std::io::BufRead;
    use std::sync::mpsc;
    if std::env::var("MIRAGE_PAIRED_TEST").as_deref() != Ok("1") {
        return;
    }
    let supervisor = Supervisor(Arc::new(Shared::new()));
    exercise(&supervisor.0, 1);
    let (tx, rx) = mpsc::sync_channel(1);
    let reader = thread::spawn(move || {
        let input = std::io::stdin();
        let mut lines = input.lock().take(64).lines();
        for _ in 0..2 {
            tx.send(lines.next().unwrap().unwrap()).unwrap();
        }
    });
    let receive = || rx.recv_timeout(Duration::from_secs(300)).unwrap();
    eprintln!("primed");
    let report_reaps = || std::env::var("MIRAGE_REPORT_REAPS").as_deref() == Ok("1");
    let (cycles, control) = match receive().as_str() {
        "idle" => (0, None),
        "restart" => (1_000, None),
        "threads" if report_reaps() => (1_000, Some(Control::Threads)),
        "helpers" if report_reaps() => (1_000, Some(Control::Helpers)),
        _ => panic!("unexpected measurement command"),
    };
    let started = Instant::now();
    let (joins, counts) = match control {
        Some(mode) => (Completions::default(), Some(control_cycles(mode, cycles))),
        None => (exercise(&supervisor.0, cycles), None),
    };
    let elapsed = started.elapsed().as_millis();
    assert!(supervisor.0.child.lock().unwrap().is_none());
    assert!(supervisor.0.file_check.lock().unwrap().is_none());
    assert_eq!(Arc::strong_count(&supervisor.0), 1);
    if let Some((thread_joins, helper_waits)) = counts {
        eprintln!("controlled {cycles} {elapsed} {thread_joins} {helper_waits}");
    } else if report_reaps() {
        eprintln!(
            "finished {cycles} {elapsed} {} {} {} {}",
            joins.readers, joins.validations, joins.client_reaps, joins.validation_reaps
        );
    } else if std::env::var("MIRAGE_REPORT_JOINS").as_deref() == Ok("1") {
        eprintln!(
            "finished {cycles} {elapsed} {} {}",
            joins.readers, joins.validations
        );
    } else {
        eprintln!("finished {cycles} {elapsed}");
    }
    assert_eq!(receive(), "stop");
    reader.join().unwrap();
}

// Observe the test process only. Both Windows samples include the same
// observer resources. Neither sample runs while a fixture owns a child.
#[cfg(windows)]
fn resources() -> (usize, usize) {
    let shell = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let mut cmd = Command::new(shell);
    hidden(&mut cmd);
    let mut observer = cmd
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!(
            "foreach ($delay in 0,1,2,3,4) {{ Start-Sleep -Seconds $delay; $p = Get-Process -Id {} -ErrorAction Stop; $p.HandleCount; $p.Threads.Count }}",
            std::process::id()
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + 3 * LIMIT;
    loop {
        match observer.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = observer.kill();
                let _ = observer.wait();
                panic!("could not sample supervisor resources");
            }
        }
    }
    let output = observer.wait_with_output().unwrap();
    assert!(output.status.success());
    let report = String::from_utf8(output.stdout).unwrap();
    let mut values = report.split_ascii_whitespace().map(|s| s.parse().unwrap());
    // OS helper threads can be retired after all test-owned readers have
    // exited. Use identical quiet periods before and after the workload,
    // keep all samples visible and compare the fixed ten-second endpoints.
    let mut counts = (0, 0);
    for second in [0, 1, 3, 6, 10] {
        counts = (values.next().unwrap(), values.next().unwrap());
        println!(
            "quiet_seconds={second} handles={} threads={}",
            counts.0, counts.1
        );
    }
    assert!(values.next().is_none());
    counts
}

#[cfg(target_os = "linux")]
fn resources() -> (usize, usize) {
    let count = |path| std::fs::read_dir(path).unwrap().count();
    let sample = || (count("/proc/self/fd"), count("/proc/self/task"));
    // The log readers have joined. Wait for OS counts to settle before
    // comparing the samples.
    let mut previous = sample();
    until(Instant::now() + LIMIT, "stable /proc counts", || {
        thread::sleep(Duration::from_millis(10));
        let current = sample();
        std::mem::replace(&mut previous, current) == current
    });
    previous
}

#[cfg(any(windows, target_os = "linux"))]
fn primed_supervisor() -> (Supervisor, (usize, usize)) {
    let supervisor = Supervisor(Arc::new(Shared::new()));
    // Prime process and thread setup before taking the baseline.
    exercise(&supervisor.0, 1);
    // Keep the zero-work Windows samples. Some per-process resources
    // change even while there are no fixture children or reader threads.
    #[cfg(windows)]
    for control in 1..=6 {
        println!("control={control} cycles=0");
        resources();
    }
    println!("baseline cycles=0");
    (supervisor, resources())
}

// Match the four measurement windows without starting a measured child.
// A 53 ms cycle approximates both recorded preview 8 runs (52.5 and 53.3 s).
// Keep the same observer, warm-up and endpoint rule as the restart test.
#[cfg(windows)]
#[test]
#[ignore = "run alone with --ignored --exact --nocapture --test-threads=1"]
fn idle_supervisor_control() {
    let (supervisor, before) = primed_supervisor();
    for (index, count) in [10, 90, 400, 500].into_iter().enumerate() {
        let pause_ms = 53 * count;
        thread::sleep(Duration::from_millis(pause_ms));
        println!("idle_window={} pause_ms={pause_ms}", index + 1);
        if index < 3 {
            resources();
        }
    }
    let after = resources();
    assert!(supervisor.0.child.lock().unwrap().is_none());
    assert!(supervisor.0.file_check.lock().unwrap().is_none());
    assert_eq!(Arc::strong_count(&supervisor.0), 1);
    println!(
        "cycles=0 children=0 warmup_cycles=1 pause_ms=53000 handles_or_fds={}->{} threads={}->{}",
        before.0, after.0, before.1, after.1,
    );
    assert_eq!(before, after, "idle resource counts changed");
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
#[ignore = "run alone with --ignored --exact --nocapture --test-threads=1"]
fn thousand_child_cycles() {
    let (supervisor, before) = primed_supervisor();
    let mut elapsed = Duration::ZERO;
    let mut cycles = 0;
    for count in [10, 90, 400, 500] {
        let start = Instant::now();
        exercise(&supervisor.0, count);
        elapsed += start.elapsed();
        cycles += count;
        println!("measured_cycles={cycles}");
        if cycles < 1_000 {
            resources();
        }
    }
    let after = resources();
    println!(
        "cycles=1000 children=2000 warmup_cycles=1 elapsed_ms={} handles_or_fds={}->{} threads={}->{} pending_checks=0 owned_children=0 outstanding_readers=0",
        elapsed.as_millis(), before.0, after.0, before.1, after.1,
    );
    assert_eq!(before, after, "supervisor resource counts changed");
}
