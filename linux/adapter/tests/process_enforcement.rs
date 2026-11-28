//! Real Linux test: only two copies of a disposable executable are observed and
//! signalled. No installed user application or session component is touched.
use offgrid_linux::{observe, terminate, Application};
use std::{
    fs,
    path::PathBuf,
    process::{Child, Command},
    time::{SystemTime, UNIX_EPOCH},
};

struct Probe {
    directory: PathBuf,
    children: Vec<Child>,
}
impl Drop for Probe {
    fn drop(&mut self) {
        for child in &mut self.children {
            if child.try_wait().ok().flatten().is_none() {
                // This PID cannot be reused before wait reaps our own child.
                unsafe {
                    libc::kill(child.id() as i32, libc::SIGTERM);
                }
                let _ = child.wait();
            }
        }
        let _ = fs::remove_dir_all(&self.directory);
    }
}
#[test]
fn real_current_user_processes_are_grouped_and_pinned_before_sigterm() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "quota-process-probe-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    let executable = directory.join("quota-process-probe");
    fs::copy("/bin/sleep", &executable).unwrap();
    let mut probe = Probe {
        directory,
        children: vec![],
    };
    for _ in 0..2 {
        probe
            .children
            .push(Command::new(&executable).arg("30").spawn().unwrap());
    }
    let app = Application {
        id: "app:quota-process-probe.desktop".into(),
        name: "Disposable QA process".into(),
        executable: fs::canonicalize(&executable)
            .unwrap()
            .to_string_lossy()
            .into_owned(),
        supported: true,
        reason: None,
    };
    let mut running = vec![];
    for _ in 0..100 {
        running = observe(std::slice::from_ref(&app)).unwrap();
        if running.iter().map(|a| a.processes.len()).sum::<usize>() == 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(running.len(), 1);
    assert_eq!(
        running[0].processes.len(),
        2,
        "Multiple processes must be grouped into one application"
    );
    let original = running[0].processes[0].clone();
    let mut stale = original.clone();
    stale.start_time += 1;
    assert!(
        terminate(&stale).is_err(),
        "A stale or reused PID identity must never receive a signal"
    );
    assert!(probe
        .children
        .iter_mut()
        .all(|child| child.try_wait().unwrap().is_none()));
    for identity in &running[0].processes {
        terminate(identity).unwrap();
    }
    for child in &mut probe.children {
        assert!(!child.wait().unwrap().success());
    }
}
