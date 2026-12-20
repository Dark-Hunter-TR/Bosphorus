//! CLI coverage for the launcher plain modes and WaitPolicy pauses.

use std::io::{Read, Write};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn base_cmd() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bosphorus"));
    cmd.env_remove("BOSPHORUS_LANG")
        .env_remove("BOSPHORUS_PLAIN")
        .env_remove("BOSPHORUS_ASCII")
        .env_remove("TERM");
    cmd
}

fn run_with_input(args: &[&str], envs: &[(&str, &str)], input: &str) -> Output {
    let mut cmd = base_cmd();
    cmd.args(args)
        .envs(envs.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn bosphorus");
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(input.as_bytes()).expect("write menu input");
    }
    child.wait_with_output().expect("wait for bosphorus")
}

fn stdout_text(out: &Output) -> String {
    String::from_utf8(out.stdout.clone())
        .expect("utf-8 stdout")
        .replace("\r\n", "\n")
}

fn run_with_input_timeout(
    args: &[&str],
    envs: &[(&str, &str)],
    input: &str,
    timeout: Duration,
) -> Output {
    let mut cmd = base_cmd();
    cmd.args(args)
        .envs(envs.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn bosphorus");
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(input.as_bytes()).expect("write menu input");
    }
    let status = match wait_with_timeout(&mut child, timeout) {
        Some(status) => status,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("bosphorus {args:?} did not exit after stdin closed");
        }
    };
    let mut stdout = Vec::new();
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_end(&mut stdout).expect("read child stdout");
    }
    let mut stderr = Vec::new();
    if let Some(mut pipe) = child.stderr.take() {
        pipe.read_to_end(&mut stderr).expect("read child stderr");
    }
    Output {
        status,
        stdout,
        stderr,
    }
}

#[test]
fn launcher_plain_empty_input_reprompts_then_closed_stdin_quits() {
    let out = run_with_input_timeout(
        &["--plain", "--lang", "en"],
        &[],
        "\n",
        Duration::from_secs(10),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = stdout_text(&out);
    assert_eq!(
        text.matches("BOSPHORUS v").count(),
        2,
        "empty input must re-prompt before closed stdin quits:\n{text}"
    );
    assert_eq!(text.matches("\n  > ").count(), 2, "{text}");
}

#[test]
fn launcher_plain_invalid_and_out_of_range_input_reprompt() {
    let out = run_with_input_timeout(
        &["--plain", "--lang", "en"],
        &[],
        "nope\n0\n999\nq\n",
        Duration::from_secs(10),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = stdout_text(&out);
    assert_eq!(
        text.matches("BOSPHORUS v").count(),
        4,
        "three invalid choices re-prompt, then q quits:\n{text}"
    );
    assert!(!text.contains('\x1b'), "{text:?}");
}

#[test]
fn launcher_plain_flag_is_fully_localized_in_english() {
    let out = run_with_input(&["--plain", "--lang", "en"], &[], "q\n");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = stdout_text(&out);
    assert!(text.contains("BOSPHORUS v"), "{text}");
    assert!(text.contains("1) Run once (this session only)"), "{text}");
    assert!(text.contains("Language: EN"), "{text}");
    assert!(text.contains("Quit"), "{text}");
    assert!(
        text.contains("Standard user") || text.contains("Administrator"),
        "{text}"
    );
    assert!(
        !text.contains('\x1b'),
        "plain menu must not emit escapes: {text:?}"
    );
}

#[test]
fn launcher_plain_flag_is_fully_localized_in_turkish() {
    let out = run_with_input(&["--plain", "--lang", "tr"], &[], "q\n");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = stdout_text(&out);
    assert!(text.contains("BOSPHORUS v"), "{text}");
    assert!(text.contains("Dil: TR"), "{text}");
    assert!(text.contains("Çık"), "{text}");
    assert!(
        text.contains("Standart kullanıcı") || text.contains("Yönetici"),
        "{text}"
    );
    assert!(!text.contains("Standard user"), "{text}");
    assert!(!text.contains("Administrator"), "{text}");
    assert!(
        !text.contains('\x1b'),
        "plain menu must not emit escapes: {text:?}"
    );
}

#[test]
fn launcher_plain_env_selects_localized_menu() {
    let out = run_with_input(
        &[],
        &[("BOSPHORUS_PLAIN", "1"), ("BOSPHORUS_LANG", "tr")],
        "q\n",
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = stdout_text(&out);
    assert!(text.contains("Dil: TR"), "{text}");
    assert!(text.contains("Çık"), "{text}");
    assert!(
        !text.contains("Usage:") && !text.contains("USAGE:"),
        "{text}"
    );
}

#[test]
fn launcher_dumb_term_selects_localized_menu() {
    let out = run_with_input(&[], &[("TERM", "dumb"), ("BOSPHORUS_LANG", "en")], "q\n");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = stdout_text(&out);
    assert!(text.contains("Language: EN"), "{text}");
    assert!(text.contains("Quit"), "{text}");
    assert!(!text.contains("USAGE:"), "{text}");
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let start = Instant::now();
    loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => return Some(status),
            None if start.elapsed() >= timeout => return None,
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn run_tui_plain_without_waiting(profile_dir: &std::path::Path, out_path: &std::path::Path) {
    let file = std::fs::File::create(out_path).expect("create redirected stdout");
    let mut cmd = base_cmd();
    cmd.args([
        "tui",
        "--plain",
        "--lang",
        "en",
        "--profile-dir",
        profile_dir.to_str().expect("utf-8 temp path"),
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::from(file))
    .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn().expect("spawn bosphorus tui --plain");
    let _stdin = child.stdin.take().expect("piped stdin");
    let status = wait_with_timeout(&mut child, Duration::from_secs(15));
    if status.is_none() {
        let _ = child.kill();
        panic!("redirected tui --plain waited for Enter instead of exiting");
    }
    assert!(status.unwrap().success());
    drop(_stdin);
    let text = std::fs::read_to_string(out_path).expect("read redirected stdout");
    assert!(!text.contains("Press Enter"), "{text}");
}

fn run_tui_plain_with_pipe(profile_dir: &std::path::Path) {
    let mut cmd = base_cmd();
    cmd.args([
        "tui",
        "--plain",
        "--lang",
        "en",
        "--profile-dir",
        profile_dir.to_str().expect("utf-8 temp path"),
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn().expect("spawn bosphorus tui --plain");
    let _stdin = child.stdin.take().expect("piped stdin");
    let status = wait_with_timeout(&mut child, Duration::from_secs(15));
    if status.is_none() {
        let _ = child.kill();
        panic!("piped tui --plain waited for Enter instead of exiting");
    }
    assert!(status.unwrap().success());
    drop(_stdin);
    let mut text = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        stdout.read_to_string(&mut text).expect("read child stdout");
    }
    assert!(!text.contains("Press Enter"), "{text}");
}

#[test]
fn tui_plain_with_redirected_or_piped_stdout_never_reads_stdin() {
    let root = std::env::temp_dir().join(format!("bosphorus-wait-policy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let profiles = root.join("profiles");
    std::fs::create_dir_all(&profiles).expect("create temp profile dir");
    run_tui_plain_without_waiting(&profiles, &root.join("stdout.txt"));
    run_tui_plain_with_pipe(&profiles);
    let _ = std::fs::remove_dir_all(&root);
}
