//! Bosphorus CLI.
//!
//!   --selftest                       WinDivert verification harness (V1-V4)
//!   --passthru [--secs N]            raw capture/log/reinject demo
//!   --check-filters                  build + syntax-check the filter strings
//!   --engine [--secs N] [--strategy S] [--enable-overlap] [--quic P] [--profile-dir DIR] [--isp NAME]   run the core engine
//!
//! `--enable-overlap` opts auto-discovery into the `OverlapDisorder` candidates
//! (OFF by default — overlap can break a handshake on a first-received-wins
//! server). `--strategy overlap:<seqovl>/<anchor>` works regardless.
//!
//! `--quic off|blocked|all` decides what happens to HTTP/3; `blocked` (the
//! default) refuses it only towards destinations a censor was caught
//! interfering with, so those sites fall back to TCP where a strategy exists.
//!
//! `--strategy` grammar:
//!   list | grid:<i> | overlap:<seqovl>/<anchor> | <frag>[/<desync>]
//!     <frag>   = <anchor>[,<anchor>...] | none   (a list => multi-part split)
//!     <anchor> = <u16> | sni | sni-mid | tls
//!     <desync> = wrongseq (default) | wrongsum | ttl:<u8> | none

mod dashboard;
mod divert_backend;
mod doh;
mod engine_cmd;
mod eventlog;
mod i18n;
mod launcher;
mod logging;
mod mem_bench;
mod netkey;
mod netwatch;
mod observe;
mod passthru;
mod result_channel;
mod runtime_ui;
mod selftest;
mod selftest_m7;
mod service;
mod tui_cmd;

use std::io::IsTerminal;

use engine_cmd::StrategyArg;

/// This crate's own version — each crate in the workspace carries its own, so
/// this is the number a release is named after and the one a user sees.
/// Printed by `--version`/`-V` and echoed at the top of `usage()` so a bug
/// report always carries it.
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The engine's version, which moves independently of this binary's. Reported
/// alongside it so a bug report distinguishes a CLI-only build from one that
/// carries new discovery behaviour.
pub(crate) const CORE_VERSION: &str = bosphorus_core::VERSION;

/// Bundled WinDivert version, matched against the shipped asset tree by a test
/// in `main.rs` so the About screen cannot drift from the packaged binaries.
pub(crate) const WINDIVERT_VERSION: &str = "2.2.2";

pub(crate) fn usage() {
    eprintln!("bosphorus {VERSION}\n");
    eprintln!("USAGE:");
    eprintln!("    bosphorus [--plain]              interactive launcher (plain numbered menu with --plain)");
    eprintln!("    bosphorus --selftest");
    eprintln!("    bosphorus --selftest-m7          overlap/disorder feasibility (V-A/V-B/V-C)");
    eprintln!("    bosphorus --passthru [--secs N]");
    eprintln!("    bosphorus --check-filters");
    eprintln!("    bosphorus --engine [--secs N] [--strategy S] [--enable-overlap] [--quic P] [--dns auto|off] [--isp-lookup auto|off] [--profile-dir DIR] [--isp NAME]");
    eprintln!("    bosphorus tui [--ascii] [--plain] [--mask-public-ip] [--profile-dir DIR]");
    #[cfg(debug_assertions)]
    eprintln!("    bosphorus --engine ... [--test-fail-inheritance HOST]   (debug builds only)");
    eprintln!("    bosphorus --discovery-demo       no-elevation proof of the discovery loop");
    eprintln!("    bosphorus --mem-bench [N]        no-elevation RAM footprint probe (N synthetic targets)");
    eprintln!("    bosphorus --observe [--secs N]   analysis: log ALL TCP+UDP (no mutation)");
    eprintln!();
    eprintln!("  --strategy list           print the default discovery grid");
    eprintln!("  --strategy grid:<i>       run grid entry i");
    eprintln!(
        "  --strategy <frag>[/<d>]   frag = <anchor>[,<anchor>...]|none  (list = multi-part)"
    );
    eprintln!("                            anchor = <u16>|sni|sni-mid|tls");
    eprintln!(
        "                            d    = wrongseq|wrongsum|ttl:<u8>|none  (default wrongseq)"
    );
    eprintln!("  --strategy overlap:<sq>/<anchor>   forced OverlapDisorder (disorder + seqovl)");
    eprintln!("  --enable-overlap         opt auto-discovery into OverlapDisorder (default OFF)");
    eprintln!(
        "  --quic off|blocked|all   HTTP/3 handling (default: blocked). blocked refuses QUIC"
    );
    eprintln!(
        "                           only towards destinations caught being censored, so those"
    );
    eprintln!(
        "                           sites fall back to TCP where a strategy exists; all refuses"
    );
    eprintln!("                           every QUIC connection; off leaves HTTP/3 alone");
    eprintln!("  --dns auto|off           DNS poisoning guard (default: auto). Compares UDP/53");
    eprintln!("                           A/AAAA answers with trusted DoH sources and rewrites");
    eprintln!("                           poisoned/sinkhole responses; off leaves DNS alone");
    eprintln!("  --isp-lookup auto|off    ISP display-label lookup over encrypted DNS");
    eprintln!("                           (default: auto; off shows the network fallback label;");
    eprintln!("                           settings.json isp_lookup also controls this)");
    eprintln!("  --profile-dir DIR        read/write discovery profiles here instead of");
    eprintln!("                           %LOCALAPPDATA%\\Bosphorus\\profiles (e.g. the service's");
    eprintln!("                           %ProgramData%\\Bosphorus\\profiles store)");
    eprintln!("  --isp NAME               opt into the cross-network ISP seed pool: seed a fresh");
    eprintln!(
        "                           network's sweep from what other networks you tagged NAME"
    );
    eprintln!(
        "                           settled on (discovery mode only; derived, safe to delete)"
    );
    eprintln!("  --lang en|tr             message language (default: English, or Turkish if the");
    eprintln!(
        "                           Windows UI language is Turkish; BOSPHORUS_LANG also works)"
    );
    eprintln!("  --version, -V            print the version and exit");
}

fn value_after<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

/// Resolve `--quic off|blocked|all`, defaulting to the selective policy. A
/// misspelling is an error rather than a silent fallback: quietly running a
/// different QUIC policy than asked for is exactly the kind of surprise that
/// looks like the engine misbehaving.
fn parse_quic(args: &[String]) -> anyhow::Result<bosphorus_core::config::QuicPolicy> {
    match value_after(args, "--quic") {
        Some(v) => v.parse().map_err(|e| anyhow::anyhow!("{e}")),
        None => Ok(bosphorus_core::config::QuicPolicy::default()),
    }
}

fn parse_isp_lookup(args: &[String]) -> anyhow::Result<Option<bool>> {
    let Some(v) = value_after(args, "--isp-lookup") else {
        return Ok(None);
    };
    bosphorus_ui::paths::parse_isp_lookup_arg(v)
        .map(Some)
        .ok_or_else(|| anyhow::anyhow!("unknown --isp-lookup value {v:?} (expected auto or off)"))
}

fn parse_dns(args: &[String]) -> anyhow::Result<Option<bosphorus_core::config::DnsPolicy>> {
    let Some(v) = value_after(args, "--dns") else {
        return Ok(None);
    };
    let policy = match v.trim().to_ascii_lowercase().as_str() {
        "auto" | "on" => bosphorus_core::config::DnsPolicy::Auto,
        "off" | "none" => bosphorus_core::config::DnsPolicy::Off,
        other => anyhow::bail!("unknown --dns value {other:?} (expected auto or off)"),
    };
    Ok(Some(policy))
}

/// Resolve the UI language: `--lang` > `BOSPHORUS_LANG` > Windows UI language
/// (Turkish -> Tr) > English.
fn resolve_lang(args: &[String]) -> i18n::Lang {
    if let Some(l) = value_after(args, "--lang").and_then(i18n::parse) {
        return l;
    }
    if let Some(l) = std::env::var("BOSPHORUS_LANG")
        .ok()
        .as_deref()
        .and_then(i18n::parse)
    {
        return l;
    }
    if windows_ui_is_turkish() {
        return i18n::Lang::Tr;
    }
    i18n::Lang::En
}

/// Resolve `--secs N`. Absent means unbounded/defaulted by the caller; a present
/// but missing or non-integer value is a CLI error so we never silently run
/// forever when the user asked for a time limit.
fn parse_secs(args: &[String]) -> anyhow::Result<Option<u64>> {
    let Some(i) = args.iter().position(|a| a == "--secs") else {
        return Ok(None);
    };
    let Some(s) = args.get(i + 1) else {
        anyhow::bail!("--secs requires a value (number of seconds)");
    };
    let n: u64 = s.parse().map_err(|_| {
        anyhow::anyhow!(
            "invalid value for --secs: '{s}' (expected a non-negative integer number of seconds)"
        )
    })?;
    Ok(Some(n))
}

/// `PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_TURKISH`.
fn windows_ui_is_turkish() -> bool {
    use windows::Win32::Globalization::GetUserDefaultUILanguage;
    const LANG_TURKISH: u16 = 0x1F;
    // SAFETY: no arguments, no out-params; returns a plain LANGID.
    let langid = unsafe { GetUserDefaultUILanguage() };
    (langid & 0x3FF) == LANG_TURKISH
}

/// Report `result`, then exit — holding the window open first if this process
/// owns its console alone.
///
/// `--engine` and `--selftest` are the two commands the launcher's `elevate()`
/// spawns as a *visible* new window (`ShellExecuteW "runas"`, not hidden). A
/// plain `return`ed `Err` there used to fall through to `main`'s default
/// `Result` reporting and exit immediately — on a driver-load failure (HVCI,
/// Smart App Control, no Administrator) the freshly opened window closed
/// before anyone could read why. Only called where the console is known to be
/// either a normal shell (this is a no-op past the `is_double_click` check —
/// exact same exit code, no pause) or one of those two visible re-spawns.
fn finish(result: anyhow::Result<()>) -> ! {
    let code = match &result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("Error: {e}");
            1
        }
    };
    let wait = bosphorus_ui::wait_policy::WaitPolicy::new(
        std::io::stdout().is_terminal(),
        std::io::stdin().is_terminal(),
        launcher::is_double_click(),
    );
    bosphorus_ui::wait_policy::wait_for_enter(wait, i18n::t(i18n::Msg::TuiPressKey));
    std::process::exit(code);
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("bosphorus {VERSION} (core {CORE_VERSION})");
        return Ok(());
    }
    i18n::set(resolve_lang(&args));
    let secs = parse_secs(&args)?;
    let enable_overlap = args.iter().any(|a| a == "--enable-overlap");
    let profile_dir = value_after(&args, "--profile-dir").map(std::path::PathBuf::from);
    let isp = value_after(&args, "--isp").map(str::to_owned);
    let quic = parse_quic(&args)?;
    let dns = parse_dns(&args)?;
    let isp_lookup = parse_isp_lookup(&args)?;
    #[cfg(debug_assertions)]
    let force_inheritance_failure = if args.iter().any(|a| a == "--test-fail-inheritance") {
        let host = value_after(&args, "--test-fail-inheritance").ok_or_else(|| {
            anyhow::anyhow!("--test-fail-inheritance requires a host name (debug builds only)")
        })?;
        Some(host.to_ascii_lowercase())
    } else {
        None
    };
    #[cfg(not(debug_assertions))]
    if args.iter().any(|a| a == "--test-fail-inheritance") {
        anyhow::bail!("--test-fail-inheritance is only available in debug/test builds");
    }

    match args.first().map(String::as_str) {
        Some("service") => service::dispatch(&args),
        Some("tui") => finish(tui_cmd::run(&args)),
        Some("--selftest") => finish(selftest::run_all()),
        Some("--selftest-m7") => selftest_m7::run(),
        Some("--passthru") => passthru::run(secs),
        Some("--check-filters") => engine_cmd::check_filters(&args),
        Some("--discovery-demo") => engine_cmd::discovery_demo(args.iter().any(|a| a == "--fresh")),
        Some("--mem-bench") => {
            let n = value_after(&args, "--mem-bench")
                .and_then(|s| s.parse().ok())
                .unwrap_or(2000);
            mem_bench::run(n)
        }
        Some("--observe") => observe::run(secs.unwrap_or(60)),
        Some("--engine") => {
            let opts = |strategy| engine_cmd::EngineOpts {
                secs,
                strategy,
                enable_overlap,
                profile_dir: profile_dir.clone(),
                isp: isp.clone(),
                quic,
                dns,
                isp_lookup,
                #[cfg(debug_assertions)]
                force_inheritance_failure: force_inheritance_failure.clone(),
            };
            match value_after(&args, "--strategy") {
                None => finish(engine_cmd::run_engine(opts(None))),
                Some(spec) => match engine_cmd::parse_strategy(spec, enable_overlap)? {
                    StrategyArg::List => {
                        engine_cmd::list_grid(enable_overlap);
                        Ok(())
                    }
                    StrategyArg::One(s) => finish(engine_cmd::run_engine(opts(Some(s)))),
                },
            }
        }
        None => launcher::run(&args),
        Some("--plain") => launcher::run(&args),
        _ => {
            usage();
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_secs;

    fn args(rest: &[&str]) -> Vec<String> {
        rest.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn secs_absent_is_none() {
        assert_eq!(parse_secs(&args(&["--engine"])).unwrap(), None);
    }

    #[test]
    fn secs_valid_parses() {
        assert_eq!(
            parse_secs(&args(&["--engine", "--secs", "10"])).unwrap(),
            Some(10)
        );
    }

    #[test]
    fn secs_invalid_value_is_error() {
        let err = parse_secs(&args(&["--engine", "--secs", "abc"])).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("--secs"), "{msg}");
        assert!(msg.contains("abc"), "{msg}");
    }

    #[test]
    fn secs_missing_value_is_error() {
        let err = parse_secs(&args(&["--engine", "--secs"])).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("--secs"), "{msg}");
    }

    #[test]
    fn windivert_version_matches_the_bundled_asset_files() {
        let assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("assets");
        let bundle = assets.join(format!("WinDivert-{}-A", crate::WINDIVERT_VERSION));
        let version_file = std::fs::read_to_string(bundle.join("VERSION"))
            .expect("bundled WinDivert VERSION file");
        assert_eq!(version_file.trim(), crate::WINDIVERT_VERSION);
        assert!(
            assets
                .join(format!("WinDivert-{}-A.zip", crate::WINDIVERT_VERSION))
                .is_file(),
            "bundled WinDivert zip must match WINDIVERT_VERSION"
        );
        assert!(bundle.join("x64").join("WinDivert.dll").is_file());
        assert!(bundle.join("x64").join("WinDivert64.sys").is_file());
    }

    #[test]
    fn isp_lookup_flag_parses_off_and_auto() {
        assert_eq!(
            super::parse_isp_lookup(&args(&["--engine", "--isp-lookup", "off"])).unwrap(),
            Some(false)
        );
        assert_eq!(
            super::parse_isp_lookup(&args(&["--engine", "--isp-lookup", "auto"])).unwrap(),
            Some(true)
        );
        assert!(super::parse_isp_lookup(&args(&["--engine", "--isp-lookup", "maybe"])).is_err());
        assert_eq!(super::parse_isp_lookup(&args(&["--engine"])).unwrap(), None);
    }
}
