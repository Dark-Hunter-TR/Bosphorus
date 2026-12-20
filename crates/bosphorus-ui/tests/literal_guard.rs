//! Guard: migrated terminal surfaces must source user-facing text from the
//! shared catalog instead of embedding literals in the renderer.
//!
//! Add each migrated surface source file to `MIGRATED_SURFACES`. The explicit
//! allowlist is only for technical constants (key names, protocol tokens, ...)
//! that are not prose.

const MIGRATED_SURFACES: &[(&str, &str)] = &[
    (
        "bosphorus-ui/src/about_screen.rs",
        include_str!("../src/about_screen.rs"),
    ),
    (
        "bosphorus-ui/src/filter_check_screen.rs",
        include_str!("../src/filter_check_screen.rs"),
    ),
    (
        "bosphorus-ui/src/action_report.rs",
        include_str!("../src/action_report.rs"),
    ),
    (
        "bosphorus-ui/src/launcher_menu.rs",
        include_str!("../src/launcher_menu.rs"),
    ),
    (
        "bosphorus-ui/src/launcher_inline.rs",
        include_str!("../src/launcher_inline.rs"),
    ),
    (
        "bosphorus-ui/src/keymap.rs",
        include_str!("../src/keymap.rs"),
    ),
];

/// Screens and interactive handlers that must route Esc / q / Q through the
/// shared `keymap` module instead of matching the key codes themselves.
const DIRECT_KEY_GUARDED: &[(&str, &str)] = &[
    (
        "bosphorus-ui/src/about_screen.rs",
        include_str!("../src/about_screen.rs"),
    ),
    (
        "bosphorus-ui/src/filter_check_screen.rs",
        include_str!("../src/filter_check_screen.rs"),
    ),
    (
        "bosphorus-ui/src/action_report.rs",
        include_str!("../src/action_report.rs"),
    ),
    (
        "bosphorus-ui/src/status_screen.rs",
        include_str!("../src/status_screen.rs"),
    ),
    ("bosphorus-ui/src/tui.rs", include_str!("../src/tui.rs")),
    (
        "bosphorus-cli/src/launcher.rs",
        include_str!("../../bosphorus-cli/src/launcher.rs"),
    ),
    (
        "bosphorus-cli/src/engine_cmd.rs",
        include_str!("../../bosphorus-cli/src/engine_cmd.rs"),
    ),
    (
        "bosphorus-cli/src/service/status.rs",
        include_str!("../../bosphorus-cli/src/service/status.rs"),
    ),
    (
        "bosphorus-cli/src/service/actions.rs",
        include_str!("../../bosphorus-cli/src/service/actions.rs"),
    ),
];

const FORBIDDEN_DIRECT_KEYS: &[&str] =
    &["KeyCode::Esc", "KeyCode::Char('q')", "KeyCode::Char('Q')"];

/// Non-prose technical constants allowed in migrated surface source files.
const ALLOWED_TECHNICAL_LITERALS: &[&str] = &["d", "q", "OK", "WARN", "ERROR", "snake_case"];

#[derive(Debug, PartialEq, Eq)]
struct Literal {
    line: usize,
    text: String,
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn string_literals(src: &str) -> Vec<Literal> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < bytes.len() {
        match bytes[i] {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                let mut depth = 1usize;
                while i < bytes.len() && depth > 0 {
                    if bytes[i] == b'\n' {
                        line += 1;
                        i += 1;
                    } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                        depth += 1;
                        i += 2;
                    } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
            b'\'' => {
                // Skip a char literal (`'x'`, `'\n'`, `'"'`); leave lifetimes alone.
                if let Some(end) = char_literal_end(bytes, i) {
                    i = end;
                } else {
                    i += 1;
                }
            }
            b'r' | b'b' => {
                let boundary = i == 0 || !is_ident_byte(bytes[i - 1]);
                if boundary {
                    if let Some((start, end, hashes)) = raw_string_start(bytes, i) {
                        let content_start = start;
                        let mut j = end;
                        let mut closing = None;
                        while j < bytes.len() {
                            if bytes[j] == b'"' {
                                let mut k = j + 1;
                                let mut matched = 0usize;
                                while matched < hashes && bytes.get(k) == Some(&b'#') {
                                    matched += 1;
                                    k += 1;
                                }
                                if matched == hashes {
                                    closing = Some(j);
                                    break;
                                }
                            }
                            if bytes[j] == b'\n' {
                                line += 1;
                            }
                            j += 1;
                        }
                        if let Some(close) = closing {
                            out.push(Literal {
                                line,
                                text: src[content_start..close].to_string(),
                            });
                            i = close + 1 + hashes;
                            continue;
                        }
                    }
                }
                i += 1;
            }
            b'"' => {
                let start_line = line;
                let start = i + 1;
                let mut j = start;
                let mut closed = None;
                while j < bytes.len() {
                    match bytes[j] {
                        b'\\' => {
                            if bytes.get(j + 1) == Some(&b'\n') {
                                line += 1;
                            }
                            j += 2;
                        }
                        b'\n' => {
                            line += 1;
                            j += 1;
                        }
                        b'"' => {
                            closed = Some(j);
                            break;
                        }
                        _ => j += 1,
                    }
                }
                if let Some(end) = closed {
                    out.push(Literal {
                        line: start_line,
                        text: src[start..end].to_string(),
                    });
                    i = end + 1;
                } else {
                    break;
                }
            }
            _ => i += 1,
        }
    }
    out
}

fn char_literal_end(bytes: &[u8], quote: usize) -> Option<usize> {
    let next = *bytes.get(quote + 1)?;
    if next == b'\\' {
        let end = quote + 3;
        if bytes.get(end) == Some(&b'\'') {
            return Some(end + 1);
        }
        // Escaped unicode/hex/named escape: find the closing quote nearby.
        let mut j = quote + 2;
        while j < bytes.len().min(quote + 16) {
            if bytes[j] == b'\'' {
                return Some(j + 1);
            }
            j += 1;
        }
        return None;
    }
    if bytes.get(quote + 2) == Some(&b'\'') {
        Some(quote + 3)
    } else {
        None
    }
}

/// Returns `(content_start, quote_plus_one, hash_count)` for a raw string.
fn raw_string_start(bytes: &[u8], i: usize) -> Option<(usize, usize, usize)> {
    let mut j = i;
    if bytes.get(j) == Some(&b'b') {
        j += 1;
    }
    if bytes.get(j) != Some(&b'r') {
        return None;
    }
    j += 1;
    let mut hashes = 0usize;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    Some((j + 1, j + 1, hashes))
}

fn literal_violations(name: &str, source: &str) -> Vec<String> {
    string_literals(source)
        .into_iter()
        .filter(|literal| !ALLOWED_TECHNICAL_LITERALS.contains(&literal.text.as_str()))
        .map(|literal| format!("{name}:{}: {:?}", literal.line, literal.text))
        .collect()
}

fn production_source(source: &str) -> &str {
    match source.find("#[cfg(test)]") {
        Some(index) => &source[..index],
        None => source,
    }
}

fn direct_key_violations(name: &str, source: &str) -> Vec<String> {
    let source = production_source(source);
    let mut violations = Vec::new();
    for (index, line) in source.lines().enumerate() {
        let code = line.split("//").next().unwrap_or(line);
        for pattern in FORBIDDEN_DIRECT_KEYS {
            if code.contains(pattern) {
                violations.push(format!(
                    "{name}:{}: matches `{pattern}` directly",
                    index + 1
                ));
            }
        }
    }
    violations
}

#[test]
fn migrated_surfaces_have_no_user_facing_literals_outside_catalog() {
    let mut violations = Vec::new();
    for (name, source) in MIGRATED_SURFACES {
        violations.extend(literal_violations(name, source));
    }
    assert!(
        violations.is_empty(),
        "user-facing literals outside the catalog:\n{}",
        violations.join("\n")
    );
}

#[test]
fn guard_rejects_unknown_literals_and_allows_technical_constants() {
    let rejected = literal_violations("sample.rs", r#"let x = "hardcoded prose";"#);
    assert_eq!(rejected, vec!["sample.rs:1: \"hardcoded prose\""]);
    assert!(literal_violations("sample.rs", r#"let x = "d";"#).is_empty());
    assert_eq!(
        literal_violations("sample.rs", r#"let x = "q / Esc";"#),
        vec!["sample.rs:1: \"q / Esc\""]
    );
}

#[test]
fn screen_modules_do_not_match_esc_or_q_keys_directly() {
    let mut violations = Vec::new();
    for (name, source) in DIRECT_KEY_GUARDED {
        violations.extend(direct_key_violations(name, source));
    }
    assert!(
        violations.is_empty(),
        "screen modules must resolve Esc/q/Q through the shared keymap:\n{}",
        violations.join("\n")
    );
}

#[test]
fn direct_key_guard_rejects_esc_and_q_but_allows_other_keys_and_test_code() {
    let rejected = direct_key_violations(
        "sample.rs",
        r#"
fn handle(key: KeyCode) {
    match key {
        KeyCode::Esc => {}
        KeyCode::Char('q') => {}
        KeyCode::Char('Q') => {}
    }
}
"#,
    );
    assert_eq!(rejected.len(), 3, "{rejected:?}");
    assert!(rejected.iter().any(|line| line.contains("KeyCode::Esc")));
    assert!(rejected.iter().any(|line| line.contains("Char('q')")));
    assert!(rejected.iter().any(|line| line.contains("Char('Q')")));

    let allowed = r#"
fn handle(key: KeyCode) {
    match key {
        KeyCode::Enter => {}
        KeyCode::Char('r') => {}
        KeyCode::Char('k') => {}
    }
}
"#;
    assert!(direct_key_violations("sample.rs", allowed).is_empty());

    let test_only = r#"
#[cfg(test)]
mod tests {
    fn inject() {
        let _ = KeyCode::Esc;
        let _ = KeyCode::Char('q');
        let _ = KeyCode::Char('Q');
    }
}
"#;
    assert!(direct_key_violations("sample.rs", test_only).is_empty());
}

#[test]
fn scanner_handles_normal_raw_and_char_literals_and_skips_comments() {
    let sample = r##"// "comment"
let a = "one";
/* block "comment" */
let b = r#"two"#;
let c = '"';
let d = "three\"four";
"##;
    let literals: Vec<String> = string_literals(sample)
        .into_iter()
        .map(|literal| literal.text)
        .collect();
    assert_eq!(literals, vec!["one", "two", "three\\\"four"]);
}
