//! Shipped text states each rule where it is used and cites only files that ship in this
//! repository. This test fails on a citation of a document, a section, or a requirement
//! identifier that a reader of the published repository cannot open. It scans Rust, SQL, shell,
//! Python, TOML, and Markdown files.

use std::fs;
use std::path::{Path, PathBuf};

/// Patterns a Rust source must not contain. Each pattern is split so that this file does not
/// match itself; the file is also skipped by path.
fn forbidden() -> Vec<String> {
    vec![
        ["TR", "D"].concat(),
        ["ARCHI", "TECTURE"].concat(),
        '\u{a7}'.to_string(),
    ]
}

/// Requirement identifier prefixes, each followed by `-` and a digit.
const ID_PREFIXES: [&str; 7] = ["TRT", "TRP", "TRA-ADR", "TBD", "STR", "IMP", "TC"];

/// The file extensions the scan reads.
const EXTENSIONS: [&str; 6] = ["rs", "sql", "sh", "py", "toml", "md"];

/// Lines that match a pattern and are correct as written: the contribution terms cite a section
/// of the Apache License, which ships in `LICENSE`.
const ALLOWED: [&str; 1] = ["under the Apache License, Version 2.0, as section 5 of the license"];

fn repository_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

fn text_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.file_name().is_some_and(|name| name == "target") {
            continue;
        }
        if path.is_dir() {
            text_files(&path, out);
        } else if path
            .extension()
            .is_some_and(|ext| EXTENSIONS.iter().any(|known| ext == *known))
        {
            out.push(path);
        }
    }
}

/// Returns whether `line` holds `word` as a whole word followed by `-` and a digit.
fn has_identifier(line: &str, word: &str) -> bool {
    line.match_indices(word).any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let after = &line[at + word.len()..];
        !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && after.starts_with('-')
            && after[1..].starts_with(|c: char| c.is_ascii_digit())
    })
}

/// Returns whether `line` holds a markdown file name followed by `:` and a digit.
fn has_line_citation(line: &str) -> bool {
    line.match_indices(".md:")
        .any(|(at, _)| line[at + 4..].starts_with(|c: char| c.is_ascii_digit()))
}

/// Returns whether `line` holds `section` or `Section` followed by a space and a digit.
fn has_section_number(line: &str) -> bool {
    ["section ", "Section "].iter().any(|word| {
        line.match_indices(word)
            .any(|(at, _)| line[at + word.len()..].starts_with(|c: char| c.is_ascii_digit()))
    })
}

fn violations(text: &str) -> Vec<(usize, String)> {
    let words = forbidden();
    text.lines()
        .enumerate()
        .filter(|(_, line)| !ALLOWED.iter().any(|allowed| line.contains(allowed)))
        .filter(|(_, line)| {
            words.iter().any(|word| line.contains(word.as_str()))
                || ID_PREFIXES
                    .iter()
                    .any(|prefix| has_identifier(line, prefix))
                || has_line_citation(line)
                || has_section_number(line)
        })
        .map(|(index, line)| (index + 1, line.trim().to_owned()))
        .collect()
}

#[test]
fn shipped_text_cites_no_internal_document() {
    let this_file = Path::new(file!())
        .file_name()
        .map(|name| name.to_owned())
        .unwrap_or_default();
    let mut files = Vec::new();
    text_files(&repository_dir(), &mut files);
    for kind in ["rs", "sql", "md"] {
        assert!(
            files
                .iter()
                .any(|path| path.extension().is_some_and(|ext| ext == kind)),
            "no {kind} files found"
        );
    }
    let mut found = Vec::new();
    for path in files {
        if path.file_name() == Some(this_file.as_os_str()) {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for (line, content) in violations(&text) {
            found.push(format!("{}:{line}: {content}", path.display()));
        }
    }
    assert!(found.is_empty(), "citations found:\n{}", found.join("\n"));
}

#[test]
fn the_scanner_finds_each_pattern() {
    let samples = [
        ["see TR", "D.md:12"].concat(),
        ["the ", "ARCHI", "TECTURE"].concat(),
        ["\u{a7}", "6"].concat(),
        ["per ", "TRT", "-004"].concat(),
        ["per ", "TC", "-019"].concat(),
        ["notes.", "md:4"].concat(),
        ["Sec", "tion 17. text"].concat(),
    ];
    for sample in samples {
        assert_eq!(violations(&sample).len(), 1, "missed: {sample}");
    }
    assert!(violations("an ETC-1 value and a subsection header").is_empty());
}
