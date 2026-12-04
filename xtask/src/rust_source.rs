//! One comment- and string-aware blanker for the text gates that read Rust
//! source.
//!
//! Several gates decide a security question by matching tokens in source
//! text, and every one of them has to answer the same two questions first:
//! is this token real code, or is it inside a comment, or inside a string
//! literal? Each gate that answers those questions for itself answers them
//! slightly differently, and the differences are where the holes live — one
//! gate stripping only `//` while its neighbour also stripped `/* */` is how
//! a wildcard match arm disguised as `_ /* BackendKind::Mock */ =>` survived,
//! and neither understanding strings is how `_ if reason ==
//! "BackendKind::Mock" =>` stayed a passing bare wildcard. Two copies of a
//! security check diverge; one shared copy cannot.
//!
//! [`blank_comments_and_strings`] returns text of the same length as its
//! input, with every comment and every literal (string, raw string, byte
//! string, char) replaced by spaces and newlines preserved. Same length and
//! same line structure means a caller may keep using byte offsets and line
//! numbers from the blanked text against the original file; blanking rather
//! than deleting means tokens on either side of a removed literal never fuse
//! into one.
//!
//! What it deliberately does not do is parse Rust. It is a lexer for the
//! three constructs that make a substring lie — comments, literals, and the
//! lifetime/char-literal ambiguity that separates them — and nothing else. A
//! gate needing real syntax needs a parser, not this.

/// Replace every comment and every literal in `source` with spaces, keeping
/// the text's length and its newlines.
///
/// Delimiters go too: a blanked string leaves no `"` behind, so a gate
/// counting braces or splitting on delimiters never meets half a literal.
#[must_use]
pub(crate) fn blank_comments_and_strings(source: &str) -> String {
    blank_source(source, CommentSyntax::Rust, false)
}

/// Comment syntax for a source gate that must retain literal arguments.
#[derive(Clone, Copy)]
pub(crate) enum CommentSyntax {
    Rust,
    /// Nix composition and its embedded shell: hash line comments, block
    /// comments and quoted arguments. Indented-string delimiters are retained.
    NixShell,
}

/// Blank comments without destroying quoted paths and command arguments.
/// Uses the same nested-comment and Rust literal lexer as the token gates.
#[must_use]
pub(crate) fn blank_comments(source: &str, syntax: CommentSyntax) -> String {
    blank_source(source, syntax, true)
}

fn blank_source(source: &str, syntax: CommentSyntax, retain_literals: bool) -> String {
    if matches!(syntax, CommentSyntax::NixShell) {
        return blank_nix_shell_comments(source);
    }
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut i = 0usize;
    while i < chars.len() {
        let span = classify(&chars, i);
        let literal = matches!(span, Span::Quoted | Span::RawString | Span::CharLiteral);
        let output_start = out.len();
        let end = match span {
            Span::LineComment => blank_line_comment(&chars, i, &mut out),
            Span::BlockComment => blank_block_comment(&chars, i, &mut out),
            Span::Quoted => blank_quoted(&chars, i, &mut out),
            Span::RawString => blank_raw_string(&chars, i, &mut out),
            Span::CharLiteral => blank_char_literal(&chars, i, &mut out),
            Span::Code => {
                out.push(chars[i]);
                i + 1
            }
        };
        if retain_literals && literal {
            out.truncate(output_start);
            out.extend(&chars[i..end]);
        }
        i = end;
    }
    out
}

#[derive(Clone, Copy)]
enum NixContext {
    Expression(usize),
    Quoted(char),
    Indented,
    ShellComment,
    ShellExpansion(usize),
}

fn emit_nix_text(out: &mut String, chars: &[char], shell_comment: bool) {
    for &c in chars {
        if shell_comment {
            blank_char(c, out);
        } else {
            out.push(c);
        }
    }
}

// Nix interpolations re-enter expression syntax; shell globs inside an
// indented string are not Nix block comments. Keep that boundary explicit.
fn blank_nix_shell_comments(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut contexts = vec![NixContext::Expression(0)];
    let mut i = 0;
    while i < chars.len() {
        let context = *contexts.last().expect("root Nix expression remains");
        let pair = chars.get(i..i + 2);
        let indented = contexts
            .iter()
            .rev()
            .find(|c| matches!(c, NixContext::Indented | NixContext::Expression(_)))
            .is_some_and(|c| matches!(c, NixContext::Indented));
        let shell_comment = contexts
            .iter()
            .any(|c| matches!(c, NixContext::ShellComment));
        if matches!(context, NixContext::ShellComment) && chars[i] == '\n' {
            contexts.pop();
            out.push('\n');
            i += 1;
            continue;
        }
        if indented && pair == Some(&['\'', '\'']) {
            if chars.get(i + 2) == Some(&'$') && chars.get(i + 3) == Some(&'{') {
                // Escaped Nix interpolation is a shell parameter expansion.
                // Its #/quote characters do not open comments or Nix strings.
                if !shell_comment {
                    contexts.push(NixContext::ShellExpansion(1));
                }
                emit_nix_text(&mut out, &chars[i..i + 4], shell_comment);
                i += 4;
                continue;
            }
            if matches!(chars.get(i + 2), Some('\'' | '\\')) {
                let width = if chars.get(i + 2) == Some(&'\'') {
                    3
                } else {
                    4
                };
                let end = (i + width).min(chars.len());
                emit_nix_text(&mut out, &chars[i..end], shell_comment);
                i = end;
                continue;
            }
            if !matches!(context, NixContext::Indented) {
                // Nix closes the string even when Bash sees the delimiter's
                // characters as part of a comment. Do not consume it as text.
                while let Some(frame) = contexts.pop() {
                    if matches!(frame, NixContext::Indented) {
                        break;
                    }
                }
                emit_nix_text(&mut out, &chars[i..i + 2], shell_comment);
                i += 2;
                continue;
            }
        }
        let end = match context {
            NixContext::Expression(_) if chars[i] == '#' => {
                Some(blank_line_comment(&chars, i, &mut out))
            }
            NixContext::Expression(_) if pair == Some(&['/', '*']) => {
                Some(blank_block_comment(&chars, i, &mut out))
            }
            NixContext::Indented if chars[i] == '#' => {
                contexts.push(NixContext::ShellComment);
                blank_char(chars[i], &mut out);
                i += 1;
                continue;
            }
            _ => None,
        };
        if let Some(end) = end {
            i = end;
            continue;
        }
        if pair == Some(&['$', '{'])
            && !matches!(
                context,
                NixContext::Expression(_) | NixContext::ShellExpansion(_)
            )
        {
            contexts.push(NixContext::Expression(1));
            emit_nix_text(&mut out, &chars[i..i + 2], shell_comment);
            i += 2;
            continue;
        }
        match context {
            NixContext::Expression(depth) => match chars[i] {
                '"' => contexts.push(NixContext::Quoted('"')),
                '\'' if pair == Some(&['\'', '\'']) => {
                    contexts.push(NixContext::Indented);
                    emit_nix_text(&mut out, &chars[i..i + 2], shell_comment);
                    i += 2;
                    continue;
                }
                '{' => {
                    *contexts.last_mut().expect("expression") = NixContext::Expression(depth + 1);
                }
                '}' if depth == 1 && contexts.len() > 1 => {
                    contexts.pop();
                }
                '}' if depth > 0 => {
                    *contexts.last_mut().expect("expression") = NixContext::Expression(depth - 1);
                }
                _ => {}
            },
            NixContext::Quoted(quote) => {
                if chars[i] == '\\' {
                    let end = (i + 2).min(chars.len());
                    emit_nix_text(&mut out, &chars[i..end], shell_comment);
                    i = end;
                    continue;
                }
                if chars[i] == quote {
                    contexts.pop();
                }
            }
            NixContext::Indented => {
                if pair == Some(&['\'', '\'']) {
                    contexts.pop();
                    emit_nix_text(&mut out, &chars[i..i + 2], shell_comment);
                    i += 2;
                    continue;
                }
                if matches!(chars[i], '"' | '\'') {
                    contexts.push(NixContext::Quoted(chars[i]));
                }
            }
            NixContext::ShellComment => {}
            NixContext::ShellExpansion(depth) => match chars[i] {
                '{' => {
                    *contexts.last_mut().expect("shell expansion") =
                        NixContext::ShellExpansion(depth + 1);
                }
                '}' if depth == 1 => {
                    contexts.pop();
                }
                '}' => {
                    *contexts.last_mut().expect("shell expansion") =
                        NixContext::ShellExpansion(depth - 1);
                }
                _ => {}
            },
        }
        emit_nix_text(&mut out, &chars[i..i + 1], shell_comment);
        i += 1;
    }
    out
}

/// What starts at `chars[i]`.
enum Span {
    LineComment,
    BlockComment,
    /// A `"…"` or `b"…"` string.
    Quoted,
    /// An `r"…"` / `r#"…"#` / `br#"…"#` raw string.
    RawString,
    CharLiteral,
    Code,
}

fn classify(chars: &[char], i: usize) -> Span {
    match chars[i] {
        '/' if chars.get(i + 1) == Some(&'/') => Span::LineComment,
        '/' if chars.get(i + 1) == Some(&'*') => Span::BlockComment,
        '"' => Span::Quoted,
        'r' if starts_raw_string(chars, i) => Span::RawString,
        '\'' if starts_char_literal(chars, i) => Span::CharLiteral,
        _ => Span::Code,
    }
}

/// Whether the `r` at `i` opens a raw string rather than sitting inside an
/// identifier or opening a raw identifier.
///
/// Three things have to hold: the `r` is not a continuation of a preceding
/// identifier (`iter` must not be read as an `r` string opener), and after any
/// run of `#` there is a `"`. The `#` test is what separates the raw string
/// `r#"x"#` from the raw *identifier* `r#type`, which is ordinary code.
fn starts_raw_string(chars: &[char], i: usize) -> bool {
    if i > 0 && is_ident_char(chars[i - 1]) && chars[i - 1] != 'b' {
        return false;
    }
    if i > 0 && chars[i - 1] == 'b' && i > 1 && is_ident_char(chars[i - 2]) {
        return false;
    }
    let mut j = i + 1;
    while chars.get(j) == Some(&'#') {
        j += 1;
    }
    chars.get(j) == Some(&'"')
}

/// Whether the `'` at `i` opens a char literal rather than a lifetime.
///
/// A lifetime (`'a`, `'static`) and a char literal (`'a'`, `'\n'`) both start
/// with `'`, and blanking a lifetime as if it were an unterminated literal
/// would swallow the rest of the file. An escape (`'\`) is always a literal;
/// otherwise a literal is exactly the case where the character two positions
/// on closes it.
fn starts_char_literal(chars: &[char], i: usize) -> bool {
    match chars.get(i + 1) {
        Some('\\') => true,
        Some(_) => chars.get(i + 2) == Some(&'\''),
        None => false,
    }
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Push one blanked character: a newline stays a newline so line numbers and
/// any line-oriented caller survive; everything else becomes a space so byte
/// offsets do too.
fn blank_char(c: char, out: &mut String) {
    out.push(if c == '\n' { '\n' } else { ' ' });
}

fn blank_line_comment(chars: &[char], start: usize, out: &mut String) -> usize {
    let mut i = start;
    while i < chars.len() && chars[i] != '\n' {
        blank_char(chars[i], out);
        i += 1;
    }
    i
}

/// Blank a `/* … */`, honouring nesting: Rust's block comments nest, so the
/// first `*/` does not necessarily close the comment that the first `/*`
/// opened.
fn blank_block_comment(chars: &[char], start: usize, out: &mut String) -> usize {
    let mut depth = 0usize;
    let mut i = start;
    while i < chars.len() {
        if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
            depth += 1;
            blank_char(chars[i], out);
            blank_char(chars[i + 1], out);
            i += 2;
            continue;
        }
        if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
            depth -= 1;
            blank_char(chars[i], out);
            blank_char(chars[i + 1], out);
            i += 2;
            if depth == 0 {
                return i;
            }
            continue;
        }
        blank_char(chars[i], out);
        i += 1;
    }
    i
}

/// Blank a `"…"`, respecting backslash escapes so an escaped quote does not
/// end the literal early.
fn blank_quoted(chars: &[char], start: usize, out: &mut String) -> usize {
    blank_char(chars[start], out);
    let mut i = start + 1;
    while i < chars.len() {
        if chars[i] == '\\' {
            blank_char(chars[i], out);
            if let Some(&next) = chars.get(i + 1) {
                blank_char(next, out);
            }
            i += 2;
            continue;
        }
        blank_char(chars[i], out);
        i += 1;
        if chars[i - 1] == '"' {
            return i;
        }
    }
    i
}

/// Blank an `r#…"…"#…` raw string. There are no escapes; the literal ends at
/// the first `"` followed by as many `#` as opened it.
fn blank_raw_string(chars: &[char], start: usize, out: &mut String) -> usize {
    let mut i = start;
    blank_char(chars[i], out);
    i += 1;
    let mut hashes = 0usize;
    while chars.get(i) == Some(&'#') {
        hashes += 1;
        blank_char(chars[i], out);
        i += 1;
    }
    // The opening quote, which `starts_raw_string` already confirmed.
    if i < chars.len() {
        blank_char(chars[i], out);
        i += 1;
    }
    while i < chars.len() {
        if chars[i] == '"' && closing_hashes(chars, i + 1) >= hashes {
            blank_char(chars[i], out);
            i += 1;
            for _ in 0..hashes {
                blank_char(chars[i], out);
                i += 1;
            }
            return i;
        }
        blank_char(chars[i], out);
        i += 1;
    }
    i
}

fn closing_hashes(chars: &[char], from: usize) -> usize {
    let mut n = 0usize;
    while chars.get(from + n) == Some(&'#') {
        n += 1;
    }
    n
}

fn blank_char_literal(chars: &[char], start: usize, out: &mut String) -> usize {
    blank_char(chars[start], out);
    let mut i = start + 1;
    while i < chars.len() {
        if chars[i] == '\\' {
            blank_char(chars[i], out);
            if let Some(&next) = chars.get(i + 1) {
                blank_char(next, out);
            }
            i += 2;
            continue;
        }
        blank_char(chars[i], out);
        i += 1;
        if chars[i - 1] == '\'' {
            return i;
        }
    }
    i
}

/// Blank every item carrying a `#[cfg(test)]` or `#[test]` attribute out of
/// text that
/// [`blank_comments_and_strings`] has already blanked, keeping its length and
/// newlines.
///
/// An item ends at its first top-level `;` or at the `}` closing its first
/// brace, whichever comes first, so `#[cfg(test)] mod tests;`, a test-only
/// `use`, and an inline `mod tests { .. }` are all dropped while the
/// production code after them is kept. Splitting the file at the first
/// `#[cfg(test)]` instead hides everything after an inline test module — in
/// a file that keeps its tests above a platform module, that is most of the
/// file. The input must be blanked: a brace inside a string or a comment would
/// otherwise be counted.
#[must_use]
pub(crate) fn strip_cfg_test_items(blanked: &str) -> String {
    blank_ranges(blanked, &cfg_test_item_ranges(blanked))
}

/// The char ranges of every `#[cfg(test)]` item in `blanked` (see
/// [`strip_cfg_test_items`]). Char indices line up with the unblanked source,
/// so a caller that must keep string literals can blank these ranges out of
/// the original text instead.
#[must_use]
pub(crate) fn cfg_test_item_ranges(blanked: &str) -> Vec<std::ops::Range<usize>> {
    const ATTRS: [&str; 2] = ["#[cfg(test)]", "#[test]"];
    let attrs: Vec<Vec<char>> = ATTRS.iter().map(|a| a.chars().collect()).collect();
    let chars: Vec<char> = blanked.chars().collect();
    let mut ranges = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let Some(attr) = attrs
            .iter()
            .find(|attr| chars.get(i..i + attr.len()) == Some(&attr[..]))
        else {
            i += 1;
            continue;
        };
        let end = item_end(&chars, i + attr.len());
        ranges.push(i..end);
        i = end;
    }
    ranges
}

/// Replace every char of `text` inside `ranges` with a space, keeping newlines.
#[must_use]
pub(crate) fn blank_ranges(text: &str, ranges: &[std::ops::Range<usize>]) -> String {
    text.chars()
        .enumerate()
        .map(|(index, c)| {
            if c != '\n' && ranges.iter().any(|range| range.contains(&index)) {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// Index one past the end of the item starting at `from`, in blanked text as
/// chars or bytes.
///
/// A `;` inside parentheses or brackets — `[u8; 32]` in a signature — does not
/// end the item, and neither does a block closed inside them, such as a
/// closure body in a `static` initializer.
pub(crate) fn item_end<T: Copy + Into<char>>(chars: &[T], from: usize) -> usize {
    let mut braces = 0usize;
    let mut groups = 0usize;
    let mut i = from;
    while i < chars.len() {
        match chars[i].into() {
            '(' | '[' => groups += 1,
            ')' | ']' => groups = groups.saturating_sub(1),
            '{' => braces += 1,
            '}' => {
                braces = braces.saturating_sub(1);
                if braces == 0 && groups == 0 {
                    return i + 1;
                }
            }
            ';' if braces == 0 && groups == 0 => return i + 1,
            _ => {}
        }
        i += 1;
    }
    chars.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_are_blanked_but_literal_arguments_are_preserved() {
        let source = "call(\"//literal\", r##\"/* raw */\"##, b\"#bytes\", '/'); \
                      /* outer /* hidden(); */ hidden(); */ // hidden();\nlive();";
        let code = blank_comments(source, CommentSyntax::Rust);
        assert!(code.contains("\"//literal\""));
        assert!(code.contains("r##\"/* raw */\"##"));
        assert!(code.contains("b\"#bytes\""));
        assert!(code.contains("'/'"));
        assert!(code.contains("live();"));
        assert!(!code.contains("hidden();"));
        assert_eq!(source.chars().count(), code.chars().count());
        assert_eq!(source.lines().count(), code.lines().count());
    }

    #[test]
    fn nix_shell_hash_comments_do_not_destroy_quoted_paths() {
        let source = "value = \"# literal\"; # hidden\n\
                      script = ''\ncp 'a#b' \"$out/init\" # hidden\n'';\n\
                      /* outer /* hidden */ hidden */";
        let code = blank_comments(source, CommentSyntax::NixShell);
        assert!(code.contains("\"# literal\""));
        assert!(code.contains("'a#b'"));
        assert!(code.contains("\"$out/init\""));
        assert!(!code.contains("hidden"));
        assert_eq!(source.chars().count(), code.chars().count());
        assert_eq!(source.lines().count(), code.lines().count());
    }

    #[test]
    fn nix_indented_strings_and_interpolations_preserve_following_metadata() {
        let source = r#"script = ''
            modules=("$root"/lib/modules/*)
            for dep in ''${dep_line#*:}; do
                echo "''${dep%.xz}" # hidden-shell
            done
            ${lib.optionalString true ''
                # hidden-inner-shell
                cp ${lib.escapeShellArg "a#b"} "$out/etc/mvm/entrypoint"
            ''}
        '';
        value = "${ /* hidden-expression */ "a#b" }";
        # hidden-nix
        initSystem = "initramfs-agent";
        overlayAware = true;
        runtimeLean = true;
        "#;
        let code = blank_comments(source, CommentSyntax::NixShell);
        for marker in [
            "/lib/modules/*",
            "''${dep_line#*:}",
            "''${dep%.xz}",
            "\"a#b\"",
            "initSystem = \"initramfs-agent\";",
            "overlayAware = true;",
            "runtimeLean = true;",
        ] {
            assert!(code.contains(marker), "lost {marker}: {code}");
        }
        assert!(!code.contains("hidden"));
        assert_eq!(source.chars().count(), code.chars().count());
    }

    #[test]
    fn nix_closes_indented_strings_before_applying_shell_comment_rules() {
        for script in [
            "script = ''# a shell comment'';",
            "script = ''# escaped ''${unfinished'';",
            "script = ''# escaped ''${unfinished\n'';",
            "script = ''# ${\"interpolation\"} a shell comment'';",
        ] {
            let source = format!("{script}\n/* hidden(); */\nlive();");
            let code = blank_comments(&source, CommentSyntax::NixShell);
            assert!(!code.contains("hidden();"), "{script}: {code}");
            assert!(!code.contains("shell comment"), "{script}: {code}");
            assert!(code.contains("live();"), "{script}: {code}");
            assert_eq!(source.chars().count(), code.chars().count());
        }
    }

    #[test]
    fn cfg_test_items_are_blanked_and_the_code_after_them_is_kept() {
        let src = "fn a() {}\n#[cfg(test)]\nmod tests { fn t() { x(); } }\nfn b() { live(); }\n#[cfg(test)]\nmod more;\n#[cfg(test)] use foo::bar;\nfn c() {}\n";
        let out = strip_cfg_test_items(&blank_comments_and_strings(src));
        assert_eq!(out.chars().count(), src.chars().count());
        assert_eq!(out.lines().count(), src.lines().count());
        assert!(out.contains("fn a()"));
        assert!(out.contains("live();"), "code after a test module survives");
        assert!(out.contains("fn c()"));
        assert!(!out.contains("x();"));
        assert!(!out.contains("mod more"));
        assert!(!out.contains("foo::bar"));
        assert!(!out.contains("cfg(test)"));
    }

    #[test]
    fn a_test_fn_outside_a_test_module_is_blanked() {
        let src = "#[cfg(all(target_os = \"linux\", feature = \"x\"))]\n#[test]\nfn live_probe() { dial(); }\nfn kept() {}\n";
        let out = strip_cfg_test_items(&blank_comments_and_strings(src));
        assert!(!out.contains("dial()"));
        assert!(out.contains("fn kept()"));
    }

    #[test]
    fn a_semicolon_in_an_array_type_does_not_end_the_item() {
        let src = "#[cfg(test)]\nfn keys() -> [u8; 32] { secret(); [0; 32] }\nfn live() {}\n";
        let out = strip_cfg_test_items(&blank_comments_and_strings(src));
        assert!(!out.contains("secret()"));
        assert!(out.contains("fn live()"));
    }

    #[test]
    fn a_cfg_test_mention_in_a_comment_hides_nothing() {
        let src = "// the tests live in `#[cfg(test)] mod tests`\nfn live() { dial(); }\n";
        let out = strip_cfg_test_items(&blank_comments_and_strings(src));
        assert!(out.contains("dial();"));
    }

    /// Every caller relies on offsets and line numbers still lining up.
    fn assert_shape_preserved(source: &str, blanked: &str) {
        assert_eq!(
            source.chars().count(),
            blanked.chars().count(),
            "blanking must preserve length"
        );
        assert_eq!(
            source.lines().count(),
            blanked.lines().count(),
            "blanking must preserve line count"
        );
    }

    fn blank(source: &str) -> String {
        let out = blank_comments_and_strings(source);
        assert_shape_preserved(source, &out);
        out
    }

    #[test]
    fn code_passes_through_unchanged() {
        let src = "fn f(g: &Grants) -> NetworkPolicy { todo!() }";
        assert_eq!(blank(src), src);
    }

    #[test]
    fn a_line_comment_is_blanked_and_the_newline_kept() {
        assert_eq!(
            blank("let a = 1; // note\nlet b = 2;"),
            "let a = 1;        \nlet b = 2;"
        );
    }

    #[test]
    fn a_block_comment_is_blanked() {
        assert_eq!(
            blank("a /* BackendKind::Mock */ b"),
            "a                         b"
        );
    }

    #[test]
    fn a_nested_block_comment_is_blanked_whole() {
        // The first `*/` closes only the inner comment; a depth-blind scanner
        // would resume "code" at ` x */ b` and see the trailing `*/`.
        assert_eq!(blank("a /* /* x */ */ b"), "a               b");
    }

    #[test]
    fn a_string_is_blanked_including_its_quotes() {
        assert_eq!(
            blank(r#"let s = "BackendKind::Mock";"#),
            "let s =                    ;"
        );
    }

    #[test]
    fn an_escaped_quote_does_not_end_the_string_early() {
        assert_eq!(
            blank(r#"let s = "a\"b"; let t = 1;"#),
            "let s =       ; let t = 1;"
        );
    }

    #[test]
    fn a_comment_marker_inside_a_string_is_not_a_comment() {
        // The classic false strip: `//` inside a URL literal eating the rest
        // of the line, including a closing brace a caller was counting.
        let out = blank(r#"let u = "http://x"; }"#);
        assert!(
            out.ends_with("; }"),
            "the brace after the literal must survive: {out:?}"
        );
    }

    #[test]
    fn a_quote_inside_a_line_comment_does_not_open_a_string() {
        let out = blank("// he said \"hi\nlet a = 1;");
        assert!(out.contains("let a = 1;"), "{out:?}");
    }

    #[test]
    fn a_raw_string_is_blanked() {
        let out = blank(r##"let s = r#"a "quoted" b"#; let t = 1;"##);
        assert!(out.trim_end().ends_with("let t = 1;"), "{out:?}");
        assert!(!out.contains("quoted"), "{out:?}");
    }

    #[test]
    fn a_byte_string_is_blanked() {
        let out = blank(r#"let s = b"fn f(g: &Grants) -> NetworkPolicy"; let t = 1;"#);
        assert!(!out.contains("Grants"), "{out:?}");
        assert!(out.trim_end().ends_with("let t = 1;"), "{out:?}");
    }

    #[test]
    fn a_raw_identifier_is_not_a_raw_string() {
        let src = "let r#type = 1; let a = 2;";
        assert_eq!(blank(src), src);
    }

    #[test]
    fn an_r_ending_an_identifier_does_not_open_a_raw_string() {
        let src = "let iter = 1; let a = \"x\";";
        assert_eq!(blank(src), "let iter = 1; let a =    ;");
    }

    #[test]
    fn a_lifetime_is_not_a_char_literal() {
        // Misreading `'a` as an unterminated char literal would blank the
        // rest of the file — the worst failure mode available here, since a
        // gate would then see no offending code anywhere.
        let src = "fn f<'a>(x: &'a str) -> NetworkPolicy { todo!() }";
        assert_eq!(blank(src), src);
    }

    #[test]
    fn a_char_literal_is_blanked() {
        assert_eq!(blank("let c = 'x'; let d = 1;"), "let c =    ; let d = 1;");
    }

    #[test]
    fn an_escaped_char_literal_is_blanked() {
        assert_eq!(
            blank(r"let c = '\''; let d = 1;"),
            "let c =     ; let d = 1;"
        );
    }

    #[test]
    fn a_static_lifetime_followed_by_a_string_still_blanks_the_string() {
        let out = blank("const S: &'static str = \"BackendKind::Mock\";");
        assert!(!out.contains("BackendKind"), "{out:?}");
        assert!(out.starts_with("const S: &'static str = "), "{out:?}");
    }

    #[test]
    fn an_unterminated_string_does_not_panic() {
        let _ = blank("let s = \"unterminated");
    }

    #[test]
    fn an_unterminated_block_comment_does_not_panic() {
        let _ = blank("/* unterminated");
    }
}
