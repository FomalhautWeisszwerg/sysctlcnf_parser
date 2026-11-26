//! A library that implements functions for parsing sysctl.conf compatible files.
#![forbid(missing_docs)]
#![forbid(rustdoc::missing_crate_level_docs)]
#![forbid(rustdoc::missing_doc_code_examples)]
#![deny(clippy::expect_used)]
#![deny(clippy::unwrap_used)]

use std::io::{BufRead, Read};

/// Maximum length of a line in bytes, excluding the trailing line feed.
const MAX_LINE_LENGTH: usize = 4096;

/// Whitespace characters recognized by [`isspace`](https://en.cppreference.com/c/string/byte/isspace).
/// In GNU C library, `isspace` targets only standard white-space characters.
/// But `str::trim` targets locale-specific white-space characters too. In short,
/// it is incompatible `str::trim` in Rust and `isspace` in GNU C library.
/// So it is necessary to implement from scratch to perform the same format check as the GNU C library.
const C_WHITESPACES: [char; 6] = [' ', '\t', '\n', '\x0b', '\x0c', '\r'];

/// Sequences that sysctl reports as repeated separators.
const REPEATED_SEPARATORS: [&str; 4] = ["..", "//", "./", "/."];

/// Reasons why a line is ill-formed.
///
/// ## Examples
///
/// ```ignore
/// assert_eq!(check_line(b"= 1"), Err(LineError::EmptyKey));
/// assert_eq!(LineError::EmptyKey.to_string(), "key is empty");
/// ```
#[derive(Debug, PartialEq, Eq)]
enum LineError {
    /// The line is longer than `MAX_LINE_LENGTH` bytes.
    TooLong,
    /// The line contains a NUL character.
    ContainsNul,
    /// The line is not valid UTF-8.
    InvalidUtf8,
    /// The setting line contains a non-ASCII whitespace such as U+3000.
    NonAsciiWhitespace,
    /// The setting line has neither `=` nor a leading `-`.
    MissingEqual,
    /// The key is empty.
    EmptyKey,
    /// There are whitespaces between the leading `-` and the key.
    WhitespaceAfterHyphen,
    /// The key contains whitespaces.
    WhitespaceInKey,
    /// The key contains repeated separators such as `..` or `//`.
    RepeatedSeparator,
    /// The key contains `[` without a matching `]`.
    UnclosedBracket,
}

impl std::fmt::Display for LineError {
    /// Write the human-readable reason.
    ///
    /// ## Args
    ///
    /// - `f`
    ///   - The formatter to write the reason into.
    ///
    /// ## Returns
    ///
    /// - `Ok(())`
    ///   - when the reason is written.
    /// - `Err(std::fmt::Error)`
    ///   - when the formatter fails.
    ///
    /// ## Examples
    ///
    /// ```ignore
    /// assert_eq!(LineError::MissingEqual.to_string(), "invalid syntax: missing '='");
    /// ```
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LineError::TooLong => write!(f, "line exceeds {MAX_LINE_LENGTH} bytes"),
            LineError::ContainsNul => write!(f, "line contains NUL character"),
            LineError::InvalidUtf8 => write!(f, "line is not valid UTF-8"),
            LineError::NonAsciiWhitespace => write!(f, "line contains non-ASCII whitespace"),
            LineError::MissingEqual => write!(f, "invalid syntax: missing '='"),
            LineError::EmptyKey => write!(f, "key is empty"),
            LineError::WhitespaceAfterHyphen => write!(f, "whitespace between '-' and key"),
            LineError::WhitespaceInKey => write!(f, "key contains whitespace"),
            LineError::RepeatedSeparator => write!(f, "key contains repeated separators"),
            LineError::UnclosedBracket => write!(f, "key contains '[' without matching ']'"),
        }
    }
}

/// Check whether the format of the specified file is compatible with sysctl.conf.
/// If valid, return `Ok`. Otherwise return `Err(message)` which the `message`
/// contains the line number and the content of the first ill-formed line and
/// the reason why ill-formed.
///
/// ## Args
///
/// - `file_reader`
///   - A buffered reader of the file expected to be checked for format.
///
/// ## Returns
///
/// - `Ok(())`
///   - when no ill-formed line is found.
/// - `Err(message)`
///   - when reading the file fails.
///   - when a line exceeds 4096 bytes, excluding the trailing line feed.
///   - when a line contains NUL or is not valid UTF-8.
///   - when a setting line contains a non-ASCII whitespace such as U+3000.
///   - when a setting line has neither `=` nor a leading `-`.
///   - when the key is empty, contains whitespaces or is separated from the leading `-` by whitespaces.
///   - when the key contains repeated separators (`..`, `//`, `./`, `/.`).
///   - when the key contains `[` without a matching `]`.
///
/// ## Note
///
/// Lines are classified after stripping the leading whitespaces recognized by
/// `isspace` in the C locale. An empty line is a blank line, a line starting with
/// `#` or `;` is a comment line and any other line is a setting line.
///
/// Differences from procps sysctl:
///
/// - max length of line is 4096 bytes
///   - In sysctl, the buffer size is automatically expanded by `getline` (procps/src/sysctl.c 804).
///     But according to procps/src/sysctl.c line 83, 1053 and procfs, it could be inferred that
///     the limit is 4096 bytes.
///
/// - repeated separators are treated as errors
///   - In sysctl, those are treated as warning. But this checker treats as error to
///     avoid the path traversal attacks.
///
/// - the case there is no corresponding "]" for "[" in a `key` is treated as error
///   - sysctl do nothing. It is unhelpful. To make more friendly, tiny message is displayed.
///
/// - the case there is wide whitespace in a setting line is treated as error
///   - sysctl do nothing. Comment lines may contain wide whitespaces.
///
/// - Only UTF-8 is acceptable
///   - No Shift_JIS, EUC_JP, please.
///
/// - No length-based skipping
///   - sysctl silently skips lines shorter than 2 bytes. This checker checks them too,
///     so a line `a` is an error.
///
/// ## Examples
///
/// ```no_run
/// use std::fs::File;
/// use std::io::BufReader;
/// use sysctlconf_parser::check_format;
///
/// let file_reader = BufReader::new(File::open("example.conf").expect("cannot open"));
/// match check_format(file_reader) {
///     Ok(()) => {
///         println!("the file format is valid.")
///     }
///     Err(message) => {
///         println!("{message}")
///     }
/// }
/// ```
pub fn check_format(mut file_reader: impl BufRead) -> Result<(), String> {
    let mut buf: Vec<u8> = Vec::with_capacity(MAX_LINE_LENGTH + 1);
    let mut line_number: usize = 0;
    loop {
        buf.clear();
        // read at most one byte more than the limit, so that an extremely long line
        // is not loaded into memory entirely.
        let read_size = (&mut file_reader)
            .take(MAX_LINE_LENGTH as u64 + 1)
            .read_until(b'\n', &mut buf)
            .map_err(|err| format!("line {}: failed to read: {err}", line_number + 1))?;
        if read_size == 0 {
            return Ok(());
        }
        line_number += 1;

        let line = buf.strip_suffix(b"\n").unwrap_or(&buf);
        if line.len() > MAX_LINE_LENGTH {
            return Err(format!("line {line_number}: {}", LineError::TooLong));
        }
        check_line(line).map_err(|reason| {
            format!(
                "line {line_number}: {reason}: {:?}",
                String::from_utf8_lossy(line)
            )
        })?;
    }
}

/// Check a single line, which does not include the trailing line feed.
///
/// ## Args
///
/// - `line`
///   - Bytes of the line without the trailing line feed.
///
/// ## Returns
///
/// - `Ok(())`
///   - when the line is a blank line, a comment line or a well-formed setting line.
/// - `Err(LineError)`
///   - when the line is ill-formed. The variant tells the reason.
///
/// ## Examples
///
/// ```ignore
/// assert_eq!(check_line(b"net.ipv4.ip_forward = 1"), Ok(()));
/// assert_eq!(check_line(b"a"), Err(LineError::MissingEqual));
/// ```
fn check_line(line: &[u8]) -> Result<(), LineError> {
    if line.contains(&0) {
        // In sysctl, because `strlen` is used, the whole of following the NUL are ignored.
        // But in Rust, that still can be readable. To stop to load after NUL, return error.
        return Err(LineError::ContainsNul);
    }
    let line = std::str::from_utf8(line).map_err(|_| LineError::InvalidUtf8)?;

    let content = line.trim_start_matches(C_WHITESPACES);
    if content.is_empty() || content.starts_with(['#', ';']) {
        return Ok(());
    }
    if content.chars().any(|c| c.is_whitespace() && !c.is_ascii()) {
        return Err(LineError::NonAsciiWhitespace);
    }

    // when the line contains "=", the entire part following "=" is treated as value.
    // when the line does not contain "=", check the leftmost char is "-".
    // if true, the line is for `glob_exclude`. Otherwise ill-formed.
    // See: procps/src/sysctl.c line 688 - 699
    let key = match content.split_once('=') {
        Some((key, _value)) => key,
        None if content.starts_with('-') => content,
        None => return Err(LineError::MissingEqual),
    };
    let key = key.strip_prefix('-').unwrap_or(key);
    let key = key.trim_end_matches(C_WHITESPACES);

    if key.is_empty() {
        return Err(LineError::EmptyKey);
    }
    if key.starts_with(C_WHITESPACES) {
        return Err(LineError::WhitespaceAfterHyphen);
    }
    if key.contains(C_WHITESPACES) {
        return Err(LineError::WhitespaceInKey);
    }
    if REPEATED_SEPARATORS.iter().any(|sep| key.contains(sep)) {
        // See: procps/src/sysctl.c line 130 - 152
        return Err(LineError::RepeatedSeparator);
    }
    if has_unclosed_bracket(key) {
        return Err(LineError::UnclosedBracket);
    }
    Ok(())
}

/// Check whether `key` contains `[` without a matching `]`, following the bracket
/// expression rule of `glob(3)` and `fnmatch(3)`.
///
/// ## Args
///
/// - `key`
///   - The key of a setting line.
///
/// ## Returns
///
/// - `true`
///   - when a `[` has no matching `]`.
/// - `false`
///   - when all `[` have matching `]`, or `key` has no `[`.
///
/// ## Note
///
/// A `]` right after `[`, `[!` or `[^` is a member of the bracket expression,
/// not its end. So `[]` and `[!]` are unclosed, and `[]]` is closed.
///
/// ## Examples
///
/// ```ignore
/// assert!(!has_unclosed_bracket("net.ipv4.conf.[el]*.rp_filter"));
/// assert!(has_unclosed_bracket("net.ipv4.conf.[el*.rp_filter"));
/// ```
fn has_unclosed_bracket(key: &str) -> bool {
    // `[`, `]`, `!` and `^` are ASCII, and never appear inside a multibyte UTF-8 sequence.
    let bytes = key.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'[' {
            index += 1;
            continue;
        }
        let mut member = index + 1;
        if matches!(bytes.get(member), Some(b'!' | b'^')) {
            member += 1;
        }
        if bytes.get(member) == Some(&b']') {
            member += 1;
        }
        match bytes[member..].iter().position(|&b| b == b']') {
            Some(offset) => index = member + offset + 1,
            None => return true,
        }
    }
    false
}

/// Tests for the format checker.
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    /// A reader that always fails, used to inject I/O errors.
    ///
    /// ## Examples
    ///
    /// ```ignore
    /// let result = check_format(BufReader::new(FailingReader));
    /// assert!(result.is_err());
    /// ```
    struct FailingReader;

    impl Read for FailingReader {
        /// Always return an I/O error.
        ///
        /// ## Args
        ///
        /// - `_buf`
        ///   - Unused.
        ///
        /// ## Returns
        ///
        /// - `Err(std::io::Error)`
        ///   - always.
        ///
        /// ## Examples
        ///
        /// ```ignore
        /// assert!(FailingReader.read(&mut [0u8; 8]).is_err());
        /// ```
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("injected error"))
        }
    }

    /// # Test case
    ///
    /// A file that contains all six setting patterns, slash-separated keys,
    /// comment lines and blank lines.
    ///
    /// ## Expected result
    ///
    /// `Ok(())` is returned.
    #[test]
    fn check_format_accepts_well_formed_file() {
        let input = "\
# comment
; comment

    # indented comment
net.ipv4.ip_forward = 1
-net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.*.rp_filter = 2
-net.ipv4.conf.lo.rp_filter
-net.ipv4.conf.docker*.rp_filter
net.ipv4.conf.eth0.rp_filter = 1
net/ipv4/tcp_syncookies = 1
kernel.core_pattern=|/usr/lib/systemd/systemd-coredump %P %u %g %s %t
";
        assert_eq!(check_format(input.as_bytes()), Ok(()));
    }

    /// # Test case
    ///
    /// An empty file.
    ///
    /// ## Expected result
    ///
    /// `Ok(())` is returned.
    #[test]
    fn check_format_accepts_empty_file() {
        assert_eq!(check_format("".as_bytes()), Ok(()));
    }

    /// # Test case
    ///
    /// A file whose lines end with CRLF.
    ///
    /// ## Expected result
    ///
    /// `Ok(())` is returned, because `\r` is stripped as whitespace like sysctl.
    #[test]
    fn check_format_accepts_crlf() {
        let input = "# comment\r\n\r\nkernel.sysrq = 1\r\n-kernel.foo\r\n";
        assert_eq!(check_format(input.as_bytes()), Ok(()));
    }

    /// # Test case
    ///
    /// A file in which the second and third lines are ill-formed.
    ///
    /// ## Expected result
    ///
    /// The message reports only the second line with its line number, reason and content.
    #[test]
    fn check_format_reports_first_ill_formed_line() {
        let input = "kernel.sysrq = 1\nkernel.foo\n= 1\n";
        assert_eq!(
            check_format(input.as_bytes()),
            Err("line 2: invalid syntax: missing '=': \"kernel.foo\"".to_string())
        );
    }

    /// # Test case
    ///
    /// The last line is ill-formed and has no trailing line feed.
    ///
    /// ## Expected result
    ///
    /// The last line is checked and reported.
    #[test]
    fn check_format_checks_last_line_without_line_feed() {
        let input = "kernel.sysrq = 1\na";
        assert_eq!(
            check_format(input.as_bytes()),
            Err("line 2: invalid syntax: missing '=': \"a\"".to_string())
        );
    }

    /// # Test case
    ///
    /// Lines of exactly 4096 bytes, with and without the trailing line feed.
    ///
    /// ## Expected result
    ///
    /// `Ok(())` is returned, because the line feed is not counted.
    #[test]
    fn check_format_accepts_line_of_max_length() {
        let line = format!("kernel.foo = {}", "x".repeat(MAX_LINE_LENGTH - 13));
        assert_eq!(line.len(), MAX_LINE_LENGTH);
        assert_eq!(check_format(format!("{line}\n").as_bytes()), Ok(()));
        assert_eq!(check_format(line.as_bytes()), Ok(()));
    }

    /// # Test case
    ///
    /// A line of 4097 bytes, with and without the trailing line feed.
    ///
    /// ## Expected result
    ///
    /// The message reports that the line exceeds 4096 bytes, without the content.
    #[test]
    fn check_format_rejects_too_long_line() {
        let line = format!("kernel.foo = {}", "x".repeat(MAX_LINE_LENGTH - 12));
        assert_eq!(line.len(), MAX_LINE_LENGTH + 1);
        let expected = Err("line 2: line exceeds 4096 bytes".to_string());
        assert_eq!(check_format(format!("# ok\n{line}\n").as_bytes()), expected);
        assert_eq!(check_format(format!("# ok\n{line}").as_bytes()), expected);
    }

    /// # Test case
    ///
    /// The reader returns an I/O error.
    ///
    /// ## Expected result
    ///
    /// The message reports the read failure.
    #[test]
    fn check_format_reports_io_error() {
        assert_eq!(
            check_format(BufReader::new(FailingReader)),
            Err("line 1: failed to read: injected error".to_string())
        );
    }

    /// # Test case
    ///
    /// Lines that are empty or consist only of C-locale whitespaces.
    ///
    /// ## Expected result
    ///
    /// All lines are accepted as blank lines.
    #[test]
    fn check_line_accepts_blank_lines() {
        for line in ["", " ", "\t", "\r", " \t\x0b\x0c\r"] {
            assert_eq!(check_line(line.as_bytes()), Ok(()), "{line:?}");
        }
    }

    /// # Test case
    ///
    /// Lines starting with `#` or `;`, including ones that contain wide whitespaces
    /// or would be ill-formed as setting lines.
    ///
    /// ## Expected result
    ///
    /// All lines are accepted as comment lines.
    #[test]
    fn check_line_accepts_comment_lines() {
        for line in [
            "#",
            ";",
            "  # indented",
            "#\u{3000}全角スペース",
            "; = no key",
        ] {
            assert_eq!(check_line(line.as_bytes()), Ok(()), "{line:?}");
        }
    }

    /// # Test case
    ///
    /// Setting lines of each pattern and with various values.
    ///
    /// ## Expected result
    ///
    /// All lines are accepted.
    #[test]
    fn check_line_accepts_setting_lines() {
        for line in [
            "kernel.sysrq = 1",
            "kernel.sysrq=1",
            "  kernel.sysrq = 1  ",
            "-kernel.sysrq = 1",
            "kernel.sysrq =",
            "net.ipv4.ip_local_port_range = 32768 60999",
            "kernel.foo = a=b",
            "kernel.foo = \"quoted\"",
            "kernel.foo = 日本語",
            "net/ipv4/ip_forward = 1",
            "net.ipv4.conf.*.rp_filter = 2",
            "net.ipv4.conf.e?h0.rp_filter = 2",
            "net.ipv4.conf.[el]*.rp_filter = 2",
            "-net.ipv4.conf.lo.rp_filter",
            "-net.ipv4.conf.lo.rp_filter  ",
            "-net.ipv4.conf.docker*.rp_filter",
        ] {
            assert_eq!(check_line(line.as_bytes()), Ok(()), "{line:?}");
        }
    }

    /// # Test case
    ///
    /// Lines that contain NUL.
    ///
    /// ## Expected result
    ///
    /// `LineError::ContainsNul` is returned, even for a comment line.
    #[test]
    fn check_line_rejects_nul() {
        for line in [b"kernel.foo = \0".as_slice(), b"# \0", b"\0"] {
            assert_eq!(check_line(line), Err(LineError::ContainsNul), "{line:?}");
        }
    }

    /// # Test case
    ///
    /// Lines that are not valid UTF-8, including Shift_JIS and EUC-JP encoded "あ".
    ///
    /// ## Expected result
    ///
    /// `LineError::InvalidUtf8` is returned, even for a comment line.
    #[test]
    fn check_line_rejects_invalid_utf8() {
        for line in [
            b"kernel.foo = \xff".as_slice(),
            b"# \x82\xa0",
            b"kernel.foo = \xa4\xa2",
        ] {
            assert_eq!(check_line(line), Err(LineError::InvalidUtf8), "{line:?}");
        }
    }

    /// # Test case
    ///
    /// Setting lines that contain non-ASCII whitespaces at the head, in the key and in the value.
    ///
    /// ## Expected result
    ///
    /// `LineError::NonAsciiWhitespace` is returned.
    #[test]
    fn check_line_rejects_non_ascii_whitespace() {
        for line in [
            "\u{3000}kernel.sysrq = 1",
            "\u{3000}",
            "kernel.sysrq\u{3000}= 1",
            "kernel.sysrq = 1\u{3000}",
            "kernel.sysrq =\u{a0}1",
            "-kernel.sysrq\u{3000}",
        ] {
            assert_eq!(
                check_line(line.as_bytes()),
                Err(LineError::NonAsciiWhitespace),
                "{line:?}"
            );
        }
    }

    /// # Test case
    ///
    /// Setting lines that have neither `=` nor a leading `-`, including a single character line.
    ///
    /// ## Expected result
    ///
    /// `LineError::MissingEqual` is returned.
    #[test]
    fn check_line_rejects_missing_equal() {
        for line in ["a", "kernel.sysrq 1", "  kernel.sysrq"] {
            assert_eq!(
                check_line(line.as_bytes()),
                Err(LineError::MissingEqual),
                "{line:?}"
            );
        }
    }

    /// # Test case
    ///
    /// Setting lines whose key is empty.
    ///
    /// ## Expected result
    ///
    /// `LineError::EmptyKey` is returned.
    #[test]
    fn check_line_rejects_empty_key() {
        for line in ["=", "= 1", "  = 1", "-", "- ", "-= 1", "- = 1"] {
            assert_eq!(
                check_line(line.as_bytes()),
                Err(LineError::EmptyKey),
                "{line:?}"
            );
        }
    }

    /// # Test case
    ///
    /// Setting lines that have whitespaces between the leading `-` and the key.
    ///
    /// ## Expected result
    ///
    /// `LineError::WhitespaceAfterHyphen` is returned.
    #[test]
    fn check_line_rejects_whitespace_after_hyphen() {
        for line in [
            "- kernel.sysrq = 1",
            "-\tkernel.sysrq = 1",
            "- kernel.sysrq",
        ] {
            assert_eq!(
                check_line(line.as_bytes()),
                Err(LineError::WhitespaceAfterHyphen),
                "{line:?}"
            );
        }
    }

    /// # Test case
    ///
    /// Setting lines whose key contains C-locale whitespaces.
    ///
    /// ## Expected result
    ///
    /// `LineError::WhitespaceInKey` is returned.
    #[test]
    fn check_line_rejects_whitespace_in_key() {
        for line in [
            "kernel .sysrq = 1",
            "kernel\t.sysrq = 1",
            "kernel.\x0bsysrq = 1",
            "-kernel. sysrq = 1",
            "-kernel. sysrq",
        ] {
            assert_eq!(
                check_line(line.as_bytes()),
                Err(LineError::WhitespaceInKey),
                "{line:?}"
            );
        }
    }

    /// # Test case
    ///
    /// Setting lines whose key contains `..`, `//`, `./` or `/.`.
    ///
    /// ## Expected result
    ///
    /// `LineError::RepeatedSeparator` is returned.
    #[test]
    fn check_line_rejects_repeated_separator() {
        for line in [
            "kernel..sysrq = 1",
            "kernel//sysrq = 1",
            "kernel./sysrq = 1",
            "kernel/.sysrq = 1",
            "../../etc/passwd = 1",
            "-net.ipv4..conf",
        ] {
            assert_eq!(
                check_line(line.as_bytes()),
                Err(LineError::RepeatedSeparator),
                "{line:?}"
            );
        }
    }

    /// # Test case
    ///
    /// Setting lines whose key contains `[` without a matching `]`.
    ///
    /// ## Expected result
    ///
    /// `LineError::UnclosedBracket` is returned.
    #[test]
    fn check_line_rejects_unclosed_bracket() {
        for line in ["net.ipv4.conf.[el*.rp_filter = 2", "-net.ipv4.conf.[lo"] {
            assert_eq!(
                check_line(line.as_bytes()),
                Err(LineError::UnclosedBracket),
                "{line:?}"
            );
        }
    }

    /// # Test case
    ///
    /// Keys whose brackets are all closed, or that have no `[`.
    ///
    /// ## Expected result
    ///
    /// `false` is returned.
    #[test]
    fn has_unclosed_bracket_returns_false_for_closed_brackets() {
        for key in [
            "net.ipv4.ip_forward",
            "net.ipv4.conf.[el]*.rp_filter",
            "net.ipv4.conf.[!l]o.rp_filter",
            "net.ipv4.conf.[^l]o.rp_filter",
            "net.[]]",
            "net.[!]]",
            "net.[a].[b]",
            "net.]",
            "日本[語]",
        ] {
            assert!(!has_unclosed_bracket(key), "{key:?}");
        }
    }

    /// # Test case
    ///
    /// Keys that have `[` without a matching `]`, including `[]` and `[!]` in which
    /// the `]` is a member of the bracket expression.
    ///
    /// ## Expected result
    ///
    /// `true` is returned.
    #[test]
    fn has_unclosed_bracket_returns_true_for_unclosed_brackets() {
        for key in [
            "[",
            "net.[el",
            "net.[]",
            "net.[!]",
            "net.[^]",
            "net.[a].[b",
            "[!",
        ] {
            assert!(has_unclosed_bracket(key), "{key:?}");
        }
    }

    /// # Test case
    ///
    /// Display every variant of `LineError`.
    ///
    /// ## Expected result
    ///
    /// Each variant is rendered as its reason message.
    #[test]
    fn line_error_display_messages() {
        let cases = [
            (LineError::TooLong, "line exceeds 4096 bytes"),
            (LineError::ContainsNul, "line contains NUL character"),
            (LineError::InvalidUtf8, "line is not valid UTF-8"),
            (
                LineError::NonAsciiWhitespace,
                "line contains non-ASCII whitespace",
            ),
            (LineError::MissingEqual, "invalid syntax: missing '='"),
            (LineError::EmptyKey, "key is empty"),
            (
                LineError::WhitespaceAfterHyphen,
                "whitespace between '-' and key",
            ),
            (LineError::WhitespaceInKey, "key contains whitespace"),
            (
                LineError::RepeatedSeparator,
                "key contains repeated separators",
            ),
            (
                LineError::UnclosedBracket,
                "key contains '[' without matching ']'",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
    }
}
