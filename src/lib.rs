//! A library that implements functions for parsing sysctl.conf compatible files.
//!
//! ## Note
//!
//! ### 時間がかかった理由について
//!
//! - 課題に **linuxのsysctl.confと同じ文法の任意のファイル** とあったためです
//!   - sysctl.conf の仕様は独立したドキュメントとしてまとめられていません
//!   - [sysctl](https://gitlab.com/procps-ng/procps.git) および [procfs](https://github.com/torvalds/linux/tree/master/fs/proc) から sysctl.conf のファイルフォーマットの仕様を読み解き、ファイルのパーサを実装しました
//!
//! ### 課題の進捗状況について
//!
//! - 課題 1/2
//!   - known bugs を除いて実装しています
//!   - [`check_format`] で指定されたファイルのフォーマットが sysctl.conf の仕様に沿っているかを確認します
//!   - [`load_sysctlconf`] で指定されたファイルを読み込み`BTreeMap` オブジェクトを返します
//!
//! - 課題 2/2
//!   - ほぼ実装できていません
//!   - 実装している処理
//!     - 設定ファイルの key の定義がユーザ定義スキーマ内に存在するかをチェックする処理
//!     - key に対応する value の型がユーザ定義スキーマの定義と一致するかをチェックする処理
//!       - ただし、除外ルール行は value が存在しないため key の確認のみ行う
//!
//! ## known bugs
//!
//! - glob パターンの範囲指定記法において `[9-1]` のように大 - 小の順で書かれた行が存在しても [`check_format`] はエラーを返さない
//! - 除外ルールは実質的に必ず glob パターンとして記述子なければならないが、glob パターンを含まない場合でも除外ルールとして扱ってしまう
//! - [`TypeValidator::validate`]
//!   - キーを完全一致検索してしまっているため glob パターンだった場合に正しく動作しない
#![forbid(missing_docs)]
#![forbid(rustdoc::missing_crate_level_docs)]
#![forbid(rustdoc::missing_doc_code_examples)]
#![deny(clippy::expect_used)]
#![deny(clippy::unwrap_used)]

use std::collections::{
    BTreeMap,
    BTreeSet, //
};
use std::io::{
    BufRead,
    Read, //
};

use globset::Glob;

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

/// Validator build from user defined schema
pub struct TypeValidator {
    constraints: BTreeMap<String, String>,
}

impl TypeValidator {
    /// Read a user define schema file and return a TypeValidator instance.
    ///
    /// ## Args
    ///
    /// - `file_path`
    ///   - a file path to the user define schema file
    ///
    /// ## Examples
    ///
    /// ```no_run
    /// use sysctlconf_parser::TypeValidator;
    ///
    /// let validator = TypeValidator::new("path/to/example.schema");
    /// ```
    pub fn new(file_path: &str) -> Self {
        let fileobj = match std::fs::File::open(file_path) {
            Ok(f) => f,
            Err(_) => panic!("can not open file"),
        };
        let reader = std::io::BufReader::new(fileobj);

        Self::load_schema(reader)
    }

    /// Check whether or not keys in .conf file are defined in use defined schema,
    /// and whether or not the value type of the key matches the user defined.
    ///
    /// For exclusion rule which case `value` is `None`, checking value type is
    /// omitted; only the existence of the `key` is verified.
    ///
    /// ## Args
    ///
    /// - `key`
    ///   - lvalue from .conf file
    /// - `value`
    ///   - rvalue from .conf file
    ///
    /// ## Returns
    ///
    /// - `true`
    ///   - the `key` is defined in the user defined schema and the value type is match definition.
    /// - `false`
    ///   - the `key` is not defined in the user defined schema
    ///   - the value type does not match the definition
    pub fn validate(&self, key: &str, value: Option<&str>) -> bool {
        match value {
            None => self.constraints.contains_key(key),
            Some(v) => {
                match self.constraints.get(key) {
                    Some(type_name) if type_name == "bool" => {
                        // Rust ではすべて小文字で "bool" と書かれていないと型変換パースに失敗する。
                        // "Bool" のような表記を許容するかどうか要検討.
                        v.parse::<bool>().is_ok()
                    }
                    Some(type_name) if type_name == "integer" => {
                        // 整数型の設定値の中で最大になりうるものはメモリ空間だと考えられる。
                        // Linux カーネルの最大仮想アドレス空間は 128 PiB だが、CPU が扱える仮想アドレス空間は
                        // 2 ^ 48 が上限なので i64 型ですべての設定値を管理可能と推測。
                        // (https://www.intel.co.jp/content/www/jp/ja/support/articles/000029063/processors/intel-xeon-processors.html)
                        v.parse::<i64>().is_ok()
                    }
                    Some(type_name) if type_name == "ipv4addr" => {
                        v.parse::<std::net::Ipv4Addr>().is_ok()
                    }
                    Some(type_name) if type_name == "ipv6addr" => {
                        v.parse::<std::net::Ipv6Addr>().is_ok()
                    }
                    Some(type_name) if type_name == "string" => {
                        // 使用不可能文字はこの関数より前に実行している `check_format` の他の処理で除外されている想定。
                        // 文字列の場合は新たに型変換パースをする必要はない。
                        true
                    }
                    _ => {
                        // the key is not defined in the user defined schema.
                        false
                    }
                }
            }
        }
    }

    /// Read user define schema
    fn load_schema(file_reader: impl BufRead) -> Self {
        // XXX WIP XXX
        TypeValidator {
            constraints: BTreeMap::new(),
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

/// Load a sysctl.conf compatible format file and return `BtreeMap` object.
///
/// ## Args
///
/// - `file_reader`
///   - A buffered reader of the file.
///
/// ## Returns
///
/// - `BTreeMap<key, value>`
///   - A btree map object that saves lvalue as `key` and rvalue as `value`.
///
/// ## Examples
///
/// ```no_run
/// use std::fs::File;
/// use std::io::{
///     BufReader,
///     Seek, //
/// };
/// use sysctlconf_parser::{
///     check_format,
///     load_sysctlconf,
/// };
///
/// let mut file_reader = BufReader::new(File::open("example.conf").expect("cannot open"));
/// let config = match check_format(&mut file_reader) {
///     Ok(()) => {
///         file_reader.rewind().unwrap();
///         load_sysctlconf(file_reader)
///     }
///     _ => panic!("Error!")
/// };
/// ```
pub fn load_sysctlconf(file_reader: impl BufRead) -> BTreeMap<String, String> {
    let mut candidates = BTreeMap::new();
    let mut excludes = BTreeSet::new();

    for line in file_reader.lines() {
        let content = match line {
            Ok(v) => v.trim_start_matches(C_WHITESPACES).to_owned(),
            _ => {
                // Never comes here if `check_format` passed.
                panic!("Check format before loading file.");
            }
        };
        if content.is_empty() || content.starts_with(['#', ';']) {
            continue;
        }

        match content.split_once('=') {
            Some((mut key, value)) => {
                key = key.trim_matches(C_WHITESPACES);
                candidates.insert(key.to_owned(), value.trim_matches(C_WHITESPACES).to_owned());
            }
            None if content.starts_with('-') => {
                // line that does not contain '=' and starts with '-' is used for excluding.
                // See procps/src/sysctl.c line 661 - 662
                let rule = match content.strip_prefix('-') {
                    Some(v) => v.trim_matches(C_WHITESPACES).to_owned(),
                    _ => {
                        // Never come here because '-' was checked before stripping.
                        panic!("Unexpected changes were inserted.");
                    }
                };
                excludes.insert(rule);
            }
            _ => {
                // Never comes here if `check_format` passed.
                panic!("Check format before loading file.");
            }
        }
    }

    let mut ret = BTreeMap::new();
    for (key, value) in candidates {
        // sysctl applies exclusions regardless of their position in the file.
        if !is_excluded(&key, &excludes) {
            ret.insert(key, value);
        }
    }
    ret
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

/// Check whether the key is included in the exclusion list and return the result.
///
/// ## Args
///
/// - `key`
///   - A reference to a lvalue from a line of sysctl.conf compatible file.
/// - `excludes`
///   - A reference to a BTreeSet that contains strings and globbing patterns to be excluded.
///
/// ## Returns
///
/// - `true`
///   - If the `key` matches a string or globbing pattern in `excludes`.
/// - `false`
///   - If the `key` does not match any string or globbing pattern in `excludes`.
///
/// ## Examples
///
/// ```ignore
/// use std::collections::BTreeSet;
///
/// let mut excludes = BTreeSet::new();
/// excludes.insert("example.foo.bar".to_string());
/// excludes.insert("net.ipv4.conf.docker*.rp_filter".to_string());
///
/// assert!(!is_excluded("kernel.sysrq", &excludes));
/// assert!(is_excluded("example.foo.bar", &excludes));
/// ```
fn is_excluded(key: &str, excludes: &BTreeSet<String>) -> bool {
    for entry in excludes {
        // sysctl recognizes the string as a globbing pattern only when it contains
        // one or more of the characters '*', '?', '['.
        // See: procps/src/sysctl.c at line 101
        if entry.contains(['*', '?', '[']) {
            // `fnmatch(3)` treats '{' and '}' as regular characters but globset crate treats them as
            // alternate "or" globs. So escaping is needed to absorb this difference.
            let escaped_entry = entry.replace("{", "[{]").replace("}", "[}]");

            let matcher = match Glob::new(escaped_entry.as_str()) {
                Ok(glob) => glob.compile_matcher(),
                _ => {
                    // Never come here if `check_format` passed.
                    panic!("Check format before loading file.");
                }
            };
            if matcher.is_match(key) {
                return true;
            }
        } else {
            // exact match
            if key == entry {
                return true;
            }
        }
    }

    // the specified `key` does not match any strings or globbing pattern in `excludes`.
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

    /// Build a `BTreeMap<String, String>` from pairs of string slices.
    ///
    /// ## Args
    ///
    /// - `pairs`
    ///   - Pairs of a key and a value.
    ///
    /// ## Returns
    ///
    /// - `BTreeMap<String, String>`
    ///   - A map that contains all of `pairs`.
    ///
    /// ## Examples
    ///
    /// ```ignore
    /// let expected = map(&[("kernel.sysrq", "1")]);
    /// ```
    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    /// Build a `BTreeSet<String>` from string slices.
    ///
    /// ## Args
    ///
    /// - `entries`
    ///   - Strings or globbing patterns to be excluded.
    ///
    /// ## Returns
    ///
    /// - `BTreeSet<String>`
    ///   - A set that contains all of `entries`.
    ///
    /// ## Examples
    ///
    /// ```ignore
    /// let excludes = set(&["net.ipv4.conf.docker*.rp_filter"]);
    /// ```
    fn set(entries: &[&str]) -> BTreeSet<String> {
        entries.iter().map(|entry| entry.to_string()).collect()
    }

    /// # Test case
    ///
    /// An empty file.
    ///
    /// ## Expected result
    ///
    /// An empty map is returned.
    #[test]
    fn load_sysctlconf_returns_empty_map_for_empty_file() {
        assert_eq!(load_sysctlconf("".as_bytes()), map(&[]));
    }

    /// # Test case
    ///
    /// A file that contains only comment lines and blank lines.
    ///
    /// ## Expected result
    ///
    /// An empty map is returned.
    #[test]
    fn load_sysctlconf_skips_comment_and_blank_lines() {
        let input = "# comment\n; comment\n\n  \t\n   # indented = comment\n";
        assert_eq!(load_sysctlconf(input.as_bytes()), map(&[]));
    }

    /// # Test case
    ///
    /// Setting lines with various whitespaces around the key and the value,
    /// a value containing spaces or `=`, and an empty value.
    ///
    /// ## Expected result
    ///
    /// Keys and values are stored with the surrounding whitespaces stripped,
    /// and the whole part after the first `=` is the value.
    #[test]
    fn load_sysctlconf_loads_key_value_pairs() {
        let input = "\
kernel.sysrq = 1
  vm.swappiness=10
\tnet.core.somaxconn =\t4096
net.ipv4.ip_local_port_range = 32768 60999
kernel.foo = a=b
kernel.bar =
";
        assert_eq!(
            load_sysctlconf(input.as_bytes()),
            map(&[
                ("kernel.sysrq", "1"),
                ("vm.swappiness", "10"),
                ("net.core.somaxconn", "4096"),
                ("net.ipv4.ip_local_port_range", "32768 60999"),
                ("kernel.foo", "a=b"),
                ("kernel.bar", ""),
            ])
        );
    }

    /// # Test case
    ///
    /// A file whose lines end with CRLF, and the last line has no line feed.
    ///
    /// ## Expected result
    ///
    /// `\r` is not included in the values, and the last line is loaded.
    #[test]
    fn load_sysctlconf_strips_crlf_and_loads_last_line() {
        let input = "kernel.sysrq = 1\r\nvm.swappiness = 10";
        assert_eq!(
            load_sysctlconf(input.as_bytes()),
            map(&[("kernel.sysrq", "1"), ("vm.swappiness", "10")])
        );
    }

    /// # Test case
    ///
    /// The same key is set twice.
    ///
    /// ## Expected result
    ///
    /// The last value wins, as sysctl writes settings in order.
    #[test]
    fn load_sysctlconf_last_value_wins_for_duplicate_keys() {
        let input = "kernel.sysrq = 1\nkernel.sysrq = 0\n";
        assert_eq!(
            load_sysctlconf(input.as_bytes()),
            map(&[("kernel.sysrq", "0")])
        );
    }

    /// # Test case
    ///
    /// A setting line whose key is a globbing pattern.
    ///
    /// ## Expected result
    ///
    /// The globbing pattern is stored as the key without expansion.
    #[test]
    fn load_sysctlconf_keeps_glob_key() {
        let input = "net.ipv4.conf.*.rp_filter = 2\n";
        assert_eq!(
            load_sysctlconf(input.as_bytes()),
            map(&[("net.ipv4.conf.*.rp_filter", "2")])
        );
    }

    /// # Test case
    ///
    /// An exclusion line `-key` followed by setting lines of the key, written with and
    /// without whitespaces around `=`.
    ///
    /// ## Expected result
    ///
    /// The excluded key is not loaded, and the other key is loaded.
    #[test]
    fn load_sysctlconf_excludes_exact_key() {
        for input in [
            "-kernel.foo\nkernel.foo=1\nkernel.bar=2\n",
            "-kernel.foo\nkernel.foo = 1\nkernel.bar = 2\n",
        ] {
            assert_eq!(
                load_sysctlconf(input.as_bytes()),
                map(&[("kernel.bar", "2")]),
                "{input:?}"
            );
        }
    }

    /// # Test case
    ///
    /// An exclusion line with a globbing pattern followed by setting lines.
    ///
    /// ## Expected result
    ///
    /// Only the keys that do not match the pattern are loaded.
    #[test]
    fn load_sysctlconf_excludes_keys_matching_glob() {
        let input = "\
-net.ipv4.conf.docker*.rp_filter
net.ipv4.conf.docker0.rp_filter = 1
net.ipv4.conf.eth0.rp_filter = 1
";
        assert_eq!(
            load_sysctlconf(input.as_bytes()),
            map(&[("net.ipv4.conf.eth0.rp_filter", "1")])
        );
    }

    /// # Test case
    ///
    /// An exclusion line that has trailing whitespaces, which `check_format` accepts.
    ///
    /// ## Expected result
    ///
    /// The trailing whitespaces are not part of the excluded key, so the key is excluded.
    #[test]
    fn load_sysctlconf_strips_trailing_whitespace_of_exclusion_line() {
        let input = "-kernel.foo  \nkernel.foo=1\n";
        assert_eq!(load_sysctlconf(input.as_bytes()), map(&[]));
    }

    /// # Test case
    ///
    /// The reader returns an I/O error.
    ///
    /// ## Expected result
    ///
    /// It panics, because the file must be checked by `check_format` beforehand.
    #[test]
    #[should_panic(expected = "Check format before loading file.")]
    fn load_sysctlconf_panics_on_io_error() {
        load_sysctlconf(BufReader::new(FailingReader));
    }

    /// # Test case
    ///
    /// A file that contains a line which has neither `=` nor a leading `-`.
    ///
    /// ## Expected result
    ///
    /// It panics, because the file must be checked by `check_format` beforehand.
    #[test]
    #[should_panic(expected = "Check format before loading file.")]
    fn load_sysctlconf_panics_on_ill_formed_line() {
        load_sysctlconf("kernel.sysrq = 1\nkernel.foo\n".as_bytes());
    }

    /// # Test case
    ///
    /// An empty exclusion list.
    ///
    /// ## Expected result
    ///
    /// `false` is returned.
    #[test]
    fn is_excluded_returns_false_for_empty_excludes() {
        assert!(!is_excluded("kernel.sysrq", &set(&[])));
    }

    /// # Test case
    ///
    /// Entries without globbing characters, compared with the same key, a longer key,
    /// a shorter key and a key in which `.` is replaced.
    ///
    /// ## Expected result
    ///
    /// Only the same key matches, because the entries are compared exactly.
    #[test]
    fn is_excluded_matches_exact_entry() {
        let excludes = set(&["kernel.foo", "kernel.bar"]);
        assert!(is_excluded("kernel.foo", &excludes));
        assert!(is_excluded("kernel.bar", &excludes));
        for key in ["kernel.foobar", "kernel.fo", "kernel_foo", "kernel.baz"] {
            assert!(!is_excluded(key, &excludes), "{key:?}");
        }
    }

    /// # Test case
    ///
    /// An entry with `*`, compared with keys that match, that do not match,
    /// and that match only partially.
    ///
    /// ## Expected result
    ///
    /// `*` matches any string including `.` and `/`, and the whole key must match the pattern.
    #[test]
    fn is_excluded_matches_star() {
        let excludes = set(&["net.ipv4.conf.docker*.rp_filter"]);
        for key in [
            "net.ipv4.conf.docker0.rp_filter",
            "net.ipv4.conf.docker.rp_filter",
            "net.ipv4.conf.docker.a.b.rp_filter",
        ] {
            assert!(is_excluded(key, &excludes), "{key:?}");
        }
        for key in [
            "net.ipv4.conf.eth0.rp_filter",
            "net.ipv4.conf.docker0.rp_filter.x",
            "x.net.ipv4.conf.docker0.rp_filter",
        ] {
            assert!(!is_excluded(key, &excludes), "{key:?}");
        }
        assert!(is_excluded("net/ipv4/conf/all", &set(&["net/*"])));
    }

    /// # Test case
    ///
    /// An entry with `?`.
    ///
    /// ## Expected result
    ///
    /// `?` matches exactly one character.
    #[test]
    fn is_excluded_matches_question_mark() {
        let excludes = set(&["net.ipv4.conf.eth?.rp_filter"]);
        assert!(is_excluded("net.ipv4.conf.eth0.rp_filter", &excludes));
        for key in [
            "net.ipv4.conf.eth.rp_filter",
            "net.ipv4.conf.eth10.rp_filter",
        ] {
            assert!(!is_excluded(key, &excludes), "{key:?}");
        }
    }

    /// # Test case
    ///
    /// Entries with bracket expressions, including negations by `!` and `^`.
    ///
    /// ## Expected result
    ///
    /// A bracket expression matches one character in (or not in, when negated) the set.
    #[test]
    fn is_excluded_matches_bracket_expression() {
        let excludes = set(&["net.ipv4.conf.[el]*.rp_filter"]);
        assert!(is_excluded("net.ipv4.conf.eth0.rp_filter", &excludes));
        assert!(is_excluded("net.ipv4.conf.lo.rp_filter", &excludes));
        assert!(!is_excluded("net.ipv4.conf.docker0.rp_filter", &excludes));

        for excludes in [set(&["kernel.[!l]o"]), set(&["kernel.[^l]o"])] {
            assert!(is_excluded("kernel.xo", &excludes), "{excludes:?}");
            assert!(!is_excluded("kernel.lo", &excludes), "{excludes:?}");
        }
    }

    /// # Test case
    ///
    /// Entries with a bracket expression whose first member is `]`, which `check_format` accepts.
    ///
    /// ## Expected result
    ///
    /// It does not panic, and `]` is treated as a member like `fnmatch(3)`.
    #[test]
    fn is_excluded_matches_bracket_with_close_bracket_member() {
        assert!(is_excluded("kernel.]", &set(&["kernel.[]]"])));
        assert!(is_excluded("kernel.a", &set(&["kernel.[!]]"])));
        assert!(!is_excluded("kernel.]", &set(&["kernel.[!]]"])));
    }

    /// # Test case
    ///
    /// Entries with `{` and `}`, which `check_format` accepts and `fnmatch(3)` treats literally.
    ///
    /// ## Expected result
    ///
    /// It does not panic, and `{` and `}` are not treated as alternation.
    #[test]
    fn is_excluded_treats_braces_literally() {
        let excludes = set(&["kernel.{a,b}*"]);
        assert!(is_excluded("kernel.{a,b}1", &excludes));
        assert!(!is_excluded("kernel.a1", &excludes));

        assert!(is_excluded("kernel.{ab", &set(&["kernel.{a*"])));
    }

    /// # Test case
    ///
    /// Multiple entries mixing exact strings and globbing patterns.
    ///
    /// ## Expected result
    ///
    /// `true` is returned when any of the entries matches.
    #[test]
    fn is_excluded_matches_any_entry() {
        let excludes = set(&["kernel.sysrq", "net.ipv4.conf.docker*.rp_filter"]);
        assert!(is_excluded("kernel.sysrq", &excludes));
        assert!(is_excluded("net.ipv4.conf.docker0.rp_filter", &excludes));
        assert!(!is_excluded("vm.swappiness", &excludes));
    }

    /// # Test case
    ///
    /// Exclusion lines placed after the setting lines they exclude.
    ///
    /// ## Expected result
    ///
    /// The keys are excluded regardless of the order, like sysctl.
    #[test]
    fn load_sysctlconf_excludes_regardless_of_order() {
        let input = "\
kernel.foo = 1
net.ipv4.conf.docker0.rp_filter = 2
kernel.bar = 3
-kernel.foo
-net.ipv4.conf.docker*.rp_filter
";
        assert_eq!(
            load_sysctlconf(input.as_bytes()),
            map(&[("kernel.bar", "3")])
        );
    }
}
