//! sysctlconf_parser - A parser sysctl.conf and its compatible files.
//!
//! ## Description
//!
//! Reads `sysctl.conf` and files with the same format, then outputs a JSON string.
//!
//! ## Options
//!
//! ### `-v` | `--version`
//!
//! Display the commit hash and dirty state.
//!
//! ### `-i` | `--input`
//!
//! Specify an input file.
//!
//! ### `-o` | `--output`
//!
//! Specify an output file or `"stdout"`.
//!
//! ### `-c` | `--check`
//!
//! Only check the format. When this options is specified, `-o` and `--output` are ignored.
//!
//! ### `-h` | `--help`
//!
//! Display help.
//!
//! ## Terminate Code
//!
//! ### `EX_OK(0)`
//!
//! Successful termination
//!
//! ### `EX_USAGE(64)`
//!
//! Command line usage error. Such like no input file specified.
//!
//! ### `EX_DATAERR(65)`
//!
//! Data format error.
//!
//! ### `EX_IOERR(74)`
//!
//! Input / output error. Such like the specified file not found.
//!
//! ### Usage example
//!
//! 1. Only check the format
//!
//! ```sh
//! sysctlconf_parser --input /etc/sysctl.d/example.conf --check
//! ```
//!
//! 2. Output JSON string to stdout based on a file
//!
//! ```sh
//! sysctlconf_parser --input /path/to/the/file/example.conf --output stdout
//! ```
//!
//! 3. Display version
//!
//! ```sh
//! sysctlconf_parser --version
//! ```
#![forbid(missing_docs)]
#![forbid(rustdoc::missing_crate_level_docs)]
#![forbid(rustdoc::missing_doc_code_examples)]
#![deny(clippy::expect_used)]
#![deny(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{
    self,
    BufWriter,
    Write, //
};
use std::path::PathBuf;
use std::process::ExitCode;

use sysctlconf_parser::{
    check_format,
    load_sysctlconf, //
};

/// Commit hash embedded by the build script.
static GIT_COMMIT_HASH: &str = env!("GIT_COMMIT_HASH");
/// Dirty state of the workspace embedded by the build script.
static WORKSPACE_DIRTY_FLAG: &str = env!("WORKSPACE_DIRTY_FLAG");

/// Termination codes.
/// See: /usr/include/sysexits.h
/// Successful termination.
const EX_OK: u8 = 0;
/// Command line usage error.
const EX_USAGE: u8 = 64;
/// Data format error.
const EX_DATAERR: u8 = 65;
/// Input / output error.
const EX_IOERR: u8 = 74;

/// Name of the command used in messages.
const COMMAND_NAME: &str = "sysctlconf_parser";

/// Help message displayed by `-h` or `--help`.
const HELP: &str = "\
Usage: sysctlconf_parser --input <FILE> (--output <FILE|stdout> | --check)

Reads sysctl.conf and files with the same format, then outputs a JSON string.

Options:
  -i, --input <FILE>    Specify an input file.
  -o, --output <FILE>   Specify an output file or \"stdout\".
  -c, --check           Only check the format. --output is ignored.
  -v, --version         Display the commit hash and dirty state.
  -h, --help            Display help.
";

/// Destination of the JSON string.
#[derive(Debug, PartialEq, Eq)]
enum Output {
    /// The standard output, specified by `"stdout"`.
    Stdout,
    /// A file.
    File(PathBuf),
}

/// Operation determined by the command line arguments.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    /// Display help.
    Help,
    /// Display the commit hash and dirty state.
    Version,
    /// Only check the format of `input`.
    Check {
        /// The input file.
        input: PathBuf,
    },
    /// Convert `input` into a JSON string and write it to `output`.
    Convert {
        /// The input file.
        input: PathBuf,
        /// The destination of the JSON string.
        output: Output,
    },
}

/// Entry point. Parse the command line arguments, execute the command and
/// terminate with the exit code described in the crate document.
///
/// ## Examples
///
/// ```sh
/// sysctlconf_parser --input /etc/sysctl.d/example.conf --check
/// ```
fn main() -> ExitCode {
    let code = match parse_args(std::env::args_os().skip(1)) {
        Ok(command) => execute(command, &mut io::stdout().lock(), &mut io::stderr().lock()),
        Err(message) => {
            eprintln!("{COMMAND_NAME}: {message}");
            eprintln!("Try '{COMMAND_NAME} --help' for more information.");
            EX_USAGE
        }
    };
    ExitCode::from(code)
}

/// Parse the command line arguments, excluding the command name.
///
/// ## Args
///
/// - `args`
///   - The command line arguments without the command name.
///
/// ## Returns
///
/// - `Ok(Command)`
///   - `Command::Help` when `-h` or `--help` is specified, regardless of the other options.
///   - `Command::Version` when `-v` or `--version` is specified without `-h` and `--help`.
///   - `Command::Check` when `-c` or `--check` is specified with an input file.
///   - `Command::Convert` when an input file and an output are specified.
/// - `Err(message)`
///   - when an unknown option or a positional argument is specified.
///   - when `-i`, `--input`, `-o` or `--output` has no value.
///   - when `-i`, `--input`, `-o` or `--output` is specified more than once.
///   - when no input file is specified.
///   - when no output is specified without `-c` and `--check`.
///
/// ## Note
///
/// The value of an option is given as the next argument (`--input FILE`) or,
/// for long options, after `=` (`--input=FILE`).
///
/// ## Examples
///
/// ```ignore
/// let args = ["--input", "a.conf", "--check"].map(OsString::from);
/// assert_eq!(parse_args(args), Ok(Command::Check { input: PathBuf::from("a.conf") }));
/// ```
fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut args = args.into_iter();
    let mut input: Option<PathBuf> = None;
    let mut output: Option<OsString> = None;
    let mut check = false;
    let mut help = false;
    let mut version = false;

    while let Some(arg) = args.next() {
        let Some(arg_str) = arg.to_str() else {
            return Err(format!("unexpected argument: {arg:?}"));
        };
        let (name, inline_value) = match arg_str.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(OsString::from(value))),
            _ => (arg_str, None),
        };
        match name {
            "-h" | "--help" if inline_value.is_none() => help = true,
            "-v" | "--version" if inline_value.is_none() => version = true,
            "-c" | "--check" if inline_value.is_none() => check = true,
            "-i" | "--input" => {
                let value = take_value(name, inline_value, &mut args)?;
                if input.replace(PathBuf::from(value)).is_some() {
                    return Err(format!("{name} is specified more than once"));
                }
            }
            "-o" | "--output" => {
                let value = take_value(name, inline_value, &mut args)?;
                if output.replace(value).is_some() {
                    return Err(format!("{name} is specified more than once"));
                }
            }
            _ if arg_str.starts_with('-') => return Err(format!("unknown option: {arg_str}")),
            _ => return Err(format!("unexpected argument: {arg_str}")),
        }
    }

    if help {
        return Ok(Command::Help);
    }
    if version {
        return Ok(Command::Version);
    }
    let input = input.ok_or("no input file specified")?;
    if check {
        return Ok(Command::Check { input });
    }
    let output = match output {
        Some(value) if value == "stdout" => Output::Stdout,
        Some(value) => Output::File(PathBuf::from(value)),
        None => return Err("no output specified".to_string()),
    };
    Ok(Command::Convert { input, output })
}

/// Take the value of an option from `inline_value` or the next argument.
///
/// ## Args
///
/// - `name`
///   - The option name used in the error message.
/// - `inline_value`
///   - The value given after `=`, if any.
/// - `args`
///   - The remaining command line arguments.
///
/// ## Returns
///
/// - `Ok(OsString)`
///   - when the value is found.
/// - `Err(message)`
///   - when the value is empty or missing.
///
/// ## Examples
///
/// ```ignore
/// let mut args = [OsString::from("a.conf")].into_iter();
/// assert_eq!(take_value("--input", None, &mut args), Ok(OsString::from("a.conf")));
/// ```
fn take_value(
    name: &str,
    inline_value: Option<OsString>,
    args: &mut impl Iterator<Item = OsString>,
) -> Result<OsString, String> {
    match inline_value.or_else(|| args.next()) {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err(format!("{name} requires a value")),
    }
}

/// Execute `command` and return the exit code.
///
/// ## Args
///
/// - `command`
///   - The command to be executed.
/// - `stdout`
///   - The writer used as the standard output.
/// - `stderr`
///   - The writer used as the standard error.
///
/// ## Returns
///
/// - `EX_OK`
///   - when the command succeeds.
/// - `EX_DATAERR`
///   - when the input file is ill-formed.
/// - `EX_IOERR`
///   - when reading the input file or writing the output fails.
///
/// ## Examples
///
/// ```ignore
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// assert_eq!(execute(Command::Help, &mut out, &mut err), EX_OK);
/// ```
fn execute(command: Command, stdout: &mut impl Write, stderr: &mut impl Write) -> u8 {
    let result = match command {
        Command::Help => stdout
            .write_all(HELP.as_bytes())
            .map_err(|err| (EX_IOERR, err.to_string())),
        Command::Version => display_version(stdout).map_err(|err| (EX_IOERR, err.to_string())),
        Command::Check { input } => load(&input).map(|_| ()),
        Command::Convert { input, output } => load(&input).and_then(|config| match output {
            Output::Stdout => write_json(&config, &mut *stdout)
                .map_err(|err| (EX_IOERR, format!("stdout: {err}"))),
            Output::File(path) => File::create(&path)
                .and_then(|file| write_json(&config, BufWriter::new(file)))
                .map_err(|err| (EX_IOERR, format!("{}: {err}", path.display()))),
        }),
    };
    match result {
        Ok(()) => EX_OK,
        Err((code, message)) => {
            // nothing can be done if writing the error message fails.
            let _ = writeln!(stderr, "{COMMAND_NAME}: {message}");
            code
        }
    }
}

/// Read `input`, check its format and load it.
///
/// ## Args
///
/// - `input`
///   - The path of the input file.
///
/// ## Returns
///
/// - `Ok(BTreeMap<String, String>)`
///   - when the file is well-formed. Keys and values of the settings are contained.
/// - `Err((EX_IOERR, message))`
///   - when reading the file fails.
/// - `Err((EX_DATAERR, message))`
///   - when the file is ill-formed.
///
/// ## Note
///
/// The whole file is read into memory at once, so that `check_format` and
/// `load_sysctlconf` see the same content and no I/O error occurs while loading.
///
/// ## Examples
///
/// ```ignore
/// let config = load(Path::new("/etc/sysctl.conf"))?;
/// ```
fn load(input: &std::path::Path) -> Result<BTreeMap<String, String>, (u8, String)> {
    let content =
        std::fs::read(input).map_err(|err| (EX_IOERR, format!("{}: {err}", input.display())))?;
    check_format(content.as_slice())
        .map_err(|message| (EX_DATAERR, format!("{}: {message}", input.display())))?;
    Ok(load_sysctlconf(content.as_slice()))
}

/// Write `config` to `writer` as a JSON object followed by a line feed.
///
/// ## Args
///
/// - `config`
///   - Keys and values of the settings.
/// - `writer`
///   - The destination.
///
/// ## Returns
///
/// - `Ok(())`
///   - when the whole JSON string is written and flushed.
/// - `Err(io::Error)`
///   - when writing fails.
///
/// ## Examples
///
/// ```ignore
/// let mut out = Vec::new();
/// write_json(&BTreeMap::from([("kernel.sysrq".to_string(), "1".to_string())]), &mut out)?;
/// assert_eq!(out, b"{\"kernel.sysrq\":\"1\"}\n");
/// ```
fn write_json(config: &BTreeMap<String, String>, mut writer: impl Write) -> io::Result<()> {
    serde_json::to_writer(&mut writer, config)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

/// Display commit hash and dirty flag used to build command.
///
/// ## Args
///
/// - `writer`
///   - The destination.
///
/// ## Returns
///
/// - `Ok(())`
///   - when the version is written.
/// - `Err(io::Error)`
///   - when writing fails.
///
/// ## Examples
///
/// ```ignore
/// display_version(&mut io::stdout())?;
/// // Build with: a83abe4b0a43b1301be827732241f22ffb8af69d
/// // Dirty build: false
/// ```
fn display_version(writer: &mut impl Write) -> io::Result<()> {
    writeln!(writer, "Build with: {GIT_COMMIT_HASH}")?;
    writeln!(writer, "Dirty build: {WORKSPACE_DIRTY_FLAG}")
}

/// Tests for the command line interface.
#[cfg(test)]
mod tests {
    use super::*;

    /// Parse string slices as command line arguments.
    ///
    /// ## Args
    ///
    /// - `args`
    ///   - The command line arguments without the command name.
    ///
    /// ## Returns
    ///
    /// The result of `parse_args`.
    ///
    /// ## Examples
    ///
    /// ```ignore
    /// assert_eq!(parse(&["-h"]), Ok(Command::Help));
    /// ```
    fn parse(args: &[&str]) -> Result<Command, String> {
        parse_args(args.iter().map(OsString::from))
    }

    /// # Test case
    ///
    /// `-h` or `--help`, alone or with other options including invalid combinations.
    ///
    /// ## Expected result
    ///
    /// `Command::Help` is returned.
    #[test]
    fn parse_args_returns_help() {
        for args in [
            &["-h"][..],
            &["--help"],
            &["--version", "--help"],
            &["-i", "a.conf", "-c", "-h"],
        ] {
            assert_eq!(parse(args), Ok(Command::Help), "{args:?}");
        }
    }

    /// # Test case
    ///
    /// `-v` or `--version`, alone or with other options.
    ///
    /// ## Expected result
    ///
    /// `Command::Version` is returned.
    #[test]
    fn parse_args_returns_version() {
        for args in [&["-v"][..], &["--version"], &["-i", "a.conf", "--version"]] {
            assert_eq!(parse(args), Ok(Command::Version), "{args:?}");
        }
    }

    /// # Test case
    ///
    /// `-c` or `--check` with an input file, with and without an output.
    ///
    /// ## Expected result
    ///
    /// `Command::Check` is returned and the output is ignored.
    #[test]
    fn parse_args_returns_check() {
        let expected = Ok(Command::Check {
            input: PathBuf::from("a.conf"),
        });
        for args in [
            &["-i", "a.conf", "-c"][..],
            &["--check", "--input", "a.conf"],
            &["--input=a.conf", "--check", "--output", "out.json"],
        ] {
            assert_eq!(parse(args), expected, "{args:?}");
        }
    }

    /// # Test case
    ///
    /// An input file and `"stdout"` as the output, in short, long and `=` forms.
    ///
    /// ## Expected result
    ///
    /// `Command::Convert` with `Output::Stdout` is returned.
    #[test]
    fn parse_args_returns_convert_to_stdout() {
        let expected = Ok(Command::Convert {
            input: PathBuf::from("a.conf"),
            output: Output::Stdout,
        });
        for args in [
            &["-i", "a.conf", "-o", "stdout"][..],
            &["--output", "stdout", "--input", "a.conf"],
            &["--input=a.conf", "--output=stdout"],
        ] {
            assert_eq!(parse(args), expected, "{args:?}");
        }
    }

    /// # Test case
    ///
    /// An input file and a file as the output.
    ///
    /// ## Expected result
    ///
    /// `Command::Convert` with `Output::File` is returned.
    #[test]
    fn parse_args_returns_convert_to_file() {
        assert_eq!(
            parse(&["-i", "a.conf", "-o", "./stdout.json"]),
            Ok(Command::Convert {
                input: PathBuf::from("a.conf"),
                output: Output::File(PathBuf::from("./stdout.json")),
            })
        );
    }

    /// # Test case
    ///
    /// Invalid command lines.
    ///
    /// ## Expected result
    ///
    /// `Err` with a message describing the reason is returned.
    #[test]
    fn parse_args_rejects_invalid_arguments() {
        for (args, expected) in [
            (&[][..], "no input file specified"),
            (&["-c"], "no input file specified"),
            (&["-o", "stdout"], "no input file specified"),
            (&["-i", "a.conf"], "no output specified"),
            (&["-i"], "-i requires a value"),
            (&["-i", "a.conf", "--output"], "--output requires a value"),
            (&["--input=", "-c"], "--input requires a value"),
            (
                &["-i", "a.conf", "-i", "b.conf"],
                "-i is specified more than once",
            ),
            (
                &["-i", "a", "-c", "--output=x", "-o", "y"],
                "-o is specified more than once",
            ),
            (&["-x"], "unknown option: -x"),
            (&["--check=yes"], "unknown option: --check=yes"),
            (&["-ic", "a.conf"], "unknown option: -ic"),
            (&["a.conf"], "unexpected argument: a.conf"),
        ] {
            assert_eq!(parse(args), Err(expected.to_string()), "{args:?}");
        }
    }

    /// # Test case
    ///
    /// An argument that is not valid UTF-8, as an option value and as an option.
    ///
    /// ## Expected result
    ///
    /// It is accepted as an option value, and rejected as an option.
    #[test]
    fn parse_args_handles_non_utf8_argument() {
        use std::os::unix::ffi::OsStringExt;

        let path = OsString::from_vec(b"\xff.conf".to_vec());
        assert_eq!(
            parse_args([OsString::from("-c"), OsString::from("-i"), path.clone()]),
            Ok(Command::Check {
                input: PathBuf::from(&path)
            })
        );
        assert!(parse_args([path]).is_err());
    }

    /// # Test case
    ///
    /// A map that contains characters to be escaped in JSON, and an empty map.
    ///
    /// ## Expected result
    ///
    /// A JSON object sorted by keys and followed by a line feed is written.
    #[test]
    fn write_json_writes_object_with_line_feed() {
        let config = BTreeMap::from([
            ("kernel.sysrq".to_string(), "1".to_string()),
            ("a.\"quoted\"".to_string(), "back\\slash\ttab".to_string()),
        ]);
        let mut out = Vec::new();
        assert!(write_json(&config, &mut out).is_ok());
        assert_eq!(
            String::from_utf8_lossy(&out),
            "{\"a.\\\"quoted\\\"\":\"back\\\\slash\\ttab\",\"kernel.sysrq\":\"1\"}\n"
        );

        let mut out = Vec::new();
        assert!(write_json(&BTreeMap::new(), &mut out).is_ok());
        assert_eq!(out, b"{}\n");
    }

    /// # Test case
    ///
    /// Display the version.
    ///
    /// ## Expected result
    ///
    /// The commit hash and the dirty state embedded at build time are written.
    #[test]
    fn display_version_writes_commit_hash_and_dirty_state() {
        let mut out = Vec::new();
        assert!(display_version(&mut out).is_ok());
        assert_eq!(
            String::from_utf8_lossy(&out),
            format!("Build with: {GIT_COMMIT_HASH}\nDirty build: {WORKSPACE_DIRTY_FLAG}\n")
        );
    }

    /// # Test case
    ///
    /// Execute `Command::Help`.
    ///
    /// ## Expected result
    ///
    /// The help is written to the standard output and `EX_OK` is returned.
    #[test]
    fn execute_help() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(execute(Command::Help, &mut out, &mut err), EX_OK);
        assert_eq!(out, HELP.as_bytes());
        assert!(err.is_empty());
    }

    /// # Test case
    ///
    /// Execute `Command::Check` with an input file that does not exist.
    ///
    /// ## Expected result
    ///
    /// An error is written to the standard error and `EX_IOERR` is returned.
    #[test]
    fn execute_reports_missing_input_file() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let command = Command::Check {
            input: PathBuf::from("/nonexistent/sysctl.conf"),
        };
        assert_eq!(execute(command, &mut out, &mut err), EX_IOERR);
        assert!(out.is_empty());
        assert!(
            String::from_utf8_lossy(&err).starts_with(
                "sysctlconf_parser: /nonexistent/sysctl.conf: No such file or directory"
            )
        );
    }
}
