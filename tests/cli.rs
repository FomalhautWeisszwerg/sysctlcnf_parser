//! Integration tests that run the `sysctlconf_parser` command and check its
//! exit code, standard output, standard error and output file.

use std::path::{
    Path,
    PathBuf, //
};
use std::process::{
    Command,
    Output, //
};

/// Path of the command under test.
const BIN: &str = env!("CARGO_BIN_EXE_sysctlconf_parser");

/// A well-formed input file.
const WELL_FORMED: &str = "\
# comment
kernel.sysrq = 1
-net.ipv4.conf.docker*.rp_filter
net.ipv4.conf.docker0.rp_filter = 2
net.ipv4.conf.eth0.rp_filter = 2
kernel.core_pattern = |/usr/lib/systemd/systemd-coredump %P \"quoted\"
";

/// The JSON string expected from `WELL_FORMED`.
const WELL_FORMED_JSON: &str = "{\"kernel.core_pattern\":\"|/usr/lib/systemd/systemd-coredump %P \\\"quoted\\\"\",\"kernel.sysrq\":\"1\",\"net.ipv4.conf.eth0.rp_filter\":\"2\"}\n";

/// Create an empty directory dedicated to a test.
///
/// ## Args
///
/// - `name`
///   - A name unique among the tests.
///
/// ## Returns
///
/// The path of the created directory.
///
/// ## Examples
///
/// ```ignore
/// let dir = test_dir("check_succeeds");
/// ```
fn test_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write `content` to `name` in `dir`.
///
/// ## Args
///
/// - `dir`
///   - The directory.
/// - `name`
///   - The file name.
/// - `content`
///   - The content of the file.
///
/// ## Returns
///
/// The path of the written file.
///
/// ## Examples
///
/// ```ignore
/// let input = write_file(&dir, "input.conf", "kernel.sysrq = 1\n");
/// ```
fn write_file(dir: &Path, name: &str, content: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, content).unwrap();
    path
}

/// Run the command with `args`.
///
/// ## Args
///
/// - `args`
///   - The command line arguments without the command name.
///
/// ## Returns
///
/// The exit status and the captured outputs.
///
/// ## Examples
///
/// ```ignore
/// let output = run(&["--version"]);
/// ```
fn run<S: AsRef<std::ffi::OsStr>>(args: &[S]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

/// # Test case
///
/// `--check` with a well-formed file.
///
/// ## Expected result
///
/// It exits with `EX_OK(0)` and writes nothing.
#[test]
fn check_succeeds_for_well_formed_file() {
    let dir = test_dir("check_succeeds_for_well_formed_file");
    let input = write_file(&dir, "input.conf", WELL_FORMED);
    let output = run(&["--input".as_ref(), input.as_os_str(), "--check".as_ref()]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
}

/// # Test case
///
/// `--check` with an ill-formed file.
///
/// ## Expected result
///
/// It exits with `EX_DATAERR(65)` and reports the file, the line and the reason to the standard error.
#[test]
fn check_fails_for_ill_formed_file() {
    let dir = test_dir("check_fails_for_ill_formed_file");
    let input = write_file(&dir, "input.conf", "kernel.sysrq = 1\nkernel.foo\n");
    let output = run(&["-i".as_ref(), input.as_os_str(), "-c".as_ref()]);
    assert_eq!(output.status.code(), Some(65));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!(
            "sysctlconf_parser: {}: line 2: invalid syntax: missing '=': \"kernel.foo\"\n",
            input.display()
        )
    );
}

/// # Test case
///
/// An input file that does not exist, with `--check` and with `--output`.
///
/// ## Expected result
///
/// It exits with `EX_IOERR(74)`.
#[test]
fn missing_input_file_is_io_error() {
    let dir = test_dir("missing_input_file_is_io_error");
    let input = dir.join("nonexistent.conf");
    let input = input.to_str().unwrap();
    for args in [
        &["--input", input, "--check"][..],
        &["--input", input, "--output", "stdout"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(74), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}

/// # Test case
///
/// `--output stdout` with a well-formed file.
///
/// ## Expected result
///
/// It exits with `EX_OK(0)` and writes the JSON string to the standard output.
#[test]
fn convert_writes_json_to_stdout() {
    let dir = test_dir("convert_writes_json_to_stdout");
    let input = write_file(&dir, "input.conf", WELL_FORMED);
    let output = run(&[
        "-i".as_ref(),
        input.as_os_str(),
        "-o".as_ref(),
        "stdout".as_ref(),
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&output.stdout), WELL_FORMED_JSON);
    assert!(output.stderr.is_empty());
}

/// # Test case
///
/// `--output` with a file path and a well-formed file.
///
/// ## Expected result
///
/// It exits with `EX_OK(0)`, writes nothing to the standard output and writes
/// the JSON string to the file.
#[test]
fn convert_writes_json_to_file() {
    let dir = test_dir("convert_writes_json_to_file");
    let input = write_file(&dir, "input.conf", WELL_FORMED);
    let json = dir.join("output.json");
    let output = run(&[
        "--input".as_ref(),
        input.as_os_str(),
        "--output".as_ref(),
        json.as_os_str(),
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    assert_eq!(std::fs::read_to_string(&json).unwrap(), WELL_FORMED_JSON);
}

/// # Test case
///
/// `--output` with a file path and an ill-formed file.
///
/// ## Expected result
///
/// It exits with `EX_DATAERR(65)` and the output file is not created.
#[test]
fn convert_does_not_create_output_for_ill_formed_file() {
    let dir = test_dir("convert_does_not_create_output_for_ill_formed_file");
    let input = write_file(&dir, "input.conf", "= 1\n");
    let json = dir.join("output.json");
    let output = run(&[
        "-i".as_ref(),
        input.as_os_str(),
        "-o".as_ref(),
        json.as_os_str(),
    ]);
    assert_eq!(output.status.code(), Some(65));
    assert!(!json.exists());
}

/// # Test case
///
/// `--output` with a path in a directory that does not exist.
///
/// ## Expected result
///
/// It exits with `EX_IOERR(74)`.
#[test]
fn convert_fails_when_output_cannot_be_created() {
    let dir = test_dir("convert_fails_when_output_cannot_be_created");
    let input = write_file(&dir, "input.conf", WELL_FORMED);
    let json = dir.join("nonexistent").join("output.json");
    let output = run(&[
        "-i".as_ref(),
        input.as_os_str(),
        "-o".as_ref(),
        json.as_os_str(),
    ]);
    assert_eq!(output.status.code(), Some(74));
}

/// # Test case
///
/// `--check` together with `--output` to a file.
///
/// ## Expected result
///
/// `--output` is ignored, so the output file is not created.
#[test]
fn check_ignores_output() {
    let dir = test_dir("check_ignores_output");
    let input = write_file(&dir, "input.conf", WELL_FORMED);
    let json = dir.join("output.json");
    let output = run(&[
        "-i".as_ref(),
        input.as_os_str(),
        "-o".as_ref(),
        json.as_os_str(),
        "-c".as_ref(),
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    assert!(!json.exists());
}

/// # Test case
///
/// Invalid command lines: no arguments, no input, an unknown option and no output.
///
/// ## Expected result
///
/// It exits with `EX_USAGE(64)` and writes the reason to the standard error.
#[test]
fn invalid_arguments_are_usage_error() {
    for args in [
        &[][..],
        &["--check"],
        &["--unknown"],
        &["--input", "a.conf"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(64), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).starts_with("sysctlconf_parser: "),
            "{args:?}"
        );
    }
}

/// # Test case
///
/// `--help` and `--version`.
///
/// ## Expected result
///
/// It exits with `EX_OK(0)` and writes the help or the version to the standard output.
#[test]
fn help_and_version_succeed() {
    let output = run(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("Usage: sysctlconf_parser"));

    let output = run(&["-v"]);
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with("Build with: "), "{stdout}");
    assert!(stdout.contains("\nDirty build: "), "{stdout}");
}
