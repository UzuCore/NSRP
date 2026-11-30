#[cfg(any(feature = "legacy-hactoolnet", feature = "legacy-xci-builder"))]
use anyhow::Context;
#[cfg(feature = "legacy-hactoolnet")]
use anyhow::ensure;
use anyhow::{Result, bail};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

#[cfg(any(test, feature = "legacy-hactoolnet", feature = "legacy-xci-builder"))]
use std::io::Read;
#[cfg(any(feature = "legacy-hactoolnet", feature = "legacy-xci-builder"))]
use std::{
    process::{Command, Stdio},
    sync::atomic::Ordering,
    thread,
    time::Duration,
};

// Tool output can be arbitrarily large or malformed. Preserve the useful
// trailing diagnostics while always draining pipes to prevent deadlocks.
#[cfg(any(test, feature = "legacy-hactoolnet", feature = "legacy-xci-builder"))]
const MAX_TOOL_OUTPUT_BYTES: usize = 256 * 1024;

#[cfg(any(test, feature = "legacy-hactoolnet", feature = "legacy-xci-builder"))]
fn read_tool_output_tail(mut stream: impl Read) -> Vec<u8> {
    let mut output = Vec::with_capacity(MAX_TOOL_OUTPUT_BYTES);
    let mut cursor = 0;
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let count = match stream.read(&mut chunk) {
            Ok(0) => break,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
            Ok(count) => count,
        };
        let fill = count.min(MAX_TOOL_OUTPUT_BYTES - output.len());
        output.extend_from_slice(&chunk[..fill]);
        if fill < count {
            let rest = &chunk[fill..count];
            let first = rest.len().min(MAX_TOOL_OUTPUT_BYTES - cursor);
            output[cursor..cursor + first].copy_from_slice(&rest[..first]);
            output[..rest.len() - first].copy_from_slice(&rest[first..]);
            cursor = (cursor + rest.len()) % MAX_TOOL_OUTPUT_BYTES;
        }
    }
    // Rotate once, rather than shifting the entire 256 KiB log on every
    // 16 KiB read after the buffer fills.
    output.rotate_left(cursor);
    output
}

#[derive(Debug, Clone)]
pub struct ToolOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl ToolOutput {
    pub fn success(&self) -> bool {
        // Pinned hactool has been observed to print this fatal diagnostic
        // and then "Done!" with exit status zero on a synthetic input.
        // Never publish an incomplete result on that false-success status.
        self.code == 0
            && !self
                .stdout
                .lines()
                .chain(self.stderr.lines())
                .any(|line| line.trim() == "Invalid NCA header! Are keys correct?")
    }

    pub fn combined(&self) -> String {
        match (self.stdout.is_empty(), self.stderr.is_empty()) {
            (false, false) => format!("{}\n{}", self.stdout, self.stderr),
            (false, true) => self.stdout.clone(),
            (true, false) => self.stderr.clone(),
            (true, true) => String::new(),
        }
    }
}

/// Resolve the only supported NCA fallback. Older library callers may still
/// supply a sibling hactool.exe locator; that executable is never launched.
#[cfg(feature = "legacy-hactoolnet")]
pub(crate) fn nca_compatibility_tool(locator: &Path) -> Result<PathBuf> {
    let tool = locator
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("hactoolnet.exe");
    ensure!(tool.is_file(), "LibHac compatibility helper missing");
    Ok(tool)
}

#[cfg(not(feature = "legacy-hactoolnet"))]
pub(crate) fn nca_compatibility_tool(_locator: &Path) -> Result<PathBuf> {
    bail!("LibHac fallback disabled")
}

#[cfg(any(feature = "legacy-hactoolnet", feature = "legacy-xci-builder"))]
pub fn run_tool<I, S>(
    program: &Path,
    args: I,
    cwd: Option<&Path>,
    cancel: &AtomicBool,
) -> Result<ToolOutput>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    // A native-only profile never launches legacy helper processes, even if
    // an old runtime or a caller-supplied path still contains an executable.
    let name = program
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let enabled = (cfg!(feature = "legacy-hactoolnet")
        && name.eq_ignore_ascii_case("hactoolnet.exe"))
        || (cfg!(feature = "legacy-xci-builder") && name.eq_ignore_ascii_case("hacbuild.exe"));
    if !enabled {
        bail!("Legacy helper disabled in this build profile: {name}");
    }
    if !program.is_file() {
        bail!("필수 도구가 없습니다: {}", program.display());
    }
    if cancel.load(Ordering::Relaxed) {
        bail!("작업이 중단되었습니다");
    }
    let mut command = Command::new(program);
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    command.args(&args);
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("도구 실행 실패: {}", program.display()))?;
    let stdout = child.stdout.take().context("stdout pipe 생성 실패")?;
    let stderr = child.stderr.take().context("stderr pipe 생성 실패")?;
    let out_thread = thread::spawn(move || read_tool_output_tail(stdout));
    let err_thread = thread::spawn(move || read_tool_output_tail(stderr));

    let status = loop {
        if cancel.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_thread.join();
            let _ = err_thread.join();
            bail!("작업이 중단되었습니다");
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        thread::sleep(Duration::from_millis(40));
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    Ok(ToolOutput {
        code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

// Preserve the public library signature without a process launcher in a
// native build. Old cached or caller-supplied helpers are never inspected.
#[cfg(not(any(feature = "legacy-hactoolnet", feature = "legacy-xci-builder")))]
pub fn run_tool<I, S>(
    program: &Path,
    _args: I,
    _cwd: Option<&Path>,
    _cancel: &AtomicBool,
) -> Result<ToolOutput>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    bail!(
        "Legacy helper disabled in this build profile: {}",
        program.file_name().unwrap_or_default().to_string_lossy()
    )
}

pub fn require_tools(base: &Path, names: &[&str]) -> Result<Vec<PathBuf>> {
    names
        .iter()
        .map(|name| {
            let p = base.join("bin").join(name);
            if p.is_file() {
                Ok(p)
            } else {
                bail!("필수 도구가 없습니다: {}", p.display())
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage226_explicit_hactool_header_failure_is_not_success() {
        let observed = ToolOutput {
            code: 0,
            stdout: "Done!\r\n".into(),
            stderr: "Invalid NCA header! Are keys correct?\r\n".into(),
        };
        assert!(!observed.success());
        let normal = ToolOutput {
            code: 0,
            stdout: "Done!\n".into(),
            stderr: String::new(),
        };
        assert!(normal.success());
        let failed = ToolOutput { code: 1, ..normal };
        assert!(!failed.success());
    }

    #[test]
    fn tool_output_capture_keeps_tail_with_bounded_memory() {
        let mut bytes = vec![b'x'; 1024 * 1024];
        bytes.extend_from_slice(b"\nFATAL: final error message\n");
        let output = read_tool_output_tail(std::io::Cursor::new(bytes));
        assert_eq!(output.len(), MAX_TOOL_OUTPUT_BYTES);
        assert!(output.ends_with(b"FATAL: final error message\n"));
    }

    #[test]
    fn stage109_tool_log_ring_preserves_exact_tail_across_wrap_boundaries() {
        for len in [
            0,
            7,
            MAX_TOOL_OUTPUT_BYTES - 1,
            MAX_TOOL_OUTPUT_BYTES,
            MAX_TOOL_OUTPUT_BYTES + 7,
            3 * MAX_TOOL_OUTPUT_BYTES + 127,
        ] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let expected = &data[len.saturating_sub(MAX_TOOL_OUTPUT_BYTES)..];
            assert_eq!(read_tool_output_tail(std::io::Cursor::new(&data)), expected);
        }
    }

    #[test]
    fn tool_launch_rejects_missing_file_and_pre_cancelled_operations() {
        let temp = tempfile::tempdir().unwrap();
        let cancelled = AtomicBool::new(true);
        let missing = temp.path().join("not-a-tool.exe");
        assert!(run_tool(&missing, Vec::<OsString>::new(), None, &cancelled).is_err());
        assert!(require_tools(temp.path(), &["hactool.exe"]).is_err());
    }

    #[test]
    fn stage121_disabled_helpers_are_rejected_before_launch() -> Result<()> {
        let temp = tempfile::tempdir()?;
        for (name, enabled) in [
            ("hacbuild.exe", cfg!(feature = "legacy-xci-builder")),
            ("hactool.exe", false),
            ("hactoolnet.exe", cfg!(feature = "legacy-hactoolnet")),
        ] {
            if !enabled {
                let path = temp.path().join(name);
                std::fs::write(&path, b"not an executable")?;
                let error = run_tool(&path, Vec::<OsString>::new(), None, &AtomicBool::new(false))
                    .unwrap_err();
                assert!(error.to_string().contains("Legacy helper disabled"));
            }
        }
        Ok(())
    }
}
