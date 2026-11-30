//! Former external helper API retained for Rust callers only.
//! No runtime process launcher is compiled in any feature profile.
use anyhow::{Result, bail};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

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
        "Legacy helper disabled; ROM processing is native-only: {}",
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

/// Pinned executable for explicitly requested, ignored QA comparisons.
/// This function and its subprocess callers never enter production code.
#[cfg(test)]
pub(crate) fn test_reference_libhac() -> Result<PathBuf> {
    use anyhow::ensure;
    use sha2::{Digest, Sha256};
    let path = std::env::var_os("NSRP_LIBHAC_REFERENCE_EXE")
        .map(PathBuf::from)
        .unwrap_or(
            std::env::current_dir()?.join("_qa/libhac-upstream-fefa38ff/oracle/hactoolnet.exe"),
        );
    let mut file = std::fs::File::open(&path)?;
    let mut digest = Sha256::new();
    std::io::copy(&mut file, &mut digest)?;
    ensure!(
        hex::encode(digest.finalize())
            == "dd7bba5fea4332c6df581511c38e3e6920b6a5292325573e7a5c1ea40d6a306d",
        "LibHac QA reference binary hash mismatch"
    );
    Ok(path)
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
            ("hacbuild.exe", false),
            ("hactool.exe", false),
            ("hactoolnet.exe", false),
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
