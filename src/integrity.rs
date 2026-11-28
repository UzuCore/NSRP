//! A digest mismatch in a supported layout is a data error, not a reason
//! to retry with a less strict reader. Keep the distinction through
//! anyhow context chains instead of matching diagnostic text.

use anyhow::Result;
use std::{error::Error, fmt};

#[derive(Debug)]
pub(crate) struct IntegrityMismatch(&'static str);

impl fmt::Display for IntegrityMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl Error for IntegrityMismatch {}

pub(crate) fn require_match(matches: bool, context: &'static str) -> Result<()> {
    if matches {
        Ok(())
    } else {
        Err(IntegrityMismatch(context).into())
    }
}

pub(crate) fn is_mismatch(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<IntegrityMismatch>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;
    #[test]
    fn stage382_typed_mismatch_survives_context_without_matching_text() {
        let wrapped = require_match(false, "different digest")
            .context("filesystem")
            .unwrap_err();
        assert!(is_mismatch(&wrapped));
        assert!(!is_mismatch(&anyhow::anyhow!("different digest")));
        assert!(require_match(true, "unused").is_ok());
    }
}
