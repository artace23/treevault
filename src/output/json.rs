use serde::Serialize;

use crate::error::Error;

/// Pretty JSON followed by a newline. Nothing else is ever printed in JSON mode.
pub fn render<T: Serialize>(value: &T) -> Result<String, Error> {
    let mut s = serde_json::to_string_pretty(value)
        .map_err(|e| Error::Internal(format!("JSON serialization failed: {e}")))?;
    s.push('\n');
    Ok(s)
}
