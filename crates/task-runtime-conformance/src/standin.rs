//! What the two stand-in programs share: reading the bearer credential from a file.

use std::path::Path;

/// The longest credential that a stand-in accepts, in bytes.
const MAX_TOKEN_BYTES: usize = 4096;

/// Reads a bearer credential from a file. One trailing line feed is dropped. The rest must be 1
/// to 4096 bytes of visible ASCII, as the reference adapters require.
pub fn read_token(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|_| "the token file cannot be read".to_owned())?;
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    if bytes.is_empty()
        || bytes.len() > MAX_TOKEN_BYTES
        || !bytes.iter().all(|byte| (0x21..=0x7e).contains(byte))
    {
        return Err("the token must be 1 to 4096 bytes of visible ASCII".to_owned());
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| "the token is not text".to_owned())
}
