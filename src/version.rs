//! Application version and build revision metadata.

pub const VERSION: &str = "0.2.10";

pub fn get_revision() -> String {
    let rev = std::env::var("RELAYARR_REVISION").unwrap_or_default();
    let trimmed = rev.trim();
    if trimmed.is_empty() {
        "dev".to_string()
    } else {
        trimmed.chars().take(12).collect()
    }
}
