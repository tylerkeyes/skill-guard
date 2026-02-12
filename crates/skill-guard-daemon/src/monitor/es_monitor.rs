use anyhow::Result;
use tracing::info;

/// Endpoint Security (ES) integration stub.
///
/// Intended subscriptions for the full Tier 2 implementation:
/// - `NOTIFY_EXEC`
/// - `NOTIFY_FORK`
/// - `NOTIFY_EXIT`
/// - `NOTIFY_UIPC_CONNECT`
///
/// Deployment requirements for a real ES client on macOS:
/// - Sign the binary with the Endpoint Security entitlement
///   (`com.apple.developer.endpoint-security.client`).
/// - Run as root and ensure the signed binary is approved by system policy.
/// - Grant required TCC permissions when applicable.
#[derive(Debug, Default)]
pub struct EndpointSecurityMonitor;

impl EndpointSecurityMonitor {
    pub fn new() -> Self {
        Self
    }

    /// Starts the ES monitor.
    ///
    /// This is currently a no-op placeholder to keep the feature-gated
    /// integration path compiling while Tier 2 is under development.
    pub fn start(&self) -> Result<()> {
        info!("endpoint-security feature enabled; ES monitor stub is active");
        Ok(())
    }
}
