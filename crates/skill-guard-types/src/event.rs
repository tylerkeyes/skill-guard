use crate::connection::NetworkConnection;
use crate::policy::{RiskLevel, Verdict};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NetworkEvent {
    NewConnection(NetworkConnection),
    ConnectionClosed(NetworkConnection),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub connection: NetworkConnection,
    pub verdict: Verdict,
    pub risk: RiskLevel,
    pub message: String,
}
