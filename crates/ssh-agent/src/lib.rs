//! Integrated SSH agent handler, per-tab `SSH_AUTH_SOCK` proxy with signature confirmation
//! queue, in-memory "Remember for" policy cache (never persisted to disk or carried across
//! restarts), and fail-closed peer/ancestry verification.

mod policy;
mod protocol;
mod proxy;
mod upstream;

pub use policy::{
    PendingSignRequest, RememberDuration, SignDecision, SignPolicyCache, TabSignQueue,
};
pub use protocol::{
    SSH_AGENT_CONSTRAIN_CONFIRM, SSH_AGENT_CONSTRAIN_EXTENSION, SSH_AGENT_CONSTRAIN_LIFETIME,
    SSH_AGENT_CONSTRAIN_MAXSIGN, SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER,
    SSH_AGENT_SIGN_RESPONSE, SSH_AGENT_SUCCESS, SSH_AGENTC_ADD_ID_CONSTRAINED,
    SSH_AGENTC_ADD_IDENTITY, SSH_AGENTC_ADD_SMARTCARD_KEY,
    SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED, SSH_AGENTC_REQUEST_IDENTITIES,
    SSH_AGENTC_SIGN_REQUEST, SshKeyDetails, parse_public_key_details, read_agent_frame,
    strip_confirm_constraint, write_agent_frame,
};
pub use proxy::{SshAgentHub, TabSshAgentProxy};
pub use upstream::{BackingSshAgent, probe_agent_socket};

#[cfg(test)]
mod tests;
