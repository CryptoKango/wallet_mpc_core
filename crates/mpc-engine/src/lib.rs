//! Ordered reception within one two-party session. Callers supply already verified
//! message identities; authentication and protocol payload handling belong upstream.
#![forbid(unsafe_code)]

mod checkpoint;
mod inbox;
mod message;

pub use checkpoint::{CheckpointStore, WriteError};
pub use inbox::{Delivery, ReceiveError, SessionInbox};
pub use message::{Endpoint, Receipt, Role};

mod requests;
pub use requests::{RequestBook, RequestError, RequestStatus, SignPhase};
