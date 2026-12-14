use crate::types::{Descriptor, Role, Signature, Stage, Ticket};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub(crate) struct Rotation {
    pub ticket: Ticket,
    pub previous_local: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Request {
    pub id: u64,
    pub commitment: [u8; 32],
    pub signature: Option<Signature>,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct State {
    pub stage: Stage,
    pub descriptor: Descriptor,
    pub role: Role,
    pub local: Vec<u8>,
    pub backup: Vec<u8>,
    pub hashes: [[u8; 32]; 2],
    pub rotation: Option<Rotation>,
    pub last: Option<Request>,
    // Kept outside the legacy payload so v1 remains readable without ambiguity.
    #[serde(skip)]
    pub journal: Journal,
}
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Journal {
    pub settled: bool,
    pub commit_started: bool,
    pub revoked: Vec<[u8; 32]>,
}
