//! Off-thread persistence worker.
//!
//! SQLite access must never run on the UI thread, so the application owns a
//! [`StorageWorker`] instead of a [`Store`]. Requests travel on a bounded
//! channel and responses are polled once per frame.

use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::thread::JoinHandle;

use crate::core::{Profile, ProfileDraft, ProfileId, TrustRecord};
use crate::storage::Store;

/// How many pending storage requests may queue before the UI is told to wait.
const REQUEST_CAPACITY: usize = 32;

/// A persistence request.
#[derive(Debug, Clone)]
pub enum StoreRequest {
    ListProfiles,
    CreateProfile(ProfileDraft),
    DeleteProfile(ProfileId),
    TrustRecords { host: String, port: u16 },
    UpsertTrust(TrustRecord),
}

/// A persistence response.
#[derive(Debug, Clone)]
pub enum StoreResponse {
    Profiles(Vec<Profile>),
    ProfileCreated(Profile),
    ProfileDeleted(ProfileId),
    TrustRecords(Vec<TrustRecord>),
    TrustSaved,
    Failed(String),
}

/// Why a request could not be queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerError {
    /// The worker thread is gone.
    Closed,
    /// The bounded request queue is full; retry later.
    Busy,
}

/// Owner-side handle of the storage worker.
pub struct StorageWorker {
    requests: SyncSender<StoreRequest>,
    responses: Receiver<StoreResponse>,
    join: Option<JoinHandle<()>>,
}

impl StorageWorker {
    /// Moves an opened store onto a dedicated thread.
    pub fn spawn(store: Store) -> Self {
        let (requests, request_rx) = sync_channel::<StoreRequest>(REQUEST_CAPACITY);
        let (response_tx, responses) = std::sync::mpsc::channel::<StoreResponse>();

        let join = std::thread::Builder::new()
            .name("sshius-store".to_owned())
            .spawn(move || run(store, request_rx, response_tx))
            .expect("spawn the storage worker");

        Self {
            requests,
            responses,
            join: Some(join),
        }
    }

    /// Queues a request without blocking the UI thread.
    pub fn request(&self, request: StoreRequest) -> Result<(), WorkerError> {
        match self.requests.try_send(request) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(WorkerError::Busy),
            Err(TrySendError::Disconnected(_)) => Err(WorkerError::Closed),
        }
    }

    /// The next response, if any.
    pub fn try_response(&self) -> Option<StoreResponse> {
        self.responses.try_recv().ok()
    }

    /// Signals the worker to stop and joins it.
    pub fn shutdown(mut self) {
        let (closed_tx, _) = sync_channel(0);
        drop(std::mem::replace(&mut self.requests, closed_tx));
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn run(store: Store, requests: Receiver<StoreRequest>, responses: std::sync::mpsc::Sender<StoreResponse>) {
    while let Ok(request) = requests.recv() {
        let response = handle(&store, request);
        if responses.send(response).is_err() {
            return;
        }
    }
}

fn handle(store: &Store, request: StoreRequest) -> StoreResponse {
    match request {
        StoreRequest::ListProfiles => match store.list_profiles() {
            Ok(profiles) => StoreResponse::Profiles(profiles),
            Err(error) => StoreResponse::Failed(error.to_string()),
        },
        StoreRequest::CreateProfile(draft) => match store.create_profile(&draft) {
            Ok(profile) => StoreResponse::ProfileCreated(profile),
            Err(error) => StoreResponse::Failed(error.to_string()),
        },
        StoreRequest::DeleteProfile(id) => match store.delete_profile(id) {
            Ok(()) => StoreResponse::ProfileDeleted(id),
            Err(error) => StoreResponse::Failed(error.to_string()),
        },
        StoreRequest::TrustRecords { host, port } => {
            match store.trusted_hosts_for(&host, port) {
                Ok(records) => StoreResponse::TrustRecords(records),
                Err(error) => StoreResponse::Failed(error.to_string()),
            }
        }
        StoreRequest::UpsertTrust(record) => match store.upsert_trust(&record) {
            Ok(()) => StoreResponse::TrustSaved,
            Err(error) => StoreResponse::Failed(error.to_string()),
        },
    }
}
