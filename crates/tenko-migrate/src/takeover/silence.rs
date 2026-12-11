//! The takeover script's notices, the silence call with its evidence and its delta, and the
//! commit that hands a set of scopes from the source's servers to Tenko. Package T4c of
//! WP14.2 builds it.

use std::{collections::BTreeMap, sync::Arc};

use tenko_core::{CodedError, DelegationId, MirrorId, RequestCtx, Timestamp, ir::dhcp::IrBinding};
use tenko_jobs::JobEngine;

use super::images::Writer;
use crate::mirror::MirrorService;

/// The notice and the silence call of every run on this node, with what they keep in
/// memory.
pub struct Silence {}

/// What the notice answers: the window's stored values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// When the notice was accepted, by Tenko's clock.
    pub silencing_at: Timestamp,
    /// The window's one deadline.
    pub deadline: Timestamp,
    /// Per window mirror, the bindings a rollback restores.
    pub restore: BTreeMap<MirrorId, Vec<IrBinding>>,
}

impl Silence {
    /// The calls over `engine`, the pushes `service` holds and the chunks `writer` writes.
    pub fn new(engine: JobEngine, service: Arc<MirrorService>, writer: Writer) -> Self {
        let _ = (engine, service, writer);
        todo!("T4c")
    }

    /// The notice of `run`'s window.
    ///
    /// # Errors
    ///
    /// The refusals of the package's contract.
    #[allow(
        clippy::unused_async,
        clippy::result_large_err,
        reason = "the signature the package builds, answering the coded error a route answers; the body is not written yet"
    )]
    pub async fn notice(&self, cx: &RequestCtx, run: DelegationId) -> Result<Notice, CodedError> {
        let _ = (cx, run);
        todo!("T4c")
    }

    /// The silence call of `run`'s window: the evidence, the delta and the commit.
    ///
    /// # Errors
    ///
    /// The refusals of the package's contract.
    #[allow(
        clippy::unused_async,
        clippy::result_large_err,
        reason = "the signature the package builds, answering the coded error a route answers; the body is not written yet"
    )]
    pub async fn silence(&self, cx: &RequestCtx, run: DelegationId) -> Result<(), CodedError> {
        let _ = (cx, run);
        todo!("T4c")
    }
}
