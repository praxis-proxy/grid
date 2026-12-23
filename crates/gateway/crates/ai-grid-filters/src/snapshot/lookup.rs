//! Per-revision lookup of candidates in their published routing order.

use std::{
    collections::HashMap,
    sync::{Arc, OnceLock, Weak},
};

use super::{CapabilityKind, RouteSnapshot};

/// Built at publication or on first use for an externally supplied snapshot.
pub(super) type Index = OnceLock<CapabilityIndex>;

/// First position for each capability, with the remaining positions in snapshot order.
#[derive(Debug)]
pub(super) struct CapabilityIndex {
    /// A candidate that stays live at least as long as every other candidate.
    pub(super) last_live: Option<usize>,
    /// First inference candidate for each model.
    models: HashMap<Arc<str>, usize>,
    /// Next position with the same kind and name, parallel to the candidates.
    pub(super) next: Vec<Option<usize>>,
    /// Identity of the immutable allocation these positions belong to.
    pub(super) owner: Weak<RouteSnapshot>,
    /// First MCP candidate for each tool.
    tools: HashMap<Arc<str>, usize>,
}

impl CapabilityIndex {
    /// Index an ordered revision without changing the order of its parallel arrays.
    pub(super) fn new(snapshot: &Arc<RouteSnapshot>) -> Self {
        let candidates = &snapshot.candidates;
        let mut models = HashMap::new();
        let mut tools = HashMap::new();
        let mut next = vec![None; candidates.len()];
        // Walk backwards so the displaced head always follows this row in priority order.
        for (position, (candidate, link)) in candidates.iter().zip(&mut next).enumerate().rev() {
            let heads = match candidate.kind {
                CapabilityKind::InferenceModel => &mut models,
                CapabilityKind::McpTool => &mut tools,
            };
            *link = heads.insert(Arc::clone(&candidate.name), position);
        }
        let last_live = candidates
            .iter()
            .enumerate()
            .max_by_key(|(_, candidate)| (candidate.expires_at_ms.is_none(), candidate.expires_at_ms))
            .map(|(position, _)| position);

        Self {
            last_live,
            models,
            next,
            owner: Arc::downgrade(snapshot),
            tools,
        }
    }

    /// First candidate positions by name for `kind`.
    pub(super) fn heads(&self, kind: CapabilityKind) -> &HashMap<Arc<str>, usize> {
        match kind {
            CapabilityKind::InferenceModel => &self.models,
            CapabilityKind::McpTool => &self.tools,
        }
    }
}
