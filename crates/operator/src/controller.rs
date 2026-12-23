//! Kubernetes controllers for the Grid Operator.

/// [`AgentToolProvider`] controller.
///
/// [`AgentToolProvider`]: crate::crd::agent_tool_provider::AgentToolProvider
pub mod agent_tool_provider;

/// Shared context for controller reconciliation and the operator runtime.
pub mod context;

/// [`GridNetwork`] controller.
///
/// [`GridNetwork`]: crate::crd::grid_network::GridNetwork
#[cfg_attr(
    not(test),
    expect(
        clippy::wildcard_imports,
        reason = "the grid_network submodules keep the original shared scope so the split stays mechanical"
    )
)]
pub mod grid_network;

/// [`GridSite`] controller.
///
/// [`GridSite`]: crate::crd::grid_site::GridSite
pub mod grid_site;

/// [`InferenceProvider`] controller (OP-02).
///
/// [`InferenceProvider`]: crate::crd::inference_provider::InferenceProvider
pub mod inference_provider;
