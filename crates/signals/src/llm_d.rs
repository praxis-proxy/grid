//! Metric names exported by llm-d EPPs and relayed across the Grid.
//!
//! These names are the wire contract between provider scrapes, the operator's
//! relay, and the gateway's signal mapping. Keeping them together prevents a
//! series from being interpreted by one plane but dropped by the other.

/// Requests waiting per endpoint, as named by current llm-d EPPs.
pub const LLM_D_QUEUE: &str = "llm_d_epp_average_queue_size";
/// Requests waiting per endpoint, using the inference-pool spelling.
pub const INFERENCE_POOL_QUEUE: &str = "inference_pool_average_queue_size";

/// Requests running per endpoint, as named by current llm-d EPPs.
pub const LLM_D_RUNNING: &str = "llm_d_epp_average_running_requests";
/// Requests running per endpoint, using the inference-pool spelling.
pub const INFERENCE_POOL_RUNNING: &str = "inference_pool_average_running_requests";

/// Ready endpoints, as named by current llm-d EPPs.
pub const LLM_D_READY_ENDPOINTS: &str = "llm_d_epp_ready_endpoints";
/// Ready endpoints, using the inference-pool spelling.
pub const INFERENCE_POOL_READY_PODS: &str = "inference_pool_ready_pods";

/// Mean KV-cache share, as named by current llm-d EPPs.
pub const LLM_D_KV_CACHE: &str = "llm_d_epp_average_kv_cache_utilization";
/// Mean KV-cache share, using the inference-pool spelling.
pub const INFERENCE_POOL_KV_CACHE: &str = "inference_pool_average_kv_cache_utilization";
/// Spread of KV-cache share across a pool's units.
pub const LLM_D_KV_CACHE_SPREAD: &str = "llm_d_epp_std_dev_kv_cache_utilization";

/// The EPP flow-control detector's own pool-saturation reading.
pub const LLM_D_POOL_SATURATION: &str = "llm_d_epp_flow_control_pool_saturation";

/// Requests held by the EPP's flow control before scheduling.
pub const LLM_D_FLOW_CONTROL_QUEUE: &str = "llm_d_epp_flow_control_queue_size";

/// Per-unit queue series, using the inference-pool spelling.
pub const INFERENCE_POOL_PER_POD_QUEUE: &str = "inference_pool_per_pod_queue_size";
/// Per-unit queue series, as named by current llm-d EPPs.
pub const LLM_D_PER_ENDPOINT_QUEUE: &str = "llm_d_epp_per_endpoint_queue_size";

/// Queue-size spellings, current EPP name first.
pub const QUEUE_METRICS: [&str; 2] = [LLM_D_QUEUE, INFERENCE_POOL_QUEUE];

/// Running-request spellings, current EPP name first.
pub const RUNNING_METRICS: [&str; 2] = [LLM_D_RUNNING, INFERENCE_POOL_RUNNING];

/// Ready-endpoint spellings, current EPP name first.
pub const ENDPOINT_METRICS: [&str; 2] = [LLM_D_READY_ENDPOINTS, INFERENCE_POOL_READY_PODS];

/// KV-cache share spellings, current EPP name first.
pub const KV_METRICS: [&str; 2] = [LLM_D_KV_CACHE, INFERENCE_POOL_KV_CACHE];

/// Per-unit queue spellings, inference-pool name first.
pub const PER_UNIT_QUEUE_METRICS: [&str; 2] = [INFERENCE_POOL_PER_POD_QUEUE, LLM_D_PER_ENDPOINT_QUEUE];
