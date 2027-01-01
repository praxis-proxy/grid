//! Older browsers know three health colors and expect numeric fleet totals.

use std::{borrow::Cow, collections::BTreeSet};

use serde::Deserialize;

use crate::model::{FleetSnapshot, Health, Site};

/// The dashboard opts into nullable totals and unknown health on each read,
/// including `EventSource` reconnects. Older servers ignore this parameter.
#[derive(Deserialize)]
pub(super) struct Representation {
    /// Request the extended dashboard snapshot.
    #[serde(default)]
    freshness: bool,
}

impl Representation {
    /// Preserve the historical numeric aggregates and traffic-light vocabulary.
    pub(super) fn fleet<'snapshot>(&self, snapshot: &'snapshot FleetSnapshot) -> Cow<'snapshot, FleetSnapshot> {
        let current = &snapshot.summary;
        if self.freshness
            || (current.sites_unknown == 0
                && current.gpu_total.is_some()
                && current.gpu_util_pct.is_some()
                && current.rps.is_some()
                && current.tokens_per_sec.is_some()
                && current.active_models.is_some()
                && current.active_tenants.is_some())
        {
            return Cow::Borrowed(snapshot);
        }
        let mut legacy = snapshot.clone();
        let summary = &mut legacy.summary;
        let mut weight = 0.0;
        let mut weighted = 0.0;
        let mut models = BTreeSet::new();
        let mut tenants = BTreeSet::new();
        for site in &mut legacy.sites {
            self.site(site);
            if let Some(util) = site.gpus.util_pct {
                let count = site.gpus.total.unwrap_or_default();
                weighted += count * util;
                weight += count;
            }
            models.extend(site.models.iter().map(|model| &model.name));
            tenants.extend(site.tenants.iter().map(|tenant| &tenant.name));
        }
        summary.active_models = Some(models.len());
        summary.active_tenants = Some(tenants.len());
        summary.gpu_util_pct = Some(if weight > 0.0 { weighted / weight } else { 0.0 });
        summary.gpu_total = Some(legacy.sites.iter().filter_map(|site| site.gpus.total).sum());
        summary.rps = Some(legacy.sites.iter().filter_map(|site| site.rps).sum());
        summary.tokens_per_sec = Some(legacy.sites.iter().filter_map(|site| site.tokens_per_sec).sum());
        summary.sites_yellow = summary.sites_yellow.saturating_add(summary.sites_unknown);
        summary.sites_unknown = 0;
        Cow::Owned(legacy)
    }

    /// Old clients use yellow for a reachable site missing required telemetry.
    pub(super) fn site(&self, site: &mut Site) {
        if !self.freshness {
            if site.health == Health::Unknown {
                site.health = Health::Yellow;
            }
            site.gpus.total.get_or_insert(0.0);
        }
    }
}
