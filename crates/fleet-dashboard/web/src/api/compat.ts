import type { FleetSnapshot, Site } from './types'

/** Older backends omit query diagnostics. Preserve their measurements and
 * keep an unreported source state distinct from a known outage. */
export function normalizeSite<T extends Site>(site: T): T {
  if (site.metricsReachable !== undefined) return site
  return {
    ...site,
    metricsSource: '',
    metricsReachable: null,
    readyEndpoints: null,
    missingMetrics: [],
    failedQueries: [],
    modelsReported: site.models.length > 0,
    tenantsReported: site.tenants.length > 0,
  }
}

export function normalizeSnapshot(snapshot: FleetSnapshot): FleetSnapshot {
  return { ...snapshot, sites: snapshot.sites.map(normalizeSite) }
}
