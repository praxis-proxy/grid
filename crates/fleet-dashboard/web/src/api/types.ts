export type Health = 'unknown' | 'green' | 'yellow' | 'red'
export type LocationSource = 'explicitCoordinates' | 'regionEstimate' | 'simulated'
export type FreshnessState = 'fresh' | 'stale' | 'missing' | 'unknown' | 'error'

export interface MetricFreshness {
  sampleAt: string | null
  queryFailed: boolean
}

export interface Hub {
  name: string
  region: string
  lat: number | null
  lng: number | null
  locationSource?: LocationSource | null
}

export interface SiteModel {
  name: string
  running: number
}

export interface SiteTenant {
  name: string
  sharePct: number
}

export interface Site {
  name: string
  displayName: string
  region: string
  dc: string
  lat: number | null
  lng: number | null
  placed: boolean
  locationSource?: LocationSource | null
  /** Optional for compatibility with responses emitted before sample freshness was added. */
  metricFreshness?: Record<string, MetricFreshness>
  address: string
  metricsSource: string
  metricsReachable: boolean | null
  readyEndpoints: number | null
  missingMetrics: string[]
  failedQueries: string[]
  health: Health
  reasons: string[]
  gpus: { total: number | null; utilPct: number | null }
  models: SiteModel[]
  modelsReported: boolean
  rps: number | null
  p50LatencyMs: number | null
  tokensPerSec: number | null
  queueDepth: number | null
  tenants: SiteTenant[]
  tenantsReported: boolean
  lastSeen: string | null
  lastError: string
}

export interface FleetSummary {
  gpuTotal: number | null
  gpuUtilPct: number | null
  tokensPerSec: number | null
  rps: number | null
  activeModels: number | null
  activeTenants: number | null
  sitesGreen: number
  /** Optional for compatibility with snapshots from before unknown health was counted. */
  sitesUnknown?: number
  sitesYellow: number
  sitesRed: number
}

/** A registered route between two named nodes (hub or site). Empty in v1 snapshots. */
export interface Route {
  from: string
  to: string
}

export interface FleetSnapshot {
  generatedAt: string
  hub: Hub | null
  sites: Site[]
  summary: FleetSummary
  routes: Route[]
}

export interface SeriesPoint {
  t: string
  gpuUtil: number | null
  queueDepth: number | null
  tokensPerSec: number | null
}

export interface Series {
  step: number
  points: SeriesPoint[]
}

export type SeriesRange = '1h' | '6h' | '24h'

export interface SeriesResponse extends Series {
  range: SeriesRange
}

export interface SiteDetail extends Site {
  series: Series
}

export interface Thresholds {
  gpuUtilWarn: number
  queueWarn: number
  latencyWarnMs: number
}

export interface AppConfig {
  hub: Hub | null
  pollIntervalSeconds: number
  /** Optional for compatibility with older dashboard backends. */
  sampleStaleAfterSeconds?: number
  metricsMode: 'perSite' | 'central' | 'demo' | null
  demo: boolean
  version: string
  thresholds: Thresholds
  /** Identity forwarded by oauth-proxy (X-Forwarded-User); null without a proxy. */
  user: string | null
}
