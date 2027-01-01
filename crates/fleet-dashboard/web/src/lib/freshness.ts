import type { FreshnessState, Site } from '../api/types'
import { formatAge } from './format'

export interface MetricFreshnessStatus {
  state: FreshnessState
  label: string
  sampleAt?: string
}

export function metricFreshnessStatus(
  site: Site,
  key: string,
  valuePresent: boolean,
  now: number,
  staleAfterSeconds: number,
): MetricFreshnessStatus {
  if (site.metricsReachable === false) return { state: 'error', label: 'Metrics API unreachable · no last-known value displayed' }
  if (!valuePresent && (site.failedQueries.includes(key) || (key === 'gpuUtil' && site.failedQueries.includes('gpuUtilFallback')))) {
    return { state: 'error', label: 'Query failed · no last-known value displayed' }
  }
  if (!valuePresent && site.metricsReachable === null) return { state: 'unknown', label: 'Query status unavailable' }
  if (!valuePresent) {
    return site.missingMetrics.includes(key)
      ? { state: 'missing', label: 'No Prometheus sample' }
      : { state: 'unknown', label: 'Query not configured' }
  }

  const evidence = site.metricFreshness?.[key]
  if (evidence?.queryFailed) return { state: 'unknown', label: 'Freshness unknown · timestamp query failed' }
  if (!evidence?.sampleAt) return { state: 'unknown', label: 'Freshness unknown · Prometheus sample time unavailable' }
  const sampleTime = Date.parse(evidence.sampleAt)
  if (!Number.isFinite(sampleTime) || sampleTime > now) {
    return { state: 'unknown', label: 'Freshness unknown · Prometheus sample time is not usable' }
  }
  const ageSeconds = Math.floor((now - sampleTime) / 1000)
  const label = ageSeconds > staleAfterSeconds ? `Stale last-known value · input sample age ${formatAge(ageSeconds)}` : `Fresh measured value · input sample age ${formatAge(ageSeconds)}`
  return { state: ageSeconds > staleAfterSeconds ? 'stale' : 'fresh', label, sampleAt: evidence.sampleAt }
}
