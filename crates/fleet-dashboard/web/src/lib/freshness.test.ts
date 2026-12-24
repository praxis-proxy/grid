import { describe, expect, it } from 'vitest'
import { makeSite } from '../test/fixtures'
import { metricFreshnessStatus } from './freshness'

const NOW = Date.parse('2026-12-09T12:00:00Z')

describe('metricFreshnessStatus', () => {
  it('keeps a fresh measured zero distinct from no sample', () => {
    const fresh = makeSite({ readyEndpoints: 0, metricFreshness: { readyEndpoints: { sampleAt: '2026-12-09T11:59:50Z', queryFailed: false } } })
    const missing = makeSite({ readyEndpoints: null, missingMetrics: ['readyEndpoints'] })
    expect(metricFreshnessStatus(fresh, 'readyEndpoints', true, NOW, 45)).toMatchObject({ state: 'fresh', label: 'Fresh measured value · input sample age 10s ago' })
    expect(metricFreshnessStatus(missing, 'readyEndpoints', false, NOW, 45)).toMatchObject({ state: 'missing', label: 'No Prometheus sample' })
  })

  it('marks an old sample returned by a successful query stale while retaining the value', () => {
    const site = makeSite({ queueDepth: 12, metricFreshness: { queueDepth: { sampleAt: '2026-12-09T11:58:00Z', queryFailed: false } } })
    expect(site.queueDepth).toBe(12)
    expect(metricFreshnessStatus(site, 'queueDepth', true, NOW, 45)).toMatchObject({ state: 'stale', label: 'Stale last-known value · input sample age 2m ago' })
  })

  it('uses separate timestamps for metrics from the same site', () => {
    const site = makeSite({
      metricFreshness: {
        gpuUtil: { sampleAt: '2026-12-09T11:59:55Z', queryFailed: false },
        queueDepth: { sampleAt: '2026-12-09T11:58:00Z', queryFailed: false },
      },
    })
    expect(metricFreshnessStatus(site, 'gpuUtil', true, NOW, 45).state).toBe('fresh')
    expect(metricFreshnessStatus(site, 'queueDepth', true, NOW, 45).state).toBe('stale')
  })

  it('shows freshness unknown for older responses or failed timestamp queries', () => {
    const olderResponse = { ...makeSite(), metricFreshness: undefined }
    expect(metricFreshnessStatus(olderResponse, 'gpuUtil', true, NOW, 45).state).toBe('unknown')
    expect(metricFreshnessStatus(olderResponse, 'gpuUtil', true, NOW, 45).label).toContain('Prometheus sample time unavailable')
    const site = makeSite({ metricFreshness: { gpuUtil: { sampleAt: null, queryFailed: true } } })
    expect(metricFreshnessStatus(site, 'gpuUtil', true, NOW, 45).label).toContain('timestamp query failed')
  })

  it('explains query failure and recovery without displaying a last-known value after failure', () => {
    const failed = makeSite({ queueDepth: null, metricsReachable: true, failedQueries: ['queueDepth'], metricFreshness: {} })
    const recovered = makeSite({ queueDepth: 0, failedQueries: [], metricFreshness: { queueDepth: { sampleAt: '2026-12-09T11:59:59Z', queryFailed: false } } })
    expect(metricFreshnessStatus(failed, 'queueDepth', false, NOW, 45)).toMatchObject({ state: 'error', label: 'Query failed · no last-known value displayed' })
    expect(metricFreshnessStatus(recovered, 'queueDepth', true, NOW, 45).state).toBe('fresh')
  })
})
