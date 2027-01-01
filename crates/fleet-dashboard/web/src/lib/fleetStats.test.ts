import { describe, expect, it } from 'vitest'
import { makeSeries, makeSite } from '../test/fixtures'
import {
  fleetP50,
  fleetQueueDepth,
  formatPctDelta,
  formatPointsDelta,
  placedCounts,
  seriesDelta,
  tenantLeader,
  topQueue,
  totalRunning,
} from './fleetStats'

const ohio = makeSite({ name: 'ohio', gpus: { total: 64, utilPct: 67 }, p50LatencyMs: 800, queueDepth: 12, tenants: [{ name: 'research', sharePct: 60 }, { name: 'platform', sharePct: 40 }] })
const london = makeSite({ name: 'london', gpus: { total: 16, utilPct: 91 }, p50LatencyMs: 1200, queueDepth: 60, models: [{ name: 'mistral-7b', running: 2 }], tenants: [{ name: 'platform', sharePct: 100 }] })
const lima = makeSite({ name: 'lima', health: 'red', placed: false, gpus: { total: 4, utilPct: null }, p50LatencyMs: null, queueDepth: null, models: [], modelsReported: false, tenants: [], tenantsReported: false })
const sites = [ohio, london, lima]

describe('seriesDelta', () => {
  it('compares the first and last known points, skipping nulls', () => {
    expect(seriesDelta(makeSeries().points, 'gpuUtil')).toEqual({ first: 55, last: 61, delta: 6, pct: (100 * 6) / 55 })
  })
  it('is unknown with fewer than two known points or a zero baseline', () => {
    expect(seriesDelta([], 'gpuUtil')).toEqual({ first: null, last: null, delta: null, pct: null })
    expect(seriesDelta([{ t: 'a', gpuUtil: 5, queueDepth: null, tokensPerSec: null }], 'gpuUtil')).toEqual({ first: 5, last: 5, delta: null, pct: null })
    const fromZero = [
      { t: 'a', gpuUtil: null, queueDepth: null, tokensPerSec: 0 },
      { t: 'b', gpuUtil: null, queueDepth: null, tokensPerSec: 10 },
    ]
    expect(seriesDelta(fromZero, 'tokensPerSec')).toEqual({ first: 0, last: 10, delta: 10, pct: null })
  })
})

describe('delta formatting', () => {
  it('signs points and percents and rounds', () => {
    expect(formatPointsDelta(3.4)).toBe('+3 pts')
    expect(formatPointsDelta(-11.6)).toBe('-12 pts')
    expect(formatPointsDelta(0)).toBe('0 pts')
    expect(formatPointsDelta(null)).toBe('--')
    expect(formatPctDelta(12.3)).toBe('+12%')
    expect(formatPctDelta(-0.4)).toBe('0%')
    expect(formatPctDelta(null)).toBe('--')
  })
})

describe('fleet aggregates', () => {
  it('weights p50 by GPUs only when every site reports the required values', () => {
    expect(fleetP50([ohio, london])).toBe((800 * 64 + 1200 * 16) / 80)
    expect(fleetP50(sites)).toBeNull()
    expect(fleetP50([lima])).toBeNull()
  })
  it('sums queue depth and finds the top contributor only with complete values', () => {
    expect(fleetQueueDepth([ohio, london])).toBe(72)
    expect(fleetQueueDepth(sites)).toBeNull()
    expect(fleetQueueDepth([lima])).toBeNull()
    expect(topQueue([ohio, london])?.name).toBe('london')
    expect(topQueue(sites)).toBeNull()
    expect(topQueue([lima])).toBeNull()
  })
  it('counts running models', () => {
    expect(totalRunning([ohio, london])).toBe(8)
    expect(totalRunning(sites)).toBeNull()
  })
  it('names the tenant with the largest GPU-weighted share', () => {
    expect(tenantLeader([ohio, london])).toEqual({ name: 'platform', gpus: 0.4 * 64 + 16 })
    expect(tenantLeader(sites)).toBeNull()
    expect(tenantLeader([lima])).toBeNull()
  })
  it('counts placed and unplaced sites', () => {
    expect(placedCounts(sites)).toEqual({ placed: 2, unplaced: 1 })
  })
})
