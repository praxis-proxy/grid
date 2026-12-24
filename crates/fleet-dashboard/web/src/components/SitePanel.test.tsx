import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { makeSite, makeSiteDetail, testConfig } from '../test/fixtures'
import { stubFetchRoutes } from '../test/http'
import SitePanel from './SitePanel'

const site = makeSite({ health: 'yellow', reasons: ['queue depth 60 >= 50'], queueDepth: 60 })
const thresholds = testConfig.thresholds

function renderPanel(props: Partial<React.ComponentProps<typeof SitePanel>> = {}) {
  const onClose = vi.fn()
  render(<SitePanel site={site} onClose={onClose} thresholds={thresholds} {...props} />)
  return { onClose }
}

describe('SitePanel', () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    vi.setSystemTime(new Date('2026-09-06T12:00:45Z'))
    // Block body on purpose: a function returned from beforeEach is treated as a cleanup hook by vitest.
    stubFetchRoutes({ '/api/v1/sites/': makeSiteDetail() })
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.useRealTimers()
  })

  it('is a dialog named by the site, with badge, meta line, reasons and threshold-labelled tiles', async () => {
    renderPanel()
    const dialog = screen.getByRole('dialog', { name: 'Ohio' })
    expect(dialog).toBeInTheDocument()
    expect(within(dialog).getByText('Degraded')).toBeInTheDocument()
    expect(screen.getByText('us-east-2 · aws-us-east-2')).toBeInTheDocument()
    expect(screen.getByRole('region', { name: 'Site location' })).toHaveTextContent('Configured coordinates')
    expect(screen.getByRole('region', { name: 'Site location' })).toHaveTextContent('Coordinates · 40.0900° N, 82.7500° W')
    expect(screen.getByRole('region', { name: 'Metrics source and freshness' })).toHaveTextContent('Metrics API responding')
    expect(screen.getByRole('region', { name: 'Metrics source and freshness' })).toHaveTextContent('last responding poll 45s ago · dashboard poll every 15 s')
    expect(screen.getByRole('region', { name: 'Metrics source and freshness' })).toHaveTextContent('This poll time is separate from the Prometheus sample age shown on each metric.')
    expect(screen.getByText('queue depth 60 >= 50').closest('ul')).toHaveClass('text-degraded')

    const util = screen.getByRole('group', { name: 'GPU util' })
    expect(util).toHaveTextContent('67%')
    expect(util).toHaveTextContent('warn at 90%')
    expect(util).toHaveTextContent('Freshness unknown · Prometheus sample time unavailable')
    expect(util).not.toHaveAttribute('data-warn')
    const queue = screen.getByRole('group', { name: 'Queue' })
    expect(queue).toHaveTextContent('60')
    expect(queue).toHaveTextContent('warn at 50')
    expect(queue).toHaveAttribute('data-warn', 'true')
    expect(screen.getByRole('group', { name: 'p50 latency' })).toHaveTextContent('812 ms')
    expect(screen.getByRole('group', { name: 'Tokens/s' })).toHaveTextContent('64 GPUs')

    expect(screen.getByText('Loading 20 minute history')).toBeInTheDocument()
    expect(await screen.findByRole('tab', { name: 'Models (1)' })).toBeInTheDocument()
    expect(screen.queryByText('Loading 20 minute history')).not.toBeInTheDocument()
  })

  it('retains a stale p50 without raising a warning when the request rate is fresh', () => {
    renderPanel({ site: makeSite({ p50LatencyMs: 6000, metricFreshness: {
      p50LatencyMs: { sampleAt: '2026-09-06T11:59:00Z', queryFailed: false },
      rps: { sampleAt: '2026-09-06T12:00:45Z', queryFailed: false },
    } }) })
    const latency = screen.getByRole('group', { name: 'p50 latency' })
    expect(latency).toHaveTextContent('Stale last-known value')
    expect(latency).not.toHaveAttribute('data-warn')
    expect(screen.getByRole('group', { name: 'Requests/s' })).toHaveTextContent('Fresh measured value')
  })

  it('shows dashes when the metrics API is unreachable, independently of health', () => {
    renderPanel({ site: makeSite({ health: 'red', metricsReachable: false, reasons: ['metrics unreachable'], gpus: { total: null, utilPct: null }, queueDepth: null }) })
    expect(screen.getByRole('region', { name: 'Metrics source and freshness' })).toHaveTextContent('last responding poll 45s ago')
    expect(screen.getByRole('group', { name: 'GPU util' })).toHaveTextContent('—')
    expect(screen.getByRole('group', { name: 'GPU util' })).toHaveTextContent('metrics API unreachable')
    expect(screen.getByRole('group', { name: 'Queue' })).not.toHaveAttribute('data-warn')
    expect(screen.getByRole('group', { name: 'p50 latency' })).toHaveTextContent('—')
    expect(screen.getByText('metrics unreachable').closest('ul')).toHaveClass('text-down')
  })

  it('keeps measured zero values visible on an unhealthy but reachable site', () => {
    renderPanel({
      site: makeSite({
        health: 'red',
        reasons: ['no ready inference endpoints'],
        metricsReachable: true,
        readyEndpoints: 0,
        gpus: { total: 0, utilPct: 0 },
        rps: 0,
        tokensPerSec: 0,
        queueDepth: 0,
      }),
    })
    expect(screen.getByRole('region', { name: 'Metrics source and freshness' })).toHaveTextContent('Metrics API responding')
    expect(screen.getByRole('group', { name: 'GPU util' })).toHaveTextContent('0%')
    expect(screen.getByRole('group', { name: 'Ready endpoints' })).toHaveTextContent('0')
    expect(screen.getByRole('group', { name: 'Queue' })).toHaveTextContent('0')
    expect(screen.getByRole('group', { name: 'Queue' })).toHaveTextContent('Freshness unknown')
    expect(screen.getByText('no ready inference endpoints').closest('ul')).toHaveClass('text-down')
  })

  it('shows fresh zero and stale samples independently for metrics on one site', () => {
    renderPanel({
      site: makeSite({
        queueDepth: 0,
        metricFreshness: {
          gpuUtil: { sampleAt: '2026-09-06T11:59:00Z', queryFailed: false },
          queueDepth: { sampleAt: '2026-09-06T12:00:40Z', queryFailed: false },
        },
      }),
    })
    const gpuTile = screen.getByRole('group', { name: 'GPU util' })
    const queueTile = screen.getByRole('group', { name: 'Queue' })
    expect(gpuTile.querySelector('[data-freshness]')).toHaveAttribute('data-freshness', 'stale')
    expect(gpuTile).toHaveTextContent('Stale last-known value · input sample age 1m ago')
    expect(queueTile.querySelector('[data-freshness]')).toHaveAttribute('data-freshness', 'fresh')
    expect(queueTile).toHaveTextContent('Fresh measured value · input sample age 5s ago')
    expect(screen.getByRole('group', { name: 'Queue' })).toHaveTextContent('0')
  })

  it('shows missing metrics as unreported instead of a measured zero', () => {
    renderPanel({
      site: makeSite({
        health: 'unknown',
        reasons: ['No inference telemetry'],
        metricsReachable: true,
        readyEndpoints: null,
        gpus: { total: null, utilPct: null },
        rps: null,
        tokensPerSec: null,
        queueDepth: null,
        missingMetrics: ['readyEndpoints', 'gpuTotal', 'gpuUtil', 'rps', 'tokensPerSec', 'queueDepth'],
      }),
    })
    expect(screen.getByRole('dialog', { name: 'Ohio' })).toHaveTextContent('Unknown')
    expect(screen.getByText('No inference telemetry')).toBeInTheDocument()
    expect(screen.getByRole('group', { name: 'GPU util' })).toHaveTextContent('no series returned')
    expect(screen.getByRole('group', { name: 'Ready endpoints' })).toHaveTextContent('no series returned')
    expect(screen.getByRole('group', { name: 'Tokens/s' })).toHaveTextContent('--')
    expect(screen.getByRole('region', { name: 'Metrics source and freshness' })).toHaveTextContent('https://thanos.aigrid-ds-spoke1.example')
  })

  it('labels failed metric queries separately from empty query results', () => {
    renderPanel({ site: makeSite({ rps: null, failedQueries: ['rps'] }) })
    expect(screen.getByRole('group', { name: 'Requests/s' })).toHaveTextContent('query failed')
    expect(screen.getByRole('group', { name: 'Requests/s' })).toHaveTextContent('Query failed · no last-known value displayed')
  })

  it('labels disabled queries as not configured', () => {
    renderPanel({ site: makeSite({ readyEndpoints: null, gpus: { total: null, utilPct: null } }) })
    expect(screen.getByRole('group', { name: 'GPU util' })).toHaveTextContent('query not configured')
    expect(screen.getByRole('group', { name: 'Ready endpoints' })).toHaveTextContent('query not configured')
  })

  it('labels the KV-cache fallback failure on the GPU utilization tile', () => {
    renderPanel({ site: makeSite({ gpus: { total: 4, utilPct: null }, failedQueries: ['gpuUtilFallback'] }) })
    expect(screen.getByRole('group', { name: 'GPU util' })).toHaveTextContent('KV-cache fallback query failed')
  })

  it('switches between the models, tenants and history tabs', async () => {
    renderPanel()
    fireEvent.click(screen.getByRole('tab', { name: 'Models (1)' }))
    expect(screen.getByRole('cell', { name: 'llama-3.1-70b' })).toBeInTheDocument()
    expect(screen.getByRole('img', { name: '6 of 6' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('tab', { name: 'Tenants (2)' }))
    expect(screen.getByRole('img', { name: 'research 60%, platform 40%' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('tab', { name: 'History' }))
    expect(await screen.findByText('Last 20 minutes · step 30 s')).toBeInTheDocument()
    expect(screen.getByText('min 60% · max 67%')).toBeInTheDocument()
    expect(screen.getByRole('tabpanel')).toHaveAttribute('aria-labelledby', 'tab-history')
  })

  it('keeps the last error collapsed in a monospace block and copies the address', async () => {
    const writeText = vi.fn(() => Promise.resolve())
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } })
    renderPanel({ site: makeSite({ lastError: 'dial tcp: i/o timeout' }) })
    const details = screen.getByText('Last error').closest('details')
    expect(details).not.toHaveAttribute('open')
    expect(screen.getByText('dial tcp: i/o timeout')).toHaveClass('font-mono')
    fireEvent.click(screen.getByRole('button', { name: /Copy address/ }))
    expect(writeText).toHaveBeenCalledWith('gateway.apps.aigrid-ds-spoke1.example.internal')
    await waitFor(() => expect(screen.getByRole('button', { name: /Copy address/ })).toHaveTextContent('Copied'))
  })

  it('closes on Escape and on the close button', () => {
    const { onClose } = renderPanel()
    fireEvent.keyDown(window, { key: 'Escape' })
    expect(onClose).toHaveBeenCalledTimes(1)
    fireEvent.click(screen.getByRole('button', { name: 'Close panel' }))
    expect(onClose).toHaveBeenCalledTimes(2)
  })

  it('shows the detail fetch error', async () => {
    stubFetchRoutes({})
    renderPanel()
    expect(await screen.findByText('not found')).toBeInTheDocument()
  })

  it('handles sites with no models or tenants', () => {
    renderPanel({ site: makeSite({ models: [], modelsReported: false, tenants: [], tenantsReported: false }) })
    fireEvent.click(screen.getByRole('tab', { name: 'Models (--)' }))
    expect(screen.getByText('Model query not configured')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('tab', { name: 'Tenants (--)' }))
    expect(screen.getByText('Tenant query not configured')).toBeInTheDocument()
  })

  it('includes the last-error summary in the focus trap when there is no address to copy', () => {
    renderPanel({ site: makeSite({ lastError: 'boom', address: '' }) })
    const summary = screen.getByText('Last error')
    summary.focus()
    expect(document.activeElement).toBe(summary)
    fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Tab' })
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Close panel' }))
    fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Tab', shiftKey: true })
    expect(document.activeElement).toBe(summary)
  })

  it('focuses the close button on mount, traps Tab inside, and restores focus to the trigger on unmount', () => {
    // Copy address is only focusable (and in the trap) when the page can copy at all.
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText: vi.fn() } })
    const trigger = document.createElement('button')
    document.body.appendChild(trigger)
    trigger.focus()

    const { unmount } = render(<SitePanel site={site} onClose={() => {}} thresholds={thresholds} />)
    const close = screen.getByRole('button', { name: 'Close panel' })
    expect(document.activeElement).toBe(close)
    fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Tab', shiftKey: true })
    expect(document.activeElement).toBe(screen.getByRole('button', { name: /Copy address/ }))
    fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Tab' })
    expect(document.activeElement).toBe(close)

    unmount()
    expect(document.activeElement).toBe(trigger)
    trigger.remove()
  })
})
