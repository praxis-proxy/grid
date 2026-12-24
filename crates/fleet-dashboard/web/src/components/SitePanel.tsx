import { useEffect, useId, useRef, useState } from 'react'
import type { Site, Thresholds } from '../api/types'
import { useNow } from '../hooks/useAgeTicker'
import { useFocusTrap } from '../hooks/useFocusTrap'
import { useSiteDetail } from '../hooks/useSiteDetail'
import { metricFreshnessStatus } from '../lib/freshness'
import { ageSeconds, formatAge, formatCompact, formatMs, formatPct } from '../lib/format'
import { healthLabel } from '../lib/health'
import { tabId, tabPanelId } from '../lib/tabs'
import { crossesThreshold } from '../lib/thresholds'
import HealthShape from './HealthShape'
import AddressRow from './panel/AddressRow'
import LocationDetails from './LocationDetails'
import HistoryTab from './panel/HistoryTab'
import KpiTile from './panel/KpiTile'
import LastError from './panel/LastError'
import ModelsTable from './panel/ModelsTable'
import Tabs from './panel/Tabs'
import TenantBar from './panel/TenantBar'

export interface SitePanelProps {
  site: Site
  onClose: () => void
  /** The fleet snapshot's generatedAt, so the detail refreshes once per poll while the panel is open. */
  refreshKey?: string
  thresholds: Thresholds
  pollIntervalSeconds?: number
  sampleStaleAfterSeconds?: number
  metricsMode?: 'perSite' | 'central' | 'demo' | null
}

type TabKey = 'overview' | 'models' | 'tenants' | 'history'

/** What a down site's tiles show instead of stale numbers. */
export const DOWN_VALUE = '—'

function queryStatus(site: Site, key: string, value: number | null): string | null {
  if (site.metricsReachable === false) return 'metrics API unreachable'
  if (key === 'gpuUtil' && site.failedQueries.includes('gpuUtilFallback')) {
    return value === null ? 'KV-cache fallback query failed' : 'value available · KV-cache fallback query failed'
  }
  if (site.failedQueries.includes(key)) return value === null ? 'query failed' : 'value available · query failed'
  if (site.missingMetrics.includes(key)) return 'no series returned'
  if (value === null && site.metricsReachable === null) return 'query status unavailable'
  if (value === null) return 'query not configured'
  return null
}

function reportEmptyMessage(site: Site, key: 'models' | 'tenants', label: string, reported: boolean): string {
  if (site.metricsReachable === false) return `${label} data unavailable · metrics API unreachable`
  if (site.failedQueries.includes(key)) return `${label} query failed`
  if (site.missingMetrics.includes(key)) return `${label} query returned no series`
  if (!reported && site.metricsReachable === null) return `${label} query status unavailable`
  if (!reported) return `${label} query not configured`
  return `No ${label.toLowerCase()} series in this poll`
}

const BADGE_TONE: Record<Site['health'], string> = {
  unknown: 'bg-unknown/15 text-ink-2',
  green: 'bg-healthy/15 text-healthy',
  yellow: 'bg-degraded/15 text-degraded',
  red: 'bg-down/15 text-down',
}

export default function SitePanel({
  site,
  onClose,
  refreshKey,
  thresholds,
  pollIntervalSeconds = 15,
  sampleStaleAfterSeconds = 45,
  metricsMode = 'perSite',
}: SitePanelProps) {
  const { detail, loading, error } = useSiteDetail(site.name, refreshKey)
  const [tab, setTab] = useState<TabKey>('overview')
  const panelRef = useRef<HTMLElement>(null)
  const closeButtonRef = useRef<HTMLButtonElement>(null)
  const titleId = useId()
  const now = useNow(site.lastSeen !== null)
  const title = site.displayName || site.name
  const unavailable = site.metricsReachable === false

  const gpu = metricFreshnessStatus(site, 'gpuUtil', site.gpus.utilPct !== null, now, sampleStaleAfterSeconds)
  const queue = metricFreshnessStatus(site, 'queueDepth', site.queueDepth !== null, now, sampleStaleAfterSeconds)
  const latency = metricFreshnessStatus(site, 'p50LatencyMs', site.p50LatencyMs !== null, now, sampleStaleAfterSeconds)

  useFocusTrap(panelRef, closeButtonRef)

  // Escape closes from anywhere: operators use it as the universal "back".
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [onClose])

  const updatedAge = ageSeconds(site.lastSeen, now)
  const updatedText = updatedAge === null ? 'no poll has received a metrics response' : `last responding poll ${formatAge(updatedAge)}`
  const updatedTitle = site.lastSeen
    ? `Collector poll timestamp ${new Date(site.lastSeen).toLocaleString()}; at least one query answered; not the underlying exporter sample timestamp`
    : 'No poll has received a successful metrics API response for this site'
  const reasonClass = site.health === 'red' ? 'text-down' : site.health === 'yellow' ? 'text-degraded' : 'text-ink-2'
  const sourceStatus = site.metricsReachable === null ? 'Source status unavailable from this backend' : site.metricsReachable
    ? site.lastError
      ? 'Metrics API responding · some queries failed'
      : 'Metrics API responding'
    : 'Metrics API unreachable now'
  const modeLabel = metricsMode === null ? 'source not reported' : metricsMode === 'central' ? 'central Prometheus' : metricsMode === 'demo' ? 'synthetic data' : 'site Prometheus'
  const points = detail?.series.points ?? null
  const tabs = [
    { id: 'overview', label: 'Overview' },
    { id: 'models', label: `Models (${site.modelsReported ? site.models.length : '--'})` },
    { id: 'tenants', label: `Tenants (${site.tenantsReported ? site.tenants.length : '--'})` },
    { id: 'history', label: 'History' },
  ] as const

  return (
    <section
      ref={panelRef}
      role="dialog"
      aria-labelledby={titleId}
      className="fleet-panel flex h-full min-h-0 flex-col bg-surface text-sm"
    >
      <header className="flex items-start gap-2 border-b border-line p-3">
        <span className="pt-1">
          <HealthShape health={site.health} size={11} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <h2 id={titleId} className="truncate text-lg font-semibold text-ink">
              {title}
            </h2>
            <span className={`shrink-0 rounded px-1.5 py-0.5 text-xs font-medium ${BADGE_TONE[site.health]}`}>{healthLabel(site.health)}</span>
          </div>
          <p className="truncate text-xs text-ink-2">
            {[site.region, site.dc].filter(Boolean).join(' · ')}
          </p>
          {site.reasons.length > 0 ? (
            <ul className={`mt-1 list-disc pl-4 text-xs ${reasonClass}`}>
              {site.reasons.map((reason) => (
                <li key={reason}>{reason}</li>
              ))}
            </ul>
          ) : null}
        </div>
        <button
          type="button"
          ref={closeButtonRef}
          onClick={onClose}
          aria-label="Close panel"
          className="flex h-7 w-7 items-center justify-center rounded text-lg leading-none text-ink-2 hover:bg-surface-2 hover:text-ink"
        >
          <span aria-hidden="true">×</span>
        </button>
      </header>
      <Tabs label="Site sections" tabs={tabs} active={tab} onChange={setTab} />
      <div role="tabpanel" id={tabPanelId(tab)} aria-labelledby={tabId(tab)} className="min-h-0 flex-1 overflow-y-auto p-3">
        {tab === 'overview' ? (
          <div className="grid grid-cols-2 gap-2">
            <LocationDetails label="Site location" region={site.region} lat={site.lat} lng={site.lng} source={site.locationSource} />
            <section aria-label="Metrics source and freshness" className="col-span-2 rounded border border-line bg-surface-2 px-2 py-2 text-xs">
              <p className={site.metricsReachable === null ? 'text-ink-2' : site.metricsReachable ? 'text-healthy' : 'text-down'}>{sourceStatus}</p>
              <p className="mt-1 break-all text-ink-2">Source · {modeLabel} · <span className="font-mono text-ink">{site.metricsSource || (site.metricsReachable === null ? 'address unavailable' : 'Prometheus source not configured')}</span></p>
              <p className="mt-1 text-ink-2" title={updatedTitle}>
                {updatedText} · dashboard poll every {pollIntervalSeconds} s
              </p>
              <p className="mt-1 text-ink-3">This poll time is separate from the Prometheus sample age shown on each metric.</p>
            </section>
            <KpiTile
              label="GPU util"
              value={unavailable ? DOWN_VALUE : formatPct(site.gpus.utilPct)}
              hint={queryStatus(site, 'gpuUtil', site.gpus.utilPct) ?? `warn at ${thresholds.gpuUtilWarn}%`}
              warn={!unavailable && (!site.metricFreshness?.gpuUtil || gpu.state === 'fresh') && crossesThreshold(site.gpus.utilPct, thresholds.gpuUtilWarn)}
              points={points}
              field="gpuUtil"
              freshness={gpu}
            />
            <KpiTile
              label="Queue"
              value={unavailable ? DOWN_VALUE : formatCompact(site.queueDepth)}
              hint={queryStatus(site, 'queueDepth', site.queueDepth) ?? `warn at ${thresholds.queueWarn}`}
              warn={!unavailable && (!site.metricFreshness?.queueDepth || queue.state === 'fresh') && crossesThreshold(site.queueDepth, thresholds.queueWarn)}
              points={points}
              field="queueDepth"
              freshness={queue}
            />
            <KpiTile
              label="Requests/s"
              value={unavailable ? DOWN_VALUE : formatCompact(site.rps)}
              hint={queryStatus(site, 'rps', site.rps) ?? 'request rate'}
              warn={false}
              points={null}
              field="tokensPerSec"
              freshness={metricFreshnessStatus(site, 'rps', site.rps !== null, now, sampleStaleAfterSeconds)}
            />
            <KpiTile
              label="p50 latency"
              value={unavailable ? DOWN_VALUE : formatMs(site.p50LatencyMs)}
              hint={queryStatus(site, 'p50LatencyMs', site.p50LatencyMs) ?? `warn at ${formatMs(thresholds.latencyWarnMs)}`}
              warn={!unavailable && (!site.metricFreshness?.p50LatencyMs || latency.state === 'fresh') && crossesThreshold(site.p50LatencyMs, thresholds.latencyWarnMs)}
              points={null}
              field="tokensPerSec"
              freshness={latency}
            />
            <KpiTile
              label="Tokens/s"
              value={unavailable ? DOWN_VALUE : formatCompact(site.tokensPerSec)}
              hint={queryStatus(site, 'tokensPerSec', site.tokensPerSec) ?? (site.gpus.total === null ? 'GPU count unavailable' : `${site.gpus.total} GPUs`)}
              warn={false}
              points={points}
              field="tokensPerSec"
              freshness={metricFreshnessStatus(site, 'tokensPerSec', site.tokensPerSec !== null, now, sampleStaleAfterSeconds)}
            />
            <KpiTile
              label="Ready endpoints"
              value={unavailable ? DOWN_VALUE : formatCompact(site.readyEndpoints)}
              hint={queryStatus(site, 'readyEndpoints', site.readyEndpoints) ?? 'inference readiness'}
              warn={false}
              points={null}
              field="tokensPerSec"
              freshness={metricFreshnessStatus(site, 'readyEndpoints', site.readyEndpoints !== null, now, sampleStaleAfterSeconds)}
            />
            {loading ? <p className="col-span-2 text-xs text-ink-2">Loading 20 minute history</p> : null}
            {error ? <p className="col-span-2 text-xs text-down">{error}</p> : null}
          </div>
        ) : null}
        {tab === 'models' ? <ModelsTable models={site.models} reported={site.modelsReported} emptyMessage={reportEmptyMessage(site, 'models', 'Model', site.modelsReported)} /> : null}
        {tab === 'tenants' ? <TenantBar tenants={site.tenants} reported={site.tenantsReported} emptyMessage={reportEmptyMessage(site, 'tenants', 'Tenant', site.tenantsReported)} /> : null}
        {tab === 'history' ? <HistoryTab series={detail?.series ?? null} loading={loading} error={error} /> : null}
      </div>
      <LastError error={site.lastError} />
      <AddressRow address={site.address} />
    </section>
  )
}
