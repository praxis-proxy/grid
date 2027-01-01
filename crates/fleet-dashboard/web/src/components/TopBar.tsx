import type { AppConfig, FleetSummary, Health } from '../api/types'
import type { StreamStatus } from '../lib/fleetState'
import LivePill from './LivePill'
import StatusPill from './StatusPill'

export interface TopBarProps {
  inventorySource: string
  metricsMode: AppConfig['metricsMode']
  version: string
  status: StreamStatus
  lastUpdate: number | null
  summary: FleetSummary | null
  healthFilter: Health | null
  onHealthFilterChange: (health: Health | null) => void
  /** Signed-in user from oauth-proxy; null hides the name and the sign-out link. */
  user: string | null
  demo?: boolean
}

export const SIGN_OUT_URL = '/oauth/sign_out'

export default function TopBar({ inventorySource, metricsMode, version, status, lastUpdate, summary, healthFilter, onHealthFilterChange, user, demo = false }: TopBarProps) {
  const metricsSource = metricsMode === null ? 'source not reported' : metricsMode === 'central' ? 'central Prometheus' : metricsMode === 'demo' ? 'demo metrics' : 'site Prometheus'
  return (
    <header className="flex h-12 min-w-0 items-center gap-3 border-b border-line bg-surface px-4 text-sm max-md:h-auto max-md:min-h-12 max-md:flex-wrap max-md:gap-x-2 max-md:gap-y-2 max-md:px-2 max-md:py-2">
      <span className="shrink-0 font-semibold tracking-[0.18em] text-ink max-md:text-xs max-md:tracking-[0.1em]">AI GRID FLEET</span>
      {demo ? <span className="shrink-0 rounded border border-degraded/60 px-1.5 py-0.5 text-[10px] font-semibold text-degraded">SYNTHETIC DEMO</span> : null}
      <div
        role="group"
        aria-label="Dashboard data sources"
        title={version ? `Dashboard version ${version}` : undefined}
        className="flex min-w-0 flex-wrap items-center gap-x-2 text-[10px] leading-tight text-ink-2 max-md:order-2 max-md:w-full"
      >
        <span>Inventory · <strong className="font-medium text-ink">{inventorySource}</strong></span>
        <span>Metrics · <strong className="font-medium text-ink">{metricsSource}</strong></span>
      </div>
      <div className="max-md:order-3 max-md:w-full">
        <StatusPill summary={summary} filter={healthFilter} onFilterChange={onHealthFilterChange} />
      </div>
      <div className="ml-auto flex min-w-0 items-center gap-3 max-md:gap-1">
        <LivePill status={status} lastUpdate={lastUpdate} demo={demo} />
        {user ? (
          <span className="flex items-center gap-2 text-xs text-ink-2">
            <span className="text-ink max-md:hidden">{user}</span>
            <a href={SIGN_OUT_URL} className="underline hover:text-ink">
              Sign out
            </a>
          </span>
        ) : null}
      </div>
    </header>
  )
}
