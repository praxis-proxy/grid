import { useMemo, useState } from 'react'
import type { Health, SeriesRange } from './api/types'
import AttentionStrip from './components/AttentionStrip'
import FleetMap from './components/FleetMap'
import FleetOverlay, { type FleetOverlayKind } from './components/FleetOverlay'
import HubPanel from './components/HubPanel'
import RosterRail from './components/RosterRail'
import SitePanel from './components/SitePanel'
import StaleBanner from './components/StaleBanner'
import SummaryStrip from './components/SummaryStrip'
import TopBar from './components/TopBar'
import { useConfig } from './hooks/useConfig'
import { useFleet } from './hooks/useFleet'
import { NARROW_SCREEN_QUERY, useMediaQuery } from './hooks/useMediaQuery'
import { hubSelectionKey, useSelectedSite } from './hooks/useSelectedSite'
import { useSeries } from './hooks/useSeries'
import { mainColumns } from './lib/layout'

export default function App() {
  const config = useConfig()
  const fleet = useFleet(config.pollIntervalSeconds)
  const { selected, source: selectedSource, select, clear } = useSelectedSite()
  const [range, setRange] = useState<SeriesRange>('1h')
  const [healthFilter, setHealthFilter] = useState<Health | null>(null)
  const [rosterCollapsed, setRosterCollapsed] = useState(false)
  const narrow = useMediaQuery(NARROW_SCREEN_QUERY)
  const mobile = useMediaQuery('(max-width: 767px)')
  const { series, error: seriesError } = useSeries(range)
  // Tile deltas always compare against one hour ago, whatever the chart shows.
  const { series: hourly } = useSeries('1h')
  const snapshot = fleet.snapshot
  const sites = useMemo(() => snapshot?.sites ?? [], [snapshot])
  const placed = useMemo(() => sites.filter((site) => site.placed), [sites])
  const selectedSite = useMemo(() => sites.find((site) => site.name === selected) ?? null, [sites, selected])
  const hub = snapshot?.hub ?? config.hub
  const selectedHub = hub && selected === hubSelectionKey(hub.name) ? hub : null
  const collapsed = narrow || rosterCollapsed
  const stale = fleet.status === 'stale'
  const overlay: FleetOverlayKind | null =
    snapshot === null
      ? fleet.errorStatus === 503
        ? 'waiting'
        : fleet.error !== null
          ? 'error'
          : 'loading'
      : sites.length === 0
        ? 'empty'
        : null

  return (
    <div className="grid h-screen min-w-0 grid-rows-[48px_minmax(0,1fr)_200px] bg-bg text-ink max-md:h-auto max-md:min-h-screen max-md:grid-rows-[auto_minmax(420px,1fr)_auto]">
      <TopBar
        inventorySource="epp-clusters"
        metricsMode={config.metricsMode}
        version={config.version}
        status={fleet.status}
        lastUpdate={fleet.lastUpdate}
        summary={snapshot?.summary ?? null}
        healthFilter={healthFilter}
        onHealthFilterChange={setHealthFilter}
        user={config.user}
        demo={config.demo}
      />
      <main
        className="relative grid min-h-0 min-w-0 max-md:min-h-[420px]"
        style={{ gridTemplateColumns: mobile ? '56px minmax(0,1fr)' : mainColumns(collapsed, selectedSite !== null || selectedHub !== null) }}
      >
        <RosterRail
          sites={sites}
          selected={selected}
          onSelect={select}
          onClear={clear}
          healthFilter={healthFilter}
          pollIntervalSeconds={config.pollIntervalSeconds}
          collapsed={collapsed}
          onCollapsedChange={setRosterCollapsed}
          forced={narrow}
          unavailable={overlay === 'error'}
          loading={overlay === 'loading' || overlay === 'waiting'}
        />
        <div className="relative flex min-h-0 min-w-0 flex-col">
          {stale ? <StaleBanner lastUpdate={fleet.lastUpdate} /> : null}
          <div className="relative min-h-0 flex-1">
          {/*
            Rendered before FleetMap (and its map tools/Leaflet container) so the
            attention chips are reached by Tab before the zoom control and map
            tools, even though they visually sit over the map's top-left corner
            via absolute positioning below -- capped so it never runs under the
            map tools at the top right.
          */}
          <div className="pointer-events-none absolute top-3 left-3 z-[1001] max-w-[calc(100%-1rem)] md:max-w-[calc(100%-460px)] [&>*]:pointer-events-auto">
            <AttentionStrip sites={sites} selected={selected} onSelect={select} />
          </div>
          <FleetMap sites={placed} hub={hub} routes={snapshot?.routes ?? []} selected={selected} selectedSource={selectedSource} onSelect={select} />
          {overlay ? <FleetOverlay kind={overlay} message={fleet.error ?? undefined} onRetry={fleet.retry} /> : null}
          </div>
        </div>
        {selectedSite || selectedHub ? (
          <aside className={`min-h-0 min-w-0 border-l border-line bg-surface ${mobile ? 'absolute inset-0 z-[1002]' : ''}`}>
            {selectedHub && <HubPanel hub={selectedHub} onClose={clear} />}
            {selectedSite && (
              <SitePanel
                site={selectedSite}
                onClose={clear}
                refreshKey={snapshot?.generatedAt}
                thresholds={config.thresholds}
                pollIntervalSeconds={config.pollIntervalSeconds}
                sampleStaleAfterSeconds={config.sampleStaleAfterSeconds}
                metricsMode={config.metricsMode}
              />
            )}
          </aside>
        ) : null}
      </main>
      <SummaryStrip
        summary={snapshot?.summary ?? null}
        sites={sites}
        hourly={hourly}
        series={series}
        seriesError={seriesError}
        range={range}
        onRangeChange={setRange}
        gpuUtilWarn={config.thresholds.gpuUtilWarn}
        loading={overlay === 'loading' || overlay === 'waiting'}
        stale={stale}
      />
    </div>
  )
}
