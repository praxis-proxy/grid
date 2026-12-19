import type { Hub } from '../api/types'
import { hexagonPoints } from '../lib/glyph'
import { HUB_COLOR } from '../lib/health'

export interface HubChipProps {
  hub: Hub | null
  version: string
}

/** Hexagon plus hub name and region; the build version lives in the tooltip. */
export default function HubChip({ hub, version }: HubChipProps) {
  const text = hub ? `${hub.name}${hub.region ? ` · ${hub.region}` : ''}` : 'hub not configured'
  const title = [
    hub ? `configured hub identity ${hub.name}; hub telemetry is not collected by this fleet view` : 'hub not configured',
    version ? `version ${version}` : '',
  ]
    .filter(Boolean)
    .join(' · ')
  return (
    <span title={title} className="inline-flex h-7 min-w-0 max-w-[210px] items-center gap-1.5 overflow-hidden rounded-full border border-line bg-surface px-2.5 text-xs text-ink-2 max-md:max-w-[125px]">
      <svg width={12} height={12} viewBox="0 0 12 12" aria-hidden="true">
        <polygon points={hexagonPoints(6, 6, 5.5)} fill={HUB_COLOR} fillOpacity={0.35} stroke={HUB_COLOR} strokeWidth={1.5} />
      </svg>
      {hub ? (
        <>
          <span className="truncate font-medium text-ink">{hub.name}</span>
          {hub.region ? <span className="shrink-0 max-md:hidden">{hub.region}</span> : null}
        </>
      ) : (
        <span>{text}</span>
      )}
    </span>
  )
}
