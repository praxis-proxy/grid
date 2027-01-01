import type { Hub, Route, Site } from '../api/types'
import type { LatLng } from './bounds'
import type { LinkMode } from './mapModes'

export interface ResolvedLink {
  /** "from>to" by node name; stable across polls so the layer can update lines in place. */
  key: string
  from: LatLng
  to: LatLng
  /** Provenance of the line; neither kind is evidence of a request path. */
  provenance: 'configured' | 'inferred'
  /** In "all" mode with a selected site, every link not touching it is drawn faint (0.35). */
  muted: boolean
}

export const LINK_OPACITY = 0.9
export const LINK_OPACITY_MUTED = 0.35

function positions(sites: readonly Site[], hub: Hub | null): Map<string, LatLng> {
  const out = new Map<string, LatLng>()
  for (const site of sites) {
    if (site.placed && site.lat !== null && site.lng !== null) out.set(site.name, [site.lat, site.lng])
  }
  if (hub && hub.lat !== null && hub.lng !== null) out.set(hub.name, [hub.lat, hub.lng])
  return out
}

/**
 * Which topology links to draw. Configured pairs come from `routes`; when none
 * are provided, hub-to-site links are inferred for the map. Pairs whose
 * endpoints are not placed are dropped. Neither kind shows request traffic.
 */
export function resolveLinks(
  sites: readonly Site[],
  hub: Hub | null,
  routes: readonly Route[],
  mode: LinkMode,
  selected: string | null,
): ResolvedLink[] {
  if (mode === 'none') return []
  const pos = positions(sites, hub)
  const pairs: Array<{ from: string; to: string; provenance: ResolvedLink['provenance'] }> =
    routes.length > 0
      ? routes.map((route) => ({ from: route.from, to: route.to, provenance: 'configured' }))
      : hub
        ? sites.filter((site) => site.name !== hub.name).map((site) => ({ from: hub.name, to: site.name, provenance: 'inferred' }))
        : []
  const out: ResolvedLink[] = []
  for (const pair of pairs) {
    const { from: fromName, to: toName } = pair
    const from = pos.get(fromName)
    const to = pos.get(toName)
    if (!from || !to) continue
    const touchesSelected = selected !== null && (fromName === selected || toName === selected)
    if (mode === 'selected' && !touchesSelected) continue
    out.push({
      key: `${fromName}>${toName}`,
      from,
      to,
      provenance: pair.provenance,
      muted: mode === 'all' && selected !== null && !touchesSelected,
    })
  }
  return out
}

/**
 * Points along a quadratic curve from `from` to `to`, bowing to the left of
 * the direction of travel by a fifth of the chord length. The endpoints are
 * returned exactly.
 */
export function curvePoints(from: LatLng, to: LatLng, segments = 24): LatLng[] {
  const [lat1, lng1] = from
  const [lat2, lng2] = to
  const midLat = (lat1 + lat2) / 2
  const midLng = (lng1 + lng2) / 2
  const dLat = lat2 - lat1
  const dLng = lng2 - lng1
  const ctrlLat = midLat - dLng * 0.2
  const ctrlLng = midLng + dLat * 0.2
  const points: LatLng[] = []
  for (let i = 0; i <= segments; i += 1) {
    const t = i / segments
    const a = (1 - t) * (1 - t)
    const b = 2 * (1 - t) * t
    const c = t * t
    points.push([a * lat1 + b * ctrlLat + c * lat2, a * lng1 + b * ctrlLng + c * lng2])
  }
  points[0] = from
  points[segments] = to
  return points
}
