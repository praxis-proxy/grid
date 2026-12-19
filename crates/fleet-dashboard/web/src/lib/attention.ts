import type { Site } from '../api/types'

const RANK: Record<Site['health'], number> = { red: 0, yellow: 1, unknown: 2, green: 3 }

/** Sites needing attention, observed problems before unknown health; stable by display name. */
export function attentionSites(sites: readonly Site[]): Site[] {
  return sites
    .filter((site) => site.health !== 'green')
    .sort((a, b) => RANK[a.health] - RANK[b.health] || (a.displayName || a.name).localeCompare(b.displayName || b.name))
}
