import type { LocationSource } from '../api/types'

export interface LocationDetailsProps {
  label: string
  region: string
  lat: number | null
  lng: number | null
  source?: LocationSource | null
}

function validCoordinates(lat: number | null, lng: number | null): { lat: number; lng: number } | null {
  if (lat === null || lng === null || !Number.isFinite(lat) || !Number.isFinite(lng) || Math.abs(lat) > 90 || Math.abs(lng) > 180) return null
  return { lat, lng }
}

function coordinateLabel(lat: number, lng: number): string {
  const latitude = `${Math.abs(lat).toFixed(4)}° ${lat < 0 ? 'S' : 'N'}`
  const longitude = `${Math.abs(lng).toFixed(4)}° ${lng < 0 ? 'W' : 'E'}`
  return `${latitude}, ${longitude}`
}

function sourceLabel(source: LocationSource | null | undefined, placed: boolean, region: string): string {
  if (source === 'explicitCoordinates') return 'Configured coordinates'
  if (source === 'regionEstimate') return 'Approximate region location'
  if (source === 'simulated') return 'Synthetic demo location'
  if (placed) return 'Coordinate provenance unavailable'
  if (region) return `No map position for region ${region}`
  return 'Location unavailable'
}

export default function LocationDetails({ label, region, lat, lng, source }: LocationDetailsProps) {
  const coordinates = validCoordinates(lat, lng)
  return (
    <section aria-label={label} className="col-span-2 rounded border border-line bg-surface-2 px-2 py-2 text-xs">
      <p className="font-medium text-ink">{label}</p>
      <p className="mt-1 text-ink-2">{sourceLabel(source, coordinates !== null, region)}</p>
      {region ? <p className="mt-1 text-ink-2">Region · {region}</p> : null}
      <p className="mt-1 break-words font-mono text-ink-2">
        {coordinates ? `Coordinates · ${coordinateLabel(coordinates.lat, coordinates.lng)}` : 'Coordinates · unavailable'}
      </p>
    </section>
  )
}
