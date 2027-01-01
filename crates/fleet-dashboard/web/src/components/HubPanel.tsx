import { useEffect, useId, useRef } from 'react'
import type { Hub } from '../api/types'
import { useFocusTrap } from '../hooks/useFocusTrap'
import LocationDetails from './LocationDetails'

export interface HubPanelProps {
  hub: Hub
  onClose: () => void
}

export default function HubPanel({ hub, onClose }: HubPanelProps) {
  const panelRef = useRef<HTMLElement>(null)
  const closeButtonRef = useRef<HTMLButtonElement>(null)
  const titleId = useId()

  useFocusTrap(panelRef, closeButtonRef)

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [onClose])

  return (
    <section ref={panelRef} role="dialog" aria-labelledby={titleId} className="fleet-panel flex h-full min-h-0 flex-col bg-surface text-sm">
      <header className="flex items-start gap-2 border-b border-line p-3">
        <div className="min-w-0 flex-1">
          <h2 id={titleId} className="truncate text-lg font-semibold text-ink">{hub.name}</h2>
          <p className="text-xs text-ink-2">Configured hub · telemetry is not collected by this fleet view.</p>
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
      <div className="min-h-0 flex-1 overflow-y-auto p-3">
        <LocationDetails label="Hub location" region={hub.region} lat={hub.lat} lng={hub.lng} source={hub.locationSource} />
      </div>
    </section>
  )
}
