import { LABEL_MODES, type LabelMode } from '../lib/mapModes'
import Segmented from './Segmented'

export interface MapToolsProps {
  labels: LabelMode
  onLabelsChange: (mode: LabelMode) => void
  onFit: () => void
}

/** Top-right map toolbar: label mode and "Fit" to re-frame serving sites. */
export default function MapTools({ labels, onLabelsChange, onFit }: MapToolsProps) {
  return (
    <div role="toolbar" aria-label="Map tools" className="flex items-center gap-3 rounded-md border border-line bg-surface/95 px-2 py-1">
      <Segmented label="Labels" prefix="Labels" options={LABEL_MODES} value={labels} onChange={onLabelsChange} />
      <button
        type="button"
        onClick={onFit}
        className="h-6 rounded border border-line bg-surface px-2 text-xs text-ink-2 hover:text-ink"
      >
        Fit
      </button>
    </div>
  )
}
