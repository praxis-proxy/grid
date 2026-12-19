import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import HubPanel from './HubPanel'

describe('HubPanel', () => {
  it('shows configured hub locality and makes the no-telemetry boundary clear', () => {
    render(<HubPanel hub={{ name: 'Kind hub', region: 'us-east-2', lat: 40.09, lng: -82.75, locationSource: 'explicitCoordinates' }} onClose={() => {}} />)
    expect(screen.getByRole('dialog', { name: 'Kind hub' })).toHaveTextContent('Configured hub')
    expect(screen.getByRole('dialog', { name: 'Kind hub' })).toHaveTextContent('telemetry is not collected')
    expect(screen.getByRole('region', { name: 'Hub location' })).toHaveTextContent('Coordinates · 40.0900° N, 82.7500° W')
  })

  it('closes when Escape is pressed', () => {
    const onClose = vi.fn()
    render(<HubPanel hub={{ name: 'Kind hub', region: 'us-east-2', lat: null, lng: null }} onClose={onClose} />)
    fireEvent.keyDown(window, { key: 'Escape' })
    expect(onClose).toHaveBeenCalledOnce()
  })
})
