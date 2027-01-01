import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import LocationDetails from './LocationDetails'

describe('LocationDetails', () => {
  it('labels configured coordinates and displays the coordinates supplied to the map', () => {
    render(<LocationDetails label="Site location" region="us-east-2" lat={40.09} lng={-82.75} source="explicitCoordinates" />)
    expect(screen.getByRole('region', { name: 'Site location' })).toHaveTextContent('Configured coordinates')
    expect(screen.getByRole('region', { name: 'Site location' })).toHaveTextContent('Coordinates · 40.0900° N, 82.7500° W')
  })

  it('labels coordinates looked up from a region as approximate', () => {
    render(<LocationDetails label="Hub location" region="us-west-2" lat={45.6} lng={-122.68} source="regionEstimate" />)
    expect(screen.getByRole('region', { name: 'Hub location' })).toHaveTextContent('Approximate region location')
  })

  it('keeps unknown locality visible as a region with no map position', () => {
    render(<LocationDetails label="Site location" region="kind-local" lat={null} lng={null} source={null} />)
    expect(screen.getByRole('region', { name: 'Site location' })).toHaveTextContent('No map position for region kind-local')
    expect(screen.getByRole('region', { name: 'Site location' })).toHaveTextContent('Coordinates · unavailable')
  })

  it('keeps old responses without provenance readable and rejects invalid displayed coordinates', () => {
    const { rerender } = render(<LocationDetails label="Site location" region="unknown" lat={12} lng={25} />)
    expect(screen.getByRole('region', { name: 'Site location' })).toHaveTextContent('Coordinate provenance unavailable')
    rerender(<LocationDetails label="Site location" region="unknown" lat={91} lng={25} source="explicitCoordinates" />)
    expect(screen.getByRole('region', { name: 'Site location' })).toHaveTextContent('Coordinates · unavailable')
  })
})
