import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import MapLegend from './MapLegend'

describe('MapLegend', () => {
  it('explains serving site glyphs without showing a hub or topology path', () => {
    render(<MapLegend />)
    const legend = screen.getByRole('complementary', { name: 'Map legend' })
    expect(legend).toHaveTextContent('ring size = GPUs (4 · 16 · 64)')
    expect(legend).toHaveTextContent('inner arc = GPU utilization')
    expect(screen.getByRole('img', { name: 'healthy' })).toBeInTheDocument()
    expect(screen.getByRole('img', { name: 'degraded' })).toBeInTheDocument()
    expect(screen.getByRole('img', { name: 'unknown' })).toBeInTheDocument()
    expect(screen.getByRole('img', { name: 'down' })).toBeInTheDocument()
    expect(legend).not.toHaveTextContent('hub')
    expect(legend).not.toHaveTextContent('topology')
    expect(legend.querySelectorAll('circle').length).toBeGreaterThanOrEqual(3)
    expect(legend.querySelector('line')).toBeNull()
    expect(screen.getByRole('img', { name: 'unknown' }).querySelector('polygon')).not.toBeNull()
  })

  it('keeps site glyph guidance compact on mobile', () => {
    render(<MapLegend compact />)
    const legend = screen.getByRole('complementary', { name: 'Map legend' })
    expect(legend).toHaveTextContent('Size · GPUs')
    expect(legend).toHaveTextContent('Arc · utilization')
    expect(legend).toHaveTextContent('health')
    expect(screen.getAllByRole('img')).toHaveLength(4)
    expect(legend).not.toHaveTextContent('hub')
    expect(legend).not.toHaveTextContent('ring size = GPUs')
  })
})
