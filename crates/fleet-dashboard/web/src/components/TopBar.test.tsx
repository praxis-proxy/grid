import { render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { makeSnapshot } from '../test/fixtures'
import TopBar from './TopBar'

const summary = makeSnapshot().summary

function renderBar(props: Partial<React.ComponentProps<typeof TopBar>> = {}) {
  return render(
    <TopBar
      inventorySource="epp-clusters"
      metricsMode="central"
      version="v0.1.0"
      status="live"
      lastUpdate={Date.now() - 5000}
      summary={summary}
      healthFilter={null}
      onHealthFilterChange={() => {}}
      user={null}
      {...props}
    />,
  )
}

describe('TopBar', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-09-06T12:00:00Z'))
  })
  afterEach(() => vi.useRealTimers())

  it('renders product name, data sources, status pill and live pill', () => {
    const { container } = renderBar()
    expect(screen.getByText('AI GRID FLEET')).toBeInTheDocument()
    expect(screen.getByRole('group', { name: 'Dashboard data sources' })).toHaveTextContent('Inventory · epp-clusters')
    expect(screen.getByRole('group', { name: 'Dashboard data sources' })).toHaveTextContent('Metrics · central Prometheus')
    expect(screen.getByTitle('Dashboard version v0.1.0')).toBeInTheDocument()
    expect(screen.queryByText('v0.1.0')).not.toBeInTheDocument()
    expect(screen.getByRole('group', { name: 'Fleet status' })).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('LIVE')
    expect(container).toHaveTextContent('LIVE · updated 5s ago')
  })
  it('labels synthetic snapshots instead of calling them live', () => {
    const { container } = renderBar({ demo: true })
    expect(screen.getByText('SYNTHETIC DEMO')).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('SYNTHETIC')
    expect(container).toHaveTextContent('SYNTHETIC · generated 5s ago')
    expect(screen.queryByText('LIVE', { exact: true })).not.toBeInTheDocument()
  })
  it('labels per-site metrics without implying a central source', () => {
    renderBar({ metricsMode: 'perSite' })
    expect(screen.getByRole('group', { name: 'Dashboard data sources' })).toHaveTextContent('Metrics · site Prometheus')
  })
  it('shows the user and a sign-out link only when a user is known', () => {
    const { rerender } = renderBar({ user: 'alice' })
    expect(screen.getByText('alice')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Sign out' })).toHaveAttribute('href', '/oauth/sign_out')
    rerender(
      <TopBar inventorySource="epp-clusters" metricsMode="central" version="" status="live" lastUpdate={null} summary={summary} healthFilter={null} onHealthFilterChange={() => {}} user={null} />,
    )
    expect(screen.queryByRole('link', { name: 'Sign out' })).not.toBeInTheDocument()
  })
})
