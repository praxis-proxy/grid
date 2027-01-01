import { fork } from 'node:child_process'
import { once } from 'node:events'
import { createInterface } from 'node:readline'
import { render, screen } from '@testing-library/react'
import { expect, it } from 'vitest'
import type { FleetSnapshot } from '../api/types'
import SummaryTiles from './SummaryTiles'

it('renders the default mock HTTP snapshot including the unreachable site', async () => {
  const server = fork('dev/mock-server.mjs', [], { silent: true, env: { ...process.env, PORT: '0' }, execArgv: [] })
  const closed = once(server, 'exit')
  const output = createInterface({ input: server.stdout! })
  try {
    const [line] = await once(output, 'line')
    const origin = String(line).match(/http:\/\/localhost:\d+/)?.[0]
    expect(origin).toBeDefined()
    const res = await fetch(`${origin}/api/v1/fleet?freshness=true`)
    expect(res.ok).toBe(true)
    const snapshot = await res.json() as FleetSnapshot
    expect(snapshot.sites.find((site) => !site.metricsReachable)?.failedQueries).toContain('queueDepth')
    render(<SummaryTiles sites={snapshot.sites} summary={snapshot.summary} hourly={null} />)
    expect(screen.getByRole('group', { name: 'Utilization' })).toHaveTextContent('site data missing')
    expect(screen.getByRole('group', { name: 'Sites' })).toHaveTextContent(String(snapshot.sites.length))
  } finally {
    output.close()
    server.kill()
    await closed
  }
})
