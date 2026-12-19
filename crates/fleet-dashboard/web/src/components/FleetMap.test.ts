import { describe, expect, it } from 'vitest'
import { makeSite } from '../test/fixtures'
import { fitKey } from '../lib/bounds'

describe('fitKey', () => {
  it('changes when a configured site or hub location moves', () => {
    const site = makeSite()
    const hub = { name: 'Kind hub', region: 'us-east-2', lat: 40.09, lng: -82.75 }
    const before = fitKey([site], hub)
    expect(fitKey([makeSite({ lat: 53.44, lng: 6.83 })], hub)).not.toBe(before)
    expect(fitKey([site], { ...hub, lat: 51.51, lng: -0.13 })).not.toBe(before)
  })
})
