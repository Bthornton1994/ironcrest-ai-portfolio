import { describe, expect, it } from 'vitest'
import { api } from '../api/client'
import { envelope, mockApi } from './fixtures'

const signal = new AbortController().signal

describe('API client', () => {
  it.each([404, 409, 422, 503])('preserves code, message and HTTP %i from an envelope', async (status) => {
    mockApi(() => envelope('example_code', 'Example message.', status))
    await expect(api.baseline(signal)).rejects.toMatchObject({
      name: 'ApiError', status, code: 'example_code', message: 'Example message.',
    })
  })

  it('handles non-JSON proxy errors and fallback HTML', async () => {
    mockApi(() => new Response('proxy unavailable', { status: 503 }))
    await expect(api.health(signal)).rejects.toMatchObject({ status: 503, message: 'Eval Lab API is unavailable.' })
    mockApi(() => new Response('<html>Vite page</html>'))
    await expect(api.health(signal)).rejects.toMatchObject({ status: 200, code: 'invalid_response' })
  })

  it.each([
    ['empty', () => new Response(null, { status: 500 })],
    ['plain-text', () => new Response('proxy error', { status: 500 })],
    ['non-envelope JSON', () => new Response('{}', { status: 500 })],
  ])('reports a stopped API when the proxy answers with an %s HTTP 500', async (_, respond) => {
    mockApi(respond)
    await expect(api.baseline(signal)).rejects.toMatchObject({
      name: 'ApiError', status: 500, code: 'offline', message: 'Cannot reach the local Eval Lab API.',
    })
  })

  it.each([
    [500, 'internal_error', 'Evaluation crashed.'],
    [503, 'storage_quota_exceeded', 'The maximum number of stored runs has been reached.'],
  ])('keeps a genuine HTTP %i %s envelope', async (status, code, message) => {
    mockApi(() => envelope(code, message, status))
    await expect(api.run(null, signal)).rejects.toMatchObject({ name: 'ApiError', status, code, message })
  })

  it('encodes case IDs, run IDs, and span filter parameters', async () => {
    const fetchMock = mockApi(() => envelope('not_found', 'Missing.', 404))
    await expect(api.caseDetail('N/01?', 'mid', signal)).rejects.toMatchObject({ status: 404 })
    await expect(api.spans('run/one#', 'N/01?', 200, signal)).rejects.toMatchObject({ status: 404 })
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/cases/N%2F01%3F?tier=mid', { signal })
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/runs/run%2Fone%23/spans?case_id=N%2F01%3F&limit=200&offset=200', { signal },
    )
  })
})
