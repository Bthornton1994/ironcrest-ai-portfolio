import { useCallback, useEffect, useState } from 'react'

type Loader<T> = (signal: AbortSignal) => Promise<T>
type QueryState<T> =
  | { state: 'loading'; refreshing?: false }
  | { state: 'ready'; data: T; refreshing: boolean }
  | { state: 'error'; error: unknown; refreshing?: false }
export type Query<T> = QueryState<T> & { retry: () => void }

export interface QueryOptions {
  keepPreviousData?: boolean
}

export function useQuery<T>(
  load: Loader<T>,
  refreshKey = 0,
  options?: QueryOptions,
): Query<T> {
  const keepPreviousData = options?.keepPreviousData ?? false
  const [attempt, setAttempt] = useState(0)
  const [result, setResult] = useState<{
    load: Loader<T>
    attempt: number
    refreshKey: number
    query: { state: 'ready'; data: T } | { state: 'error'; error: unknown }
  }>()
  const retry = useCallback(() => setAttempt((current) => current + 1), [])

  useEffect(() => {
    const controller = new AbortController()
    void load(controller.signal).then(
      (data) => {
        if (!controller.signal.aborted) {
          setResult({ load, attempt, refreshKey, query: { state: 'ready', data } })
        }
      },
      (error: unknown) => {
        if (!controller.signal.aborted) {
          setResult({ load, attempt, refreshKey, query: { state: 'error', error } })
        }
      },
    )
    return () => controller.abort()
  }, [load, attempt, refreshKey])

  const isExact =
    result?.load === load && result.attempt === attempt && result.refreshKey === refreshKey
  if (isExact && result) {
    if (result.query.state === 'ready') {
      return { state: 'ready', data: result.query.data, refreshing: false, retry }
    }
    return { state: 'error', error: result.query.error, retry }
  }

  const canKeepReady =
    result?.query.state === 'ready' &&
    result.attempt === attempt &&
    (result.load === load || keepPreviousData)
  if (canKeepReady && result.query.state === 'ready') {
    return { state: 'ready', data: result.query.data, refreshing: true, retry }
  }

  return { state: 'loading', retry }
}
