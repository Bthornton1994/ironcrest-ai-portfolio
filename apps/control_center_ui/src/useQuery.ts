import { useCallback, useEffect, useState } from 'react'

type Loader<T> = (signal: AbortSignal) => Promise<T>
type QueryState<T> =
  | { state: 'loading' }
  | { state: 'ready'; data: T }
  | { state: 'error'; error: unknown }
export type Query<T> = QueryState<T> & { retry: () => void }

export function useQuery<T>(load: Loader<T>, refreshKey = 0): Query<T> {
  const [attempt, setAttempt] = useState(0)
  const [result, setResult] = useState<{
    load: Loader<T>
    attempt: number
    refreshKey: number
    query: QueryState<T>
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
  const isBackgroundRefresh =
    result?.load === load && result.attempt === attempt && result.query.state === 'ready'
  const query: QueryState<T> =
    isExact || isBackgroundRefresh ? result.query : { state: 'loading' }
  return { ...query, retry }
}
