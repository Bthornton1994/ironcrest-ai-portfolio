import { useEffect, useState } from 'react'

type Loader<T> = (signal: AbortSignal) => Promise<T>
export type Query<T> =
  | { state: 'loading' }
  | { state: 'ready'; data: T }
  | { state: 'error'; error: unknown }

export function useQuery<T>(load: Loader<T>): Query<T> {
  const [result, setResult] = useState<{ load: Loader<T>; query: Query<T> }>()

  useEffect(() => {
    const controller = new AbortController()
    void load(controller.signal).then(
      (data) => {
        if (!controller.signal.aborted) setResult({ load, query: { state: 'ready', data } })
      },
      (error: unknown) => {
        if (!controller.signal.aborted) setResult({ load, query: { state: 'error', error } })
      },
    )
    return () => controller.abort()
  }, [load])

  return result?.load === load ? result.query : { state: 'loading' }
}
