import { useCallback, useLayoutEffect, useRef } from 'react'

/** A function that keeps its identity and always runs the latest one. */
export function useStableCallback<A extends unknown[], R>(fn: (...args: A) => R): (...args: A) => R {
  const latest = useRef(fn)
  useLayoutEffect(() => { latest.current = fn })
  return useCallback((...args: A) => latest.current(...args), [])
}
