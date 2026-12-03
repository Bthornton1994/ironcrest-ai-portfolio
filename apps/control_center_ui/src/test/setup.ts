import '@testing-library/jest-dom/vitest'
import { cleanup } from '@testing-library/react'
import { afterEach, vi } from 'vitest'
import { setActiveSessionCredential } from '../api/client'

afterEach(() => {
  cleanup()
  setActiveSessionCredential(null)
  vi.unstubAllGlobals()
  window.localStorage.clear()
  window.sessionStorage.clear()
})
