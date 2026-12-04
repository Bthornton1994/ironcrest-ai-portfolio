import { useCallback, useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from 'react'
import { api } from './api/client'
import {
  DEFAULT_OPERATORS,
  type OperatorInfo,
  type OperatorSession,
  type SessionVerificationState,
} from './api/types'
import { ApprovalsView } from './ApprovalsView'
import { AuditView } from './AuditView'
import { ExecutionsView } from './ExecutionsView'
import { OverviewView } from './OverviewView'
import { ProofsView } from './ProofsView'
import {
  FingerprintDisclosure,
  StatusBadge,
  formatUtcTime,
  proofStatusSummary,
  readable,
} from './ui'
import { useQuery } from './useQuery'

const tabs = [
  { id: 'overview', label: 'Overview' },
  { id: 'approvals', label: 'Approvals' },
  { id: 'executions', label: 'Executions' },
  { id: 'audit', label: 'Audit' },
  { id: 'proofs', label: 'Proofs' },
] as const

export function App() {
  const [refreshKey, setRefreshKey] = useState(0)
  const [manualRefreshPending, setManualRefreshPending] = useState(false)
  const [lastRefresh, setLastRefresh] = useState<number | 'incomplete' | null>(null)
  const health = useQuery(api.health, refreshKey)
  const overview = useQuery(api.overview, refreshKey)
  const proof = useQuery(api.controlProof, refreshKey)

  const [active, setActive] = useState(0)
  const [openedTabs, setOpenedTabs] = useState<Record<string, boolean>>({ overview: true })
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([])
  const credentialInputRef = useRef<HTMLInputElement | null>(null)
  const sessionGenRef = useRef(0)

  const operators: readonly OperatorInfo[] =
    overview.state === 'ready' && overview.data.operators.length > 0
      ? overview.data.operators
      : DEFAULT_OPERATORS

  const [selectedOperatorId, setSelectedOperatorId] = useState(DEFAULT_OPERATORS[0].operator_id)
  const [credentialInput, setCredentialInput] = useState('')
  const [session, setSession] = useState<OperatorSession | null>(null)
  const [sessionGen, setSessionGen] = useState(0)
  const [sessionStatus, setSessionStatus] = useState<SessionVerificationState>('unverified')
  const [sessionError, setSessionError] = useState<{ text: string; seq: number } | null>(null)

  const overviewSettled =
    (overview.state === 'ready' && !overview.refreshing) || overview.state === 'error'
  const proofSettled =
    (proof.state === 'ready' && !proof.refreshing) || proof.state === 'error'

  useEffect(() => {
    if (manualRefreshPending && overviewSettled && proofSettled) {
      setManualRefreshPending(false)
      setLastRefresh(
        overview.state === 'ready' && proof.state === 'ready' ? Date.now() : 'incomplete',
      )
    }
  }, [manualRefreshPending, overviewSettled, proofSettled, overview.state, proof.state])

  // A section Retry can recover after an incomplete refresh, so the message lasts only while one is in error.
  const refreshStatus = manualRefreshPending
    ? 'Refreshing…'
    : lastRefresh === 'incomplete'
      ? overview.state === 'error' || proof.state === 'error'
        ? 'Refresh incomplete'
        : ''
      : lastRefresh !== null
        ? `Updated ${formatUtcTime(lastRefresh)}`
        : ''

  const bumpRefresh = useCallback(() => {
    setRefreshKey((current) => current + 1)
  }, [])

  const handleManualRefresh = useCallback(() => {
    setManualRefreshPending(true)
    setRefreshKey((current) => current + 1)
    if (health.state === 'error') health.retry()
    if (overview.state === 'error') overview.retry()
    if (proof.state === 'error') proof.retry()
  }, [health, overview, proof])

  const handleAuthResult = useCallback((generation: number, state: 'verified' | 'rejected') => {
    if (generation !== sessionGenRef.current) return
    setSessionStatus(state)
  }, [])

  const overviewQuery = {
    ...overview,
    retry: () => {
      overview.retry()
      if (health.state === 'error') health.retry()
    },
  }

  function activateTab(index: number) {
    const id = tabs[index].id
    setOpenedTabs((current) => (current[id] ? current : { ...current, [id]: true }))
    setActive(index)
  }

  function onTabKey(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    let next: number
    switch (event.key) {
      case 'ArrowRight':
        next = (index + 1) % tabs.length
        break
      case 'ArrowLeft':
        next = (index - 1 + tabs.length) % tabs.length
        break
      case 'Home':
        next = 0
        break
      case 'End':
        next = tabs.length - 1
        break
      default:
        return
    }
    event.preventDefault()
    activateTab(next)
    tabRefs.current[next]?.focus()
  }

  function handleActivateSession(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const trimmed = credentialInput.trim()
    if (!trimmed) {
      setSessionError((current) => ({
        text: 'Enter an operator credential to activate the session.',
        seq: (current?.seq ?? 0) + 1,
      }))
      credentialInputRef.current?.focus()
      return
    }
    const chosen =
      operators.find((item) => item.operator_id === selectedOperatorId) ?? operators[0]
    const nextGen = sessionGenRef.current + 1
    sessionGenRef.current = nextGen
    setSessionGen(nextGen)
    setSession({
      operatorId: chosen.operator_id,
      credential: trimmed,
      role: chosen.role,
      clubId: chosen.club_id,
    })
    setSessionStatus('unverified')
    setCredentialInput('')
    setSessionError(null)
  }

  function handleClearSession() {
    if (session === null) return
    const nextGen = sessionGenRef.current + 1
    sessionGenRef.current = nextGen
    setSessionGen(nextGen)
    setSession(null)
    setSessionStatus('unverified')
    setCredentialInput('')
    setSessionError(null)
    credentialInputRef.current?.focus()
  }

  const policyVersion =
    overview.state === 'ready'
      ? overview.data.policy_version
      : health.state === 'ready'
        ? health.data.policy_version
        : null
  const policyFingerprint =
    overview.state === 'ready'
      ? overview.data.policy_fingerprint
      : health.state === 'ready'
        ? health.data.policy_fingerprint
        : null
  const policyLoading = overview.state === 'loading' || health.state === 'loading'

  const proofSummary =
    proof.state === 'ready' ? proofStatusSummary(proof.data.proven, proof.data.probes) : null

  const proofBadge = proofSummary ? (
    <StatusBadge value={proofSummary.value} tone={proofSummary.tone} label={proofSummary.label} />
  ) : proof.state === 'loading' ? (
    <span className="muted">Loading…</span>
  ) : (
    <StatusBadge value="unavailable" label="Unavailable" />
  )

  const sessionBadge =
    sessionStatus === 'verified' ? (
      <StatusBadge value="ok" label="Verified" />
    ) : sessionStatus === 'rejected' ? (
      <StatusBadge value="refused" label="Credential rejected" />
    ) : (
      <StatusBadge value="unverified" tone="neutral" label="Credential set (unverified)" />
    )

  const credentialDescribedBy =
    [
      sessionError ? 'session-error' : null,
      sessionStatus === 'rejected' ? 'operator-session-status' : null,
    ]
      .filter(Boolean)
      .join(' ') || undefined

  const panels = [
    <OverviewView
      overview={overviewQuery}
      session={session}
      sessionGen={sessionGen}
      onMutated={bumpRefresh}
      onAuthResult={handleAuthResult}
    />,
    openedTabs.approvals && (
      <ApprovalsView
        session={session}
        sessionGen={sessionGen}
        refreshKey={refreshKey}
        onMutated={bumpRefresh}
        onAuthResult={handleAuthResult}
      />
    ),
    openedTabs.executions && (
      <ExecutionsView
        session={session}
        sessionGen={sessionGen}
        refreshKey={refreshKey}
        onMutated={bumpRefresh}
        onAuthResult={handleAuthResult}
      />
    ),
    openedTabs.audit && <AuditView refreshKey={refreshKey} />,
    <ProofsView proof={proof} />,
  ]

  return (
    <>
      <header className="masthead">
        <div className="provenance-bar">
          <h1>Agent Control Center</h1>
          <span className="badge synthetic">SYNTHETIC DATA</span>
          {policyVersion && policyFingerprint ? (
            <span className="provenance-item">
              <span className="muted">Policy</span> <code>{policyVersion}</code>{' '}
              <FingerprintDisclosure value={policyFingerprint} label="Policy fingerprint" />
            </span>
          ) : (
            <span className="muted">
              {policyLoading ? 'Loading policy…' : 'Policy unavailable'}
            </span>
          )}
          <div className="masthead-right">
            <span>
              <span className="muted">Breaker</span>{' '}
              {overview.state === 'ready' ? (
                <StatusBadge value={overview.data.breaker_state} />
              ) : (
                <span className="muted">
                  {overview.state === 'loading' ? 'Loading…' : 'Unavailable'}
                </span>
              )}
            </span>
            <span>
              <span className="muted">Proof</span> {proofBadge}
            </span>
          </div>
        </div>
      </header>

      <main>
        <section className="session-bar" aria-label="Operator session">
          <form className="session-form" onSubmit={handleActivateSession}>
            <label className="field">
              Operator
              <select
                value={selectedOperatorId}
                onChange={(event) => setSelectedOperatorId(event.currentTarget.value)}
              >
                {operators.map((op) => (
                  <option key={op.operator_id} value={op.operator_id}>
                    {op.operator_id} ({readable(op.role)} · {op.club_id})
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              Credential
              <input
                ref={credentialInputRef}
                type="password"
                autoComplete="off"
                value={credentialInput}
                aria-invalid={sessionError !== null || sessionStatus === 'rejected'}
                aria-describedby={credentialDescribedBy}
                onChange={(event) => {
                  setCredentialInput(event.currentTarget.value)
                  if (sessionError) setSessionError(null)
                }}
              />
            </label>
            <button type="submit" className="primary">
              Activate Session
            </button>
            <button
              type="button"
              aria-disabled={session === null}
              onClick={handleClearSession}
            >
              Clear Session
            </button>
            <div className="refresh-controls">
              <button type="button" onClick={handleManualRefresh}>
                Refresh
              </button>
              <span
                className="refresh-status muted"
                role="status"
                aria-live="polite"
                aria-label="Refresh status"
              >
                {refreshStatus}
              </span>
            </div>
          </form>
          <div className="session-meta">
            <span role="status" aria-label="Session status">
              {/* The label above would replace this text in the credential's accessible description. */}
              <span id="operator-session-status">
                {session ? (
                  <>
                    {sessionBadge} <code>{session.operatorId}</code> · {readable(session.role)} ·{' '}
                    {session.clubId}
                  </>
                ) : (
                  <span className="muted">No active operator session</span>
                )}
              </span>
            </span>
            <span className="muted">In memory only</span>
          </div>
          {sessionError && (
            <p key={sessionError.seq} id="session-error" className="notice error" role="alert">
              {sessionError.text}
            </p>
          )}
        </section>

        <div className="tablist" role="tablist" aria-label="Control Center views">
          {tabs.map(({ id, label }, index) => (
            <button
              key={id}
              ref={(element) => {
                tabRefs.current[index] = element
              }}
              type="button"
              role="tab"
              id={`tab-${id}`}
              aria-controls={`panel-${id}`}
              aria-selected={active === index}
              tabIndex={active === index ? 0 : -1}
              onClick={() => activateTab(index)}
              onKeyDown={(event) => onTabKey(event, index)}
            >
              {label}
            </button>
          ))}
        </div>

        {tabs.map(({ id }, index) => (
          <section
            key={id}
            className="panel"
            role="tabpanel"
            id={`panel-${id}`}
            aria-labelledby={`tab-${id}`}
            hidden={active !== index}
            tabIndex={0}
          >
            {panels[index]}
          </section>
        ))}
      </main>
    </>
  )
}
