import { useCallback, useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from 'react'
import { api, setActiveSessionCredential } from './api/client'
import { DEFAULT_OPERATORS, type OperatorInfo, type OperatorSession } from './api/types'
import { ApprovalsView } from './ApprovalsView'
import { AuditView } from './AuditView'
import { ExecutionsView } from './ExecutionsView'
import { OverviewView } from './OverviewView'
import { ProofsView } from './ProofsView'
import { StatusBadge, integer, readable, shortFingerprint } from './ui'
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
  const health = useQuery(api.health)
  const overview = useQuery(api.overview, refreshKey)
  const proof = useQuery(api.controlProof)

  const [active, setActive] = useState(0)
  const [openedTabs, setOpenedTabs] = useState<Record<string, boolean>>({ overview: true })
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([])

  const operators: readonly OperatorInfo[] =
    overview.state === 'ready' && overview.data.operators.length > 0
      ? overview.data.operators
      : DEFAULT_OPERATORS

  const [selectedOperatorId, setSelectedOperatorId] = useState(DEFAULT_OPERATORS[0].operator_id)
  const [credentialInput, setCredentialInput] = useState('')
  const [session, setSession] = useState<OperatorSession | null>(null)
  const [sessionError, setSessionError] = useState('')

  useEffect(() => {
    setActiveSessionCredential(session?.credential ?? null)
    return () => setActiveSessionCredential(null)
  }, [session])

  const bumpRefresh = useCallback(() => {
    setRefreshKey((current) => current + 1)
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
      setSessionError('Enter an operator credential to activate the session.')
      return
    }
    const chosen =
      operators.find((item) => item.operator_id === selectedOperatorId) ?? operators[0]
    setActiveSessionCredential(trimmed)
    setSession({
      operatorId: chosen.operator_id,
      credential: trimmed,
      role: chosen.role,
      clubId: chosen.club_id,
    })
    setCredentialInput('')
    setSessionError('')
  }

  function handleClearSession() {
    setActiveSessionCredential(null)
    setSession(null)
    setCredentialInput('')
    setSessionError('')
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

  const proofBadge =
    proof.state === 'ready' ? (
      <StatusBadge
        value={proof.data.proven ? 'proven' : 'failed'}
        label={
          proof.data.proven
            ? `${integer(proof.data.probes.filter((p) => p.proven).length)}/${integer(proof.data.probes.length)} Proven`
            : `${integer(proof.data.probes.filter((p) => p.proven).length)}/${integer(proof.data.probes.length)} Failed`
        }
      />
    ) : proof.state === 'loading' ? (
      <span className="muted">Loading…</span>
    ) : (
      <StatusBadge value="unavailable" label="Unavailable" />
    )

  const panels = [
    <OverviewView overview={overviewQuery} session={session} onMutated={bumpRefresh} />,
    openedTabs.approvals && (
      <ApprovalsView session={session} refreshKey={refreshKey} onMutated={bumpRefresh} />
    ),
    openedTabs.executions && (
      <ExecutionsView session={session} refreshKey={refreshKey} onMutated={bumpRefresh} />
    ),
    openedTabs.audit && <AuditView refreshKey={refreshKey} secret={session?.credential} />,
    <ProofsView proof={proof} secret={session?.credential} />,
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
              <code title={policyFingerprint}>{shortFingerprint(policyFingerprint)}</code>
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
                type="password"
                autoComplete="off"
                value={credentialInput}
                onChange={(event) => setCredentialInput(event.currentTarget.value)}
              />
            </label>
            <button type="submit" className="primary">
              Activate Session
            </button>
            <button type="button" onClick={handleClearSession} disabled={session === null}>
              Clear Session
            </button>
          </form>
          <div className="session-meta">
            <span role="status">
              {session ? (
                <>
                  <StatusBadge value="ok" label="Active" />{' '}
                  <code>{session.operatorId}</code> · {readable(session.role)} · {session.clubId}
                </>
              ) : (
                <span className="muted">No active operator session</span>
              )}
            </span>
            <span className="muted">In memory only</span>
          </div>
          {sessionError && (
            <p className="notice error" role="alert">
              {sessionError}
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
