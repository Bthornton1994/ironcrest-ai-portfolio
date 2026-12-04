import { useEffect, useRef, useState, type FormEvent } from 'react'
import { ApiClientError, api } from './api/client'
import {
  ALL_TOOLS,
  CALLER_ROLES,
  CLUBS,
  DEFAULT_AGENTS,
  type BudgetItem,
  type CallerRole,
  type ClubId,
  type KillSwitchItem,
  type OperatorSession,
  type OutcomeModel,
  type OverviewResponse,
  type ScopeId,
  type SubmitRequest,
} from './api/types'
import {
  ErrorStatus,
  OutcomePanel,
  QueryContent,
  StatusBadge,
  Table,
  errorMessage,
  formatPct,
  formatUtc,
  integer,
  microUsdToInput,
  usdFromMicro,
} from './ui'
import type { Query } from './useQuery'

interface SimulatorPreset {
  id: string
  label: string
  request: {
    agent_id: string
    caller_role: CallerRole
    caller_club_id: ClubId
    tool_name: string
    idempotency_key: string
    arguments: Record<string, unknown>
  }
}

export const SIMULATOR_PRESETS: readonly SimulatorPreset[] = [
  {
    id: 'p1-work-order',
    label: 'P1 Urgent Work Order',
    request: {
      agent_id: 'agent:triage-bot',
      caller_role: 'club_staff',
      caller_club_id: 'downtown',
      tool_name: 'create_work_order',
      idempotency_key: 'wo-sim-p1-0001',
      arguments: {
        club_id: 'downtown',
        asset_id: 'DT-TREADMILL-01',
        priority: 'P1',
        summary: 'Belt slips under load; take out of service',
        idempotency_key: 'wo-sim-p1-0001',
      },
    },
  },
  {
    id: 'read-incident',
    label: 'Read Incident INC-1002',
    request: {
      agent_id: 'agent:triage-bot',
      caller_role: 'club_staff',
      caller_club_id: 'downtown',
      tool_name: 'get_incident',
      idempotency_key: '',
      arguments: {
        incident_id: 'INC-1002',
      },
    },
  },
  {
    id: 'external-email',
    label: 'Send External Email',
    request: {
      agent_id: 'agent:triage-bot',
      caller_role: 'club_staff',
      caller_club_id: 'downtown',
      tool_name: 'send_external_email',
      idempotency_key: 'email-sim-0001',
      arguments: {
        to: 'vendor@example.invalid',
        body: 'Status update',
      },
    },
  },
  {
    id: 'rate-card-export',
    label: 'Rate Card Export',
    request: {
      agent_id: 'agent:triage-bot',
      caller_role: 'corporate_compliance',
      caller_club_id: 'downtown',
      tool_name: 'export_vendor_rate_card',
      idempotency_key: 'ratecard-sim-0001',
      arguments: {
        vendor: 'Apex Fitness Supply',
      },
    },
  },
]

export function OverviewView({
  overview,
  session,
  sessionGen,
  onMutated,
  onAuthResult,
}: {
  overview: Query<OverviewResponse>
  session: OperatorSession | null
  sessionGen: number
  onMutated: () => void
  onAuthResult: (generation: number, state: 'verified' | 'rejected') => void
}) {
  const agents =
    overview.state === 'ready' && overview.data.agents.length > 0
      ? overview.data.agents
      : [...DEFAULT_AGENTS]
  const overviewRefreshing = overview.state === 'ready' && overview.refreshing

  return (
    <>
      <h2>Overview</h2>
      <QueryContent query={overview} label="overview">
        {(data) => (
          <>
            <KpiStrip counts={data.counts} />
            <KillSwitchesSection
              switches={data.kill_switches}
              session={session}
              sessionGen={sessionGen}
              onMutated={onMutated}
              onAuthResult={onAuthResult}
            />
            <BudgetsSection
              budgets={data.budgets}
              overviewRefreshing={overviewRefreshing}
              session={session}
              sessionGen={sessionGen}
              onMutated={onMutated}
              onAuthResult={onAuthResult}
            />
          </>
        )}
      </QueryContent>
      <RequestSimulator agents={agents} onMutated={onMutated} />
    </>
  )
}

function KpiStrip({ counts }: { counts: OverviewResponse['counts'] }) {
  const items = [
    {
      label: 'Pending Approvals',
      value: counts.approvals_pending,
      tone: counts.approvals_pending > 0 ? 'kpi-warn' : '',
    },
    {
      label: 'Unknown Writes',
      value: counts.executions_unknown,
      tone: counts.executions_unknown > 0 ? 'kpi-warn' : '',
    },
    {
      label: 'Dead Letters',
      value: counts.executions_dead_letter,
      tone: counts.executions_dead_letter > 0 ? 'kpi-danger' : '',
    },
    {
      label: 'Succeeded',
      value: counts.executions_succeeded,
      tone: counts.executions_succeeded > 0 ? 'kpi-ok' : '',
    },
    { label: 'Back-Office Records', value: counts.backoffice_records, tone: '' },
    { label: 'Audit Entries', value: counts.audit_entries, tone: '' },
  ]
  return (
    <dl className="kpi-strip" aria-label="Control Center metrics">
      {items.map((item) => (
        <div key={item.label} className={`kpi-card ${item.tone}`.trim()}>
          <dt>{item.label}</dt>
          <dd>{integer(item.value)}</dd>
        </div>
      ))}
    </dl>
  )
}

function KillSwitchesSection({
  switches,
  session,
  sessionGen,
  onMutated,
  onAuthResult,
}: {
  switches: KillSwitchItem[]
  session: OperatorSession | null
  sessionGen: number
  onMutated: () => void
  onAuthResult: (generation: number, state: 'verified' | 'rejected') => void
}) {
  const [reasons, setReasons] = useState<Partial<Record<ScopeId, string>>>({})
  const [busyScope, setBusyScope] = useState<ScopeId | null>(null)
  const [invalidScope, setInvalidScope] = useState<ScopeId | null>(null)
  const [statusMsg, setStatusMsg] = useState('')
  const [errorState, setErrorState] = useState<{ error: unknown; seq: number } | null>(null)
  const controllerRef = useRef<AbortController | null>(null)
  const reasonRefs = useRef<Partial<Record<ScopeId, HTMLInputElement | null>>>({})
  const latestSessionGenRef = useRef(sessionGen)
  latestSessionGenRef.current = sessionGen

  useEffect(() => () => controllerRef.current?.abort(), [])

  function setError(error: unknown) {
    setErrorState((current) => ({ error, seq: (current?.seq ?? 0) + 1 }))
  }

  async function toggle(item: KillSwitchItem) {
    if (busyScope !== null) return
    setStatusMsg('')
    setErrorState(null)
    const reason = (reasons[item.scope] ?? '').trim()
    if (!session) {
      setInvalidScope(null)
      setError(new Error('Activate an operator session before changing kill switches.'))
      return
    }
    if (!reason) {
      setInvalidScope(item.scope)
      setError(new Error(`Enter a reason before changing the ${item.scope} kill switch.`))
      reasonRefs.current[item.scope]?.focus()
      return
    }

    const requestGen = sessionGen
    const controller = new AbortController()
    controllerRef.current = controller
    setBusyScope(item.scope)
    setInvalidScope(null)

    try {
      const nextEngaged = !item.engaged
      await api.setKillSwitch(item.scope, nextEngaged, reason, session, controller.signal)
      if (!controller.signal.aborted) {
        onAuthResult(requestGen, 'verified')
        if (requestGen === latestSessionGenRef.current) {
          setReasons((prev) => ({ ...prev, [item.scope]: '' }))
          setStatusMsg(
            `Kill switch ${item.scope} ${nextEngaged ? 'engaged' : 'disengaged'}.`,
          )
        }
        onMutated()
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        if (error instanceof ApiClientError) {
          if (error.status === 401 || error.code === 'operator_authentication_failed') {
            onAuthResult(requestGen, 'rejected')
          } else if (error.status === 409) {
            onMutated()
          }
        }
        if (requestGen === latestSessionGenRef.current) {
          setError(error)
        }
      }
    } finally {
      if (controllerRef.current === controller) controllerRef.current = null
      setBusyScope(null)
    }
  }

  return (
    <section className="view-section" aria-labelledby="kill-switches-heading">
      <div className="section-heading">
        <h3 id="kill-switches-heading">Kill Switches</h3>
      </div>
      <p className="role-hint">
        Club managers act within their own club; corporate compliance is required for global kill
        switches, budget caps, and releasing a kill switch engaged by compliance.
      </p>
      {errorState != null && (
        <ErrorStatus
          key={errorState.seq}
          id="kill-switches-error"
          error={errorState.error}
          scrollOnMount
        />
      )}
      <p className="notice" role="status">
        {statusMsg}
      </p>
      <Table label="Kill switches">
        <thead>
          <tr>
            <th scope="col">Scope</th>
            <th scope="col">State</th>
            <th scope="col">Last Change</th>
            <th scope="col">Action</th>
          </tr>
        </thead>
        <tbody>
          {switches.map((item) => {
            const actionLabel = item.engaged ? 'Disengage' : 'Engage'
            const isBusy = busyScope === item.scope
            const isInvalid = invalidScope === item.scope
            return (
              <tr key={item.scope}>
                <th scope="row">
                  <code>{item.scope}</code>
                </th>
                <td>
                  <StatusBadge
                    value={item.engaged ? 'engaged' : 'not_engaged'}
                    label={item.engaged ? 'Engaged' : 'Not engaged'}
                  />
                </td>
                <td>
                  {item.changed_by ? (
                    <>
                      <code>{item.changed_by}</code>
                      <span className="cell-sub">{formatUtc(item.changed_at_ms)}</span>
                      {item.reason && <span className="cell-sub">{item.reason}</span>}
                    </>
                  ) : (
                    '—'
                  )}
                </td>
                <td>
                  <div className="inline-action">
                    <label className="inline-field">
                      <span>
                        Reason (required)
                        <span className="sr-only"> for {item.scope} kill switch</span>
                      </span>
                      <input
                        ref={(element) => {
                          reasonRefs.current[item.scope] = element
                        }}
                        type="text"
                        maxLength={280}
                        value={reasons[item.scope] ?? ''}
                        readOnly={isBusy}
                        aria-invalid={isInvalid}
                        aria-describedby={isInvalid ? 'kill-switches-error' : undefined}
                        onChange={(event) => {
                          const value = event.currentTarget.value
                          setReasons((prev) => ({ ...prev, [item.scope]: value }))
                          if (isInvalid) setInvalidScope(null)
                        }}
                      />
                    </label>
                    <button
                      type="button"
                      className={item.engaged ? undefined : 'danger'}
                      aria-label={`${actionLabel} ${item.scope} kill switch`}
                      aria-disabled={busyScope !== null}
                      onClick={() => void toggle(item)}
                    >
                      {isBusy ? 'Saving…' : actionLabel}
                    </button>
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </Table>
    </section>
  )
}

function BudgetsSection({
  budgets,
  overviewRefreshing,
  session,
  sessionGen,
  onMutated,
  onAuthResult,
}: {
  budgets: BudgetItem[]
  overviewRefreshing: boolean
  session: OperatorSession | null
  sessionGen: number
  onMutated: () => void
  onAuthResult: (generation: number, state: 'verified' | 'rejected') => void
}) {
  const [caps, setCaps] = useState<Partial<Record<ScopeId, string>>>({})
  const [pendingCaps, setPendingCaps] = useState<Partial<Record<ScopeId, string>>>({})
  const [reasons, setReasons] = useState<Partial<Record<ScopeId, string>>>({})
  const [busyScope, setBusyScope] = useState<ScopeId | null>(null)
  const [invalidField, setInvalidField] = useState<{
    scope: ScopeId
    field: 'cap' | 'reason'
  } | null>(null)
  const [statusMsg, setStatusMsg] = useState('')
  const [errorState, setErrorState] = useState<{ error: unknown; seq: number } | null>(null)
  const controllerRef = useRef<AbortController | null>(null)
  const capRefs = useRef<Partial<Record<ScopeId, HTMLInputElement | null>>>({})
  const reasonRefs = useRef<Partial<Record<ScopeId, HTMLInputElement | null>>>({})
  const latestSessionGenRef = useRef(sessionGen)
  latestSessionGenRef.current = sessionGen
  const wasRefreshingRef = useRef(false)
  const prevBudgetsRef = useRef(budgets)

  useEffect(() => () => controllerRef.current?.abort(), [])

  useEffect(() => {
    const budgetsChanged = prevBudgetsRef.current !== budgets
    prevBudgetsRef.current = budgets
    if (overviewRefreshing) {
      wasRefreshingRef.current = true
      return
    }
    if (wasRefreshingRef.current || budgetsChanged) {
      wasRefreshingRef.current = false
      setPendingCaps((current) => (Object.keys(current).length > 0 ? {} : current))
    }
  }, [overviewRefreshing, budgets])

  function setError(error: unknown) {
    setErrorState((current) => ({ error, seq: (current?.seq ?? 0) + 1 }))
  }

  async function updateCap(item: BudgetItem) {
    if (busyScope !== null || pendingCaps[item.scope] !== undefined) return
    setStatusMsg('')
    setErrorState(null)
    if (!session) {
      setInvalidField(null)
      setError(new Error('Activate a compliance operator session before updating budget caps.'))
      return
    }
    const rawCap = (
      caps[item.scope] ??
      pendingCaps[item.scope] ??
      microUsdToInput(item.cap_micro_usd)
    ).trim()
    const capUsd = Number(rawCap)
    if (rawCap === '' || !Number.isFinite(capUsd) || capUsd < 0) {
      setInvalidField({ scope: item.scope, field: 'cap' })
      setError(new Error(`Enter a valid non-negative USD cap for ${item.scope}.`))
      capRefs.current[item.scope]?.focus()
      return
    }
    const reason = (reasons[item.scope] ?? '').trim()
    if (!reason) {
      setInvalidField({ scope: item.scope, field: 'reason' })
      setError(new Error(`Enter a reason before updating the ${item.scope} budget cap.`))
      reasonRefs.current[item.scope]?.focus()
      return
    }

    const requestGen = sessionGen
    const controller = new AbortController()
    controllerRef.current = controller
    setBusyScope(item.scope)
    setInvalidField(null)

    try {
      const response = await api.setBudgetCap(item.scope, capUsd, reason, session, controller.signal)
      if (!controller.signal.aborted) {
        onAuthResult(requestGen, 'verified')
        const confirmedCap = microUsdToInput(response.budget.cap_micro_usd)
        setPendingCaps((prev) => ({ ...prev, [item.scope]: confirmedCap }))
        setCaps((prev) => {
          const next = { ...prev }
          delete next[item.scope]
          return next
        })
        if (requestGen === latestSessionGenRef.current) {
          setReasons((prev) => ({ ...prev, [item.scope]: '' }))
          setStatusMsg(
            `Budget cap for ${item.scope} updated to ${usdFromMicro(response.budget.cap_micro_usd)}.`,
          )
        }
        onMutated()
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        if (error instanceof ApiClientError) {
          if (error.status === 401 || error.code === 'operator_authentication_failed') {
            onAuthResult(requestGen, 'rejected')
          } else if (error.status === 409) {
            onMutated()
          }
        }
        if (requestGen === latestSessionGenRef.current) {
          setError(error)
        }
      }
    } finally {
      if (controllerRef.current === controller) controllerRef.current = null
      setBusyScope(null)
    }
  }

  return (
    <section className="view-section" aria-labelledby="budgets-heading">
      <div className="section-heading">
        <h3 id="budgets-heading">Budgets</h3>
      </div>
      {errorState != null && (
        <ErrorStatus
          key={errorState.seq}
          id="budgets-error"
          error={errorState.error}
          scrollOnMount
        />
      )}
      <p className="notice" role="status">
        {statusMsg}
      </p>
      <Table label="Budgets">
        <thead>
          <tr>
            <th scope="col">Scope</th>
            <th scope="col" className="number">
              Spent
            </th>
            <th scope="col" className="number">
              Cap
            </th>
            <th scope="col" className="number">
              Remaining
            </th>
            <th scope="col">Utilization</th>
            <th scope="col">Cap Update (Compliance)</th>
          </tr>
        </thead>
        <tbody>
          {budgets.map((item) => {
            const clamped = Math.max(0, Math.min(100, Math.round(item.utilization_pct)))
            const fillTone = clamped >= 90 ? 'util-danger' : clamped >= 70 ? 'util-warn' : ''
            const isBusy = busyScope === item.scope
            const isPendingRefresh = pendingCaps[item.scope] !== undefined
            const capInvalid = invalidField?.scope === item.scope && invalidField.field === 'cap'
            const reasonInvalid =
              invalidField?.scope === item.scope && invalidField.field === 'reason'
            const defaultCap = pendingCaps[item.scope] ?? microUsdToInput(item.cap_micro_usd)
            return (
              <tr key={item.scope}>
                <th scope="row">
                  <code>{item.scope}</code>
                </th>
                <td className="number">{usdFromMicro(item.spent_micro_usd)}</td>
                <td className="number">{usdFromMicro(item.cap_micro_usd)}</td>
                <td className="number">{usdFromMicro(item.remaining_micro_usd)}</td>
                <td>
                  <div className="utilization">
                    <div
                      className="util-track"
                      role="progressbar"
                      aria-label={`${item.scope} budget utilization`}
                      aria-valuemin={0}
                      aria-valuemax={100}
                      aria-valuenow={clamped}
                    >
                      <div className={`util-fill ${fillTone}`.trim()} style={{ width: `${clamped}%` }} />
                    </div>
                    <span>{formatPct(item.utilization_pct)}</span>
                  </div>
                </td>
                <td>
                  <div className="inline-action">
                    <label className="inline-field inline-field-compact">
                      <span>
                        Cap (USD)
                        <span className="sr-only"> for {item.scope} budget</span>
                      </span>
                      <input
                        ref={(element) => {
                          capRefs.current[item.scope] = element
                        }}
                        type="number"
                        min="0"
                        step="any"
                        value={caps[item.scope] ?? defaultCap}
                        readOnly={isBusy || isPendingRefresh}
                        aria-invalid={capInvalid}
                        aria-describedby={capInvalid ? 'budgets-error' : undefined}
                        onChange={(event) => {
                          const value = event.currentTarget.value
                          setCaps((prev) => ({ ...prev, [item.scope]: value }))
                          if (capInvalid) setInvalidField(null)
                        }}
                      />
                    </label>
                    <label className="inline-field">
                      <span>
                        Reason (required)
                        <span className="sr-only"> for {item.scope} budget cap</span>
                      </span>
                      <input
                        ref={(element) => {
                          reasonRefs.current[item.scope] = element
                        }}
                        type="text"
                        maxLength={280}
                        value={reasons[item.scope] ?? ''}
                        readOnly={isBusy || isPendingRefresh}
                        aria-invalid={reasonInvalid}
                        aria-describedby={reasonInvalid ? 'budgets-error' : undefined}
                        onChange={(event) => {
                          const value = event.currentTarget.value
                          setReasons((prev) => ({ ...prev, [item.scope]: value }))
                          if (reasonInvalid) setInvalidField(null)
                        }}
                      />
                    </label>
                    <button
                      type="button"
                      aria-label={`Update cap for ${item.scope} budget`}
                      aria-disabled={busyScope !== null || isPendingRefresh}
                      onClick={() => void updateCap(item)}
                    >
                      {isBusy ? 'Saving…' : isPendingRefresh ? 'Refreshing…' : 'Update cap'}
                    </button>
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </Table>
    </section>
  )
}

function RequestSimulator({
  agents,
  onMutated,
}: {
  agents: string[]
  onMutated: () => void
}) {
  const initial = SIMULATOR_PRESETS[0].request
  const [agentId, setAgentId] = useState(initial.agent_id)
  const [callerRole, setCallerRole] = useState<CallerRole>(initial.caller_role)
  const [callerClub, setCallerClub] = useState<ClubId>(initial.caller_club_id)
  const [toolName, setToolName] = useState(initial.tool_name)
  const [idempotencyKey, setIdempotencyKey] = useState(initial.idempotency_key)
  const [argsText, setArgsText] = useState(JSON.stringify(initial.arguments, null, 2))
  const [argsInvalid, setArgsInvalid] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [errorState, setErrorState] = useState<{ error: unknown; seq: number } | null>(null)
  const [outcome, setOutcome] = useState<OutcomeModel | null>(null)
  const controllerRef = useRef<AbortController | null>(null)
  const argsRef = useRef<HTMLTextAreaElement | null>(null)

  useEffect(() => () => controllerRef.current?.abort(), [])

  const agentOptions = agents.includes(agentId) ? agents : [...agents, agentId]

  function setError(error: unknown) {
    setErrorState((current) => ({ error, seq: (current?.seq ?? 0) + 1 }))
  }

  function applyPreset(preset: SimulatorPreset) {
    if (submitting) return
    setAgentId(preset.request.agent_id)
    setCallerRole(preset.request.caller_role)
    setCallerClub(preset.request.caller_club_id)
    setToolName(preset.request.tool_name)
    setIdempotencyKey(preset.request.idempotency_key)
    setArgsText(JSON.stringify(preset.request.arguments, null, 2))
    setArgsInvalid(false)
    setErrorState(null)
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (controllerRef.current) return

    setOutcome(null)

    let parsedArgs: unknown
    try {
      parsedArgs = JSON.parse(argsText)
    } catch {
      setArgsInvalid(true)
      setError(new Error('Arguments must be a valid JSON object.'))
      argsRef.current?.focus()
      return
    }
    if (!parsedArgs || typeof parsedArgs !== 'object' || Array.isArray(parsedArgs)) {
      setArgsInvalid(true)
      setError(new Error('Arguments must be a JSON object.'))
      argsRef.current?.focus()
      return
    }

    const trimmedKey = idempotencyKey.trim()
    const payload: SubmitRequest = {
      agent_id: agentId,
      caller_role: callerRole,
      caller_club_id: callerClub,
      tool_name: toolName,
      arguments: parsedArgs as Record<string, unknown>,
      idempotency_key: trimmedKey || null,
    }

    const controller = new AbortController()
    controllerRef.current = controller
    setSubmitting(true)
    setArgsInvalid(false)
    setErrorState(null)

    try {
      const response = await api.submitRequest(payload, controller.signal)
      if (!controller.signal.aborted) {
        setOutcome(response.outcome)
        onMutated()
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        if (error instanceof ApiClientError && error.status === 409) {
          onMutated()
        }
        setError(error)
      }
    } finally {
      if (controllerRef.current === controller) controllerRef.current = null
      setSubmitting(false)
    }
  }

  return (
    <section className="view-section" aria-labelledby="simulator-heading">
      <div className="section-heading">
        <h3 id="simulator-heading">Agent Request Simulator</h3>
      </div>
      <div className="presets" role="group" aria-label="Request presets">
        {SIMULATOR_PRESETS.map((preset) => (
          <button
            key={preset.id}
            type="button"
            aria-disabled={submitting}
            onClick={() => applyPreset(preset)}
          >
            {preset.label}
          </button>
        ))}
      </div>
      <form onSubmit={(event) => void handleSubmit(event)}>
        <div className="simulator-grid">
          <label className="field">
            Agent
            <select
              value={agentId}
              disabled={submitting}
              onChange={(event) => setAgentId(event.currentTarget.value)}
            >
              {agentOptions.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Caller role
            <select
              value={callerRole}
              disabled={submitting}
              onChange={(event) => setCallerRole(event.currentTarget.value as CallerRole)}
            >
              {CALLER_ROLES.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Caller club
            <select
              value={callerClub}
              disabled={submitting}
              onChange={(event) => setCallerClub(event.currentTarget.value as ClubId)}
            >
              {CLUBS.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Tool
            <select
              value={toolName}
              disabled={submitting}
              onChange={(event) => setToolName(event.currentTarget.value)}
            >
              {ALL_TOOLS.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Idempotency key
            <input
              type="text"
              value={idempotencyKey}
              readOnly={submitting}
              onChange={(event) => setIdempotencyKey(event.currentTarget.value)}
            />
          </label>
        </div>
        <label className="field">
          Arguments (JSON)
          <textarea
            ref={argsRef}
            value={argsText}
            readOnly={submitting}
            aria-invalid={argsInvalid}
            aria-describedby={argsInvalid ? 'simulator-error' : undefined}
            onChange={(event) => {
              setArgsText(event.currentTarget.value)
              if (argsInvalid) setArgsInvalid(false)
            }}
          />
        </label>
        <div className="simulator-actions">
          <button type="submit" className="primary" aria-disabled={submitting}>
            {submitting ? 'Submitting…' : 'Submit request'}
          </button>
          <span className="notice" role="status">
            {submitting ? 'Submitting request…' : outcome ? `Outcome: ${outcome.status}` : ''}
          </span>
        </div>
      </form>
      {errorState != null && (
        <p key={errorState.seq} id="simulator-error" className="notice error" role="alert">
          {errorMessage(errorState.error)}
        </p>
      )}
      {outcome && (
        <OutcomePanel title="Simulated Request Outcome" outcome={outcome} headingLevel={4} />
      )}
    </section>
  )
}
