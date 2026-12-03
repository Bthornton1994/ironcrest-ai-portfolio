import { useEffect, useRef, useState, type FormEvent } from 'react'
import { api } from './api/client'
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
  onMutated,
}: {
  overview: Query<OverviewResponse>
  session: OperatorSession | null
  onMutated: () => void
}) {
  const agents =
    overview.state === 'ready' && overview.data.agents.length > 0
      ? overview.data.agents
      : [...DEFAULT_AGENTS]

  return (
    <>
      <h2>Overview</h2>
      <QueryContent query={overview} label="overview" secret={session?.credential}>
        {(data) => (
          <>
            <KpiStrip counts={data.counts} />
            <KillSwitchesSection
              switches={data.kill_switches}
              session={session}
              onMutated={onMutated}
            />
            <BudgetsSection
              budgets={data.budgets}
              session={session}
              onMutated={onMutated}
            />
          </>
        )}
      </QueryContent>
      <RequestSimulator agents={agents} secret={session?.credential} onMutated={onMutated} />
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
  onMutated,
}: {
  switches: KillSwitchItem[]
  session: OperatorSession | null
  onMutated: () => void
}) {
  const [reasons, setReasons] = useState<Partial<Record<ScopeId, string>>>({})
  const [busyScope, setBusyScope] = useState<ScopeId | null>(null)
  const [statusMsg, setStatusMsg] = useState('')
  const [errorMsg, setErrorMsg] = useState<unknown>(null)
  const controllerRef = useRef<AbortController | null>(null)

  useEffect(() => () => controllerRef.current?.abort(), [])

  async function toggle(item: KillSwitchItem) {
    if (busyScope) return
    const reason = (reasons[item.scope] ?? '').trim()
    if (!session) {
      setErrorMsg(new Error('Activate an operator session before changing kill switches.'))
      return
    }
    if (!reason) {
      setErrorMsg(new Error(`Enter a reason before changing the ${item.scope} kill switch.`))
      return
    }

    const controller = new AbortController()
    controllerRef.current = controller
    setBusyScope(item.scope)
    setErrorMsg(null)
    setStatusMsg('')

    try {
      const nextEngaged = !item.engaged
      await api.setKillSwitch(item.scope, nextEngaged, reason, session, controller.signal)
      if (!controller.signal.aborted) {
        setReasons((prev) => ({ ...prev, [item.scope]: '' }))
        setStatusMsg(
          `Kill switch ${item.scope} ${nextEngaged ? 'engaged' : 'disengaged'}.`,
        )
        onMutated()
      }
    } catch (error) {
      if (!controller.signal.aborted) setErrorMsg(error)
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
      {errorMsg != null && <ErrorStatus error={errorMsg} secret={session?.credential} />}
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
            return (
              <tr key={item.scope}>
                <th scope="row">
                  <code>{item.scope}</code>
                </th>
                <td>
                  <StatusBadge
                    value={item.engaged ? 'engaged' : 'running'}
                    label={item.engaged ? 'Engaged' : 'Running'}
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
                    <input
                      type="text"
                      aria-label={`Reason for ${item.scope} kill switch`}
                      placeholder="Reason"
                      value={reasons[item.scope] ?? ''}
                      disabled={isBusy}
                      onChange={(event) => {
                        const value = event.currentTarget.value
                        setReasons((prev) => ({ ...prev, [item.scope]: value }))
                      }}
                    />
                    <button
                      type="button"
                      className={item.engaged ? undefined : 'danger'}
                      aria-label={`${actionLabel} ${item.scope} kill switch`}
                      disabled={busyScope !== null}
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
  session,
  onMutated,
}: {
  budgets: BudgetItem[]
  session: OperatorSession | null
  onMutated: () => void
}) {
  const [caps, setCaps] = useState<Partial<Record<ScopeId, string>>>({})
  const [reasons, setReasons] = useState<Partial<Record<ScopeId, string>>>({})
  const [busyScope, setBusyScope] = useState<ScopeId | null>(null)
  const [statusMsg, setStatusMsg] = useState('')
  const [errorMsg, setErrorMsg] = useState<unknown>(null)
  const controllerRef = useRef<AbortController | null>(null)

  useEffect(() => () => controllerRef.current?.abort(), [])

  async function updateCap(item: BudgetItem) {
    if (busyScope) return
    if (!session) {
      setErrorMsg(new Error('Activate a compliance operator session before updating budget caps.'))
      return
    }
    const rawCap = (caps[item.scope] ?? microUsdToInput(item.cap_micro_usd)).trim()
    const capUsd = Number(rawCap)
    if (rawCap === '' || !Number.isFinite(capUsd) || capUsd < 0) {
      setErrorMsg(new Error(`Enter a valid non-negative USD cap for ${item.scope}.`))
      return
    }
    const reason = (reasons[item.scope] ?? '').trim()
    if (!reason) {
      setErrorMsg(new Error(`Enter a reason before updating the ${item.scope} budget cap.`))
      return
    }

    const controller = new AbortController()
    controllerRef.current = controller
    setBusyScope(item.scope)
    setErrorMsg(null)
    setStatusMsg('')

    try {
      const response = await api.setBudgetCap(item.scope, capUsd, reason, session, controller.signal)
      if (!controller.signal.aborted) {
        setReasons((prev) => ({ ...prev, [item.scope]: '' }))
        setCaps((prev) => ({
          ...prev,
          [item.scope]: microUsdToInput(response.budget.cap_micro_usd),
        }))
        setStatusMsg(
          `Budget cap for ${item.scope} updated to ${usdFromMicro(response.budget.cap_micro_usd)}.`,
        )
        onMutated()
      }
    } catch (error) {
      if (!controller.signal.aborted) setErrorMsg(error)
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
      {errorMsg != null && <ErrorStatus error={errorMsg} secret={session?.credential} />}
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
            const defaultCap = microUsdToInput(item.cap_micro_usd)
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
                    <input
                      type="number"
                      min="0"
                      step="any"
                      aria-label={`Cap USD for ${item.scope} budget`}
                      value={caps[item.scope] ?? defaultCap}
                      disabled={isBusy}
                      onChange={(event) => {
                        const value = event.currentTarget.value
                        setCaps((prev) => ({ ...prev, [item.scope]: value }))
                      }}
                    />
                    <input
                      type="text"
                      aria-label={`Reason for ${item.scope} budget cap`}
                      placeholder="Reason"
                      value={reasons[item.scope] ?? ''}
                      disabled={isBusy}
                      onChange={(event) => {
                        const value = event.currentTarget.value
                        setReasons((prev) => ({ ...prev, [item.scope]: value }))
                      }}
                    />
                    <button
                      type="button"
                      aria-label={`Update ${item.scope} budget cap`}
                      disabled={busyScope !== null}
                      onClick={() => void updateCap(item)}
                    >
                      {isBusy ? 'Saving…' : 'Update cap'}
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
  secret,
  onMutated,
}: {
  agents: string[]
  secret?: string | null
  onMutated: () => void
}) {
  const initial = SIMULATOR_PRESETS[0].request
  const [agentId, setAgentId] = useState(initial.agent_id)
  const [callerRole, setCallerRole] = useState<CallerRole>(initial.caller_role)
  const [callerClub, setCallerClub] = useState<ClubId>(initial.caller_club_id)
  const [toolName, setToolName] = useState(initial.tool_name)
  const [idempotencyKey, setIdempotencyKey] = useState(initial.idempotency_key)
  const [argsText, setArgsText] = useState(JSON.stringify(initial.arguments, null, 2))
  const [submitting, setSubmitting] = useState(false)
  const [errorMsg, setErrorMsg] = useState<unknown>(null)
  const [outcome, setOutcome] = useState<OutcomeModel | null>(null)
  const controllerRef = useRef<AbortController | null>(null)

  useEffect(() => () => controllerRef.current?.abort(), [])

  const agentOptions = agents.includes(agentId) ? agents : [...agents, agentId]

  function applyPreset(preset: SimulatorPreset) {
    setAgentId(preset.request.agent_id)
    setCallerRole(preset.request.caller_role)
    setCallerClub(preset.request.caller_club_id)
    setToolName(preset.request.tool_name)
    setIdempotencyKey(preset.request.idempotency_key)
    setArgsText(JSON.stringify(preset.request.arguments, null, 2))
    setErrorMsg(null)
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (controllerRef.current) return

    let parsedArgs: unknown
    try {
      parsedArgs = JSON.parse(argsText)
    } catch {
      setErrorMsg(new Error('Arguments must be a valid JSON object.'))
      return
    }
    if (!parsedArgs || typeof parsedArgs !== 'object' || Array.isArray(parsedArgs)) {
      setErrorMsg(new Error('Arguments must be a JSON object.'))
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
    setErrorMsg(null)

    try {
      const response = await api.submitRequest(payload, controller.signal)
      if (!controller.signal.aborted) {
        setOutcome(response.outcome)
        onMutated()
      }
    } catch (error) {
      if (!controller.signal.aborted) setErrorMsg(error)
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
            disabled={submitting}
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
              disabled={submitting}
              onChange={(event) => setIdempotencyKey(event.currentTarget.value)}
            />
          </label>
        </div>
        <label className="field">
          Arguments (JSON)
          <textarea
            value={argsText}
            disabled={submitting}
            onChange={(event) => setArgsText(event.currentTarget.value)}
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
      {errorMsg != null && (
        <p className="notice error" role="alert">
          {errorMessage(errorMsg, secret)}
        </p>
      )}
      {outcome && <OutcomePanel title="Simulated Request Outcome" outcome={outcome} />}
    </section>
  )
}
