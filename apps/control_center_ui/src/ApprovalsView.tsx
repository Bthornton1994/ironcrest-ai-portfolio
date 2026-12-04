import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiClientError, api } from './api/client'
import {
  APPROVAL_STATUSES,
  APPROVAL_TOOLS,
  CLUBS,
  type ApprovalFilters,
  type ApprovalItem,
  type ApprovalStatus,
  type ApprovalToolName,
  type ClubId,
  type OperatorSession,
  type OutcomeModel,
  type SubmitRequest,
} from './api/types'
import {
  ErrorStatus,
  OutcomePanel,
  Pager,
  StatusBadge,
  Table,
  formatArgsSummary,
  formatUtc,
  integer,
  pageRange,
  readable,
  WrappingCode,
} from './ui'
import { useQuery } from './useQuery'

const PAGE_LIMIT = 25

export function ApprovalsView({
  session,
  sessionGen,
  refreshKey,
  onMutated,
  onAuthResult,
}: {
  session: OperatorSession | null
  sessionGen: number
  refreshKey: number
  onMutated: () => void
  onAuthResult: (generation: number, state: 'verified' | 'rejected') => void
}) {
  const [filters, setFilters] = useState<ApprovalFilters>({
    status: '',
    club_id: '',
    tool_name: '',
  })
  const [offset, setOffset] = useState(0)
  const [reasons, setReasons] = useState<Record<string, string>>({})
  const [busyId, setBusyId] = useState<string | null>(null)
  const [invalidId, setInvalidId] = useState<string | null>(null)
  const [actionErrorState, setActionErrorState] = useState<{ error: unknown; seq: number } | null>(
    null,
  )
  const [actionStatus, setActionStatus] = useState('')
  const [lastOutcome, setLastOutcome] = useState<OutcomeModel | null>(null)
  const controllerRef = useRef<AbortController | null>(null)
  const headingRef = useRef<HTMLHeadingElement | null>(null)
  const reasonRefs = useRef<Record<string, HTMLInputElement | null>>({})
  const latestSessionGenRef = useRef(sessionGen)
  latestSessionGenRef.current = sessionGen
  const prevStateRef = useRef<string>('loading')

  useEffect(() => () => controllerRef.current?.abort(), [])

  const loadApprovals = useCallback(
    (signal: AbortSignal) => api.approvals(filters, offset, PAGE_LIMIT, signal),
    [filters, offset],
  )
  const query = useQuery(loadApprovals, refreshKey, { keepPreviousData: true })

  useEffect(() => {
    const prev = prevStateRef.current
    prevStateRef.current = query.state
    if (
      prev !== 'error' &&
      query.state === 'error' &&
      (document.activeElement === document.body || document.activeElement === null)
    ) {
      headingRef.current?.focus()
    }
  }, [query.state])

  useEffect(() => {
    if (
      query.state === 'ready' &&
      !query.refreshing &&
      query.data.items.length === 0 &&
      query.data.total > 0 &&
      offset >= query.data.total
    ) {
      const limit = Math.max(1, query.data.limit || PAGE_LIMIT)
      setOffset(Math.max(0, Math.floor((query.data.total - 1) / limit) * limit))
    }
  }, [query, offset])

  function setActionError(error: unknown) {
    setActionErrorState((current) => ({ error, seq: (current?.seq ?? 0) + 1 }))
  }

  function updateFilter<K extends keyof ApprovalFilters>(key: K, value: ApprovalFilters[K]) {
    setFilters((current) => ({ ...current, [key]: value }))
    setOffset(0)
    setActionStatus('')
    setActionErrorState(null)
    setInvalidId(null)
  }

  async function decide(item: ApprovalItem, decision: 'approve' | 'deny') {
    if (busyId !== null) return
    setLastOutcome(null)
    setActionStatus('')
    setActionErrorState(null)
    if (!session) {
      setInvalidId(null)
      setActionError(new Error('Activate an operator session before deciding approvals.'))
      return
    }
    const reason = (reasons[item.approval_id] ?? '').trim()
    if (!reason) {
      setInvalidId(item.approval_id)
      setActionError(
        new Error(
          `Enter a reason before ${decision === 'approve' ? 'approving' : 'denying'} ${item.approval_id}.`,
        ),
      )
      reasonRefs.current[item.approval_id]?.focus()
      return
    }

    const requestGen = sessionGen
    const controller = new AbortController()
    controllerRef.current = controller
    setBusyId(item.approval_id)
    setInvalidId(null)

    try {
      const response =
        decision === 'approve'
          ? await api.approveApproval(item.approval_id, reason, session, controller.signal)
          : await api.denyApproval(item.approval_id, reason, session, controller.signal)
      if (!controller.signal.aborted) {
        onAuthResult(requestGen, 'verified')
        if (requestGen === latestSessionGenRef.current) {
          setReasons((prev) => ({ ...prev, [item.approval_id]: '' }))
          setActionStatus(`Approval ${response.approval.approval_id} ${response.approval.status}.`)
          headingRef.current?.focus()
        }
        onMutated()
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        if (error instanceof ApiClientError) {
          if (error.status === 401 || error.code === 'operator_authentication_failed') {
            onAuthResult(requestGen, 'rejected')
          } else if (error.status === 409) {
            if (requestGen === latestSessionGenRef.current) headingRef.current?.focus()
            onMutated()
          }
        }
        if (requestGen === latestSessionGenRef.current) {
          setActionError(error)
        }
      }
    } finally {
      if (controllerRef.current === controller) controllerRef.current = null
      setBusyId(null)
    }
  }

  async function executeApproved(item: ApprovalItem) {
    if (busyId !== null) return
    setLastOutcome(null)
    setActionStatus('')
    setActionErrorState(null)
    const payload: SubmitRequest = {
      agent_id: item.agent_id,
      caller_role: item.caller_role,
      caller_club_id: item.caller_club_id,
      tool_name: item.tool_name,
      arguments: item.arguments_redacted,
      idempotency_key: item.idempotency_key,
    }

    const requestGen = sessionGen
    const controller = new AbortController()
    controllerRef.current = controller
    setBusyId(item.approval_id)
    setInvalidId(null)

    try {
      const response = await api.executeApproval(item.approval_id, payload, controller.signal)
      if (!controller.signal.aborted) {
        setLastOutcome(response.outcome)
        setActionStatus(`Approval ${item.approval_id} executed: ${response.outcome.status}.`)
        if (requestGen === latestSessionGenRef.current) headingRef.current?.focus()
        onMutated()
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        if (error instanceof ApiClientError && error.status === 409) {
          if (requestGen === latestSessionGenRef.current) headingRef.current?.focus()
          onMutated()
        }
        setActionError(error)
      }
    } finally {
      if (controllerRef.current === controller) controllerRef.current = null
      setBusyId(null)
    }
  }

  const listSummary =
    query.state === 'loading' || query.refreshing
      ? 'Loading approvals…'
      : query.state === 'error'
        ? ''
        : query.data.total === 0
          ? '0 matching approvals.'
          : query.data.total <= query.data.limit && query.data.offset === 0
            ? `${integer(query.data.total)} ${query.data.total === 1 ? 'approval' : 'approvals'}`
            : `${pageRange(query.data.offset, query.data.limit, query.data.total)} approvals`

  return (
    <>
      <h2 ref={headingRef} tabIndex={-1}>
        Approvals
      </h2>
      <fieldset className="filters">
        <legend className="sr-only">Filter approvals</legend>
        <label className="field">
          Status
          <select
            value={filters.status}
            onChange={(event) => updateFilter('status', event.currentTarget.value as ApprovalStatus | '')}
          >
            <option value="">All</option>
            {APPROVAL_STATUSES.map((item) => (
              <option key={item} value={item}>
                {readable(item)}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          Club
          <select
            value={filters.club_id}
            onChange={(event) => updateFilter('club_id', event.currentTarget.value as ClubId | '')}
          >
            <option value="">All</option>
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
            value={filters.tool_name}
            onChange={(event) =>
              updateFilter('tool_name', event.currentTarget.value as ApprovalToolName | '')
            }
          >
            <option value="">All</option>
            {APPROVAL_TOOLS.map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>
        </label>
      </fieldset>

      {actionErrorState != null && (
        <ErrorStatus
          key={actionErrorState.seq}
          id="approvals-action-error"
          error={actionErrorState.error}
          scrollOnMount
        />
      )}
      <p className="notice" role="status">
        {actionStatus}
      </p>
      <p className="notice" role="status">
        {listSummary}
      </p>

      {query.state === 'error' && (
        <ErrorStatus error={query.error} label="approvals" onRetry={query.retry} />
      )}

      {query.state === 'ready' && query.data.items.length > 0 && (
        <Table label="Approvals" className="compact-table approvals-table">
          <thead>
            <tr>
              <th scope="col">Approval ID</th>
              <th scope="col">Status</th>
              <th scope="col">Tool</th>
              <th scope="col">Target Club</th>
              <th scope="col">Caller</th>
              <th scope="col">Rules</th>
              <th scope="col">Expires</th>
              <th scope="col">Arguments</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {query.data.items.map((item) => {
              const isBusy = busyId === item.approval_id
              const isInvalid = invalidId === item.approval_id
              return (
                <tr key={item.approval_id}>
                  <th scope="row">
                    <code>{item.approval_id}</code>
                  </th>
                  <td>
                    <StatusBadge value={item.status} />
                  </td>
                  <td>
                    <WrappingCode value={item.tool_name} />
                  </td>
                  <td>{item.target_club_id}</td>
                  <td>
                    <code>{item.agent_id}</code>
                    <span className="cell-sub">
                      {readable(item.caller_role)} · {item.caller_club_id}
                    </span>
                  </td>
                  <td>
                    {item.rule_ids.length > 0 ? <code>{item.rule_ids.join(', ')}</code> : '—'}
                  </td>
                  <td>{formatUtc(item.expires_at_ms)}</td>
                  <td className="args-summary">
                    <code>{formatArgsSummary(item.arguments_redacted)}</code>
                  </td>
                  <td>
                    {item.status === 'pending' ? (
                      <div className="inline-action">
                        <label className="inline-field">
                          <span>
                            Reason (required)
                            <span className="sr-only"> for {item.approval_id}</span>
                          </span>
                          <input
                            ref={(element) => {
                              reasonRefs.current[item.approval_id] = element
                            }}
                            type="text"
                            maxLength={280}
                            value={reasons[item.approval_id] ?? ''}
                            readOnly={isBusy}
                            aria-invalid={isInvalid}
                            aria-describedby={isInvalid ? 'approvals-action-error' : undefined}
                            onChange={(event) => {
                              const value = event.currentTarget.value
                              setReasons((prev) => ({ ...prev, [item.approval_id]: value }))
                              if (isInvalid) setInvalidId(null)
                            }}
                          />
                        </label>
                        <div className="decision-buttons">
                          <button
                            type="button"
                            className="primary"
                            aria-label={`Approve ${item.approval_id}`}
                            aria-disabled={busyId !== null}
                            onClick={() => void decide(item, 'approve')}
                          >
                            Approve
                          </button>
                          <button
                            type="button"
                            className="danger"
                            aria-label={`Deny ${item.approval_id}`}
                            aria-disabled={busyId !== null}
                            onClick={() => void decide(item, 'deny')}
                          >
                            Deny
                          </button>
                        </div>
                      </div>
                    ) : item.status === 'approved' ? (
                      <button
                        type="button"
                        className="primary"
                        aria-label={`Execute Approved ${item.approval_id}`}
                        aria-disabled={busyId !== null}
                        onClick={() => void executeApproved(item)}
                      >
                        {isBusy ? 'Executing…' : 'Execute Approved'}
                      </button>
                    ) : item.decided_by ? (
                      <>
                        <code>{item.decided_by}</code>
                        {item.decision_reason && (
                          <span className="cell-sub">{item.decision_reason}</span>
                        )}
                      </>
                    ) : (
                      '—'
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </Table>
      )}

      {query.state === 'ready' && (query.data.total > 0 || offset > 0) && (
        <Pager
          offset={query.data.offset}
          limit={query.data.limit}
          total={query.data.total}
          label="Approvals"
          loading={query.refreshing}
          announce={false}
          onChange={setOffset}
        />
      )}

      {lastOutcome && (
        <OutcomePanel title="Approval Execution Outcome" outcome={lastOutcome} headingLevel={3} />
      )}
    </>
  )
}
