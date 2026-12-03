import type { ControlProofResponse } from './api/types'
import { QueryContent, StatusBadge, Table, integer, shortFingerprint } from './ui'
import type { Query } from './useQuery'

export function ProofsView({
  proof,
  secret,
}: {
  proof: Query<ControlProofResponse>
  secret?: string | null
}) {
  return (
    <>
      <h2>Proofs</h2>
      <QueryContent query={proof} label="control proofs" secret={secret}>
        {(data) => {
          const provenCount = data.probes.filter((item) => item.proven).length
          const totalCount = data.probes.length
          return (
            <>
              <div className="proof-meta">
                <StatusBadge
                  value={data.proven ? 'proven' : 'failed'}
                  label={
                    data.proven
                      ? `${integer(provenCount)}/${integer(totalCount)} Proven`
                      : `${integer(provenCount)}/${integer(totalCount)} Failed`
                  }
                />
                <span>
                  <span className="muted">Policy</span> <code>{data.policy_version}</code>
                </span>
                <span>
                  <span className="muted">Fingerprint</span>{' '}
                  <code title={data.policy_fingerprint}>
                    {shortFingerprint(data.policy_fingerprint)}
                  </code>
                </span>
                <span>
                  <span className="muted">Commit</span>{' '}
                  <code title={data.git_sha}>{data.git_sha.slice(0, 8)}</code>{' '}
                  <span className={data.git_dirty ? 'dirty' : 'muted'}>
                    {data.git_dirty ? 'dirty' : 'clean'}
                  </span>
                </span>
              </div>

              <Table label="Control probes">
                <thead>
                  <tr>
                    <th scope="col">Probe</th>
                    <th scope="col">Result</th>
                    <th scope="col" className="number">
                      Checks Passed
                    </th>
                    <th scope="col">Checks</th>
                  </tr>
                </thead>
                <tbody>
                  {data.probes.map((probe) => {
                    const passed = probe.checks.filter((check) => check.ok).length
                    return (
                      <tr key={probe.probe}>
                        <th scope="row">
                          <code>{probe.probe}</code>
                        </th>
                        <td>
                          <StatusBadge
                            value={probe.proven ? 'proven' : 'failed'}
                            label={probe.proven ? 'Proven' : 'Failed'}
                          />
                        </td>
                        <td className="number">
                          {integer(passed)}/{integer(probe.checks.length)}
                        </td>
                        <td>
                          <details>
                            <summary>
                              {integer(probe.checks.length)}{' '}
                              {probe.checks.length === 1 ? 'check' : 'checks'}
                            </summary>
                            <ul className="check-list">
                              {probe.checks.map((check) => (
                                <li key={check.check}>
                                  <StatusBadge
                                    value={check.ok ? 'pass' : 'fail'}
                                    label={check.ok ? 'pass' : 'fail'}
                                  />
                                  <span>{check.check}</span>
                                </li>
                              ))}
                            </ul>
                          </details>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </Table>
            </>
          )
        }}
      </QueryContent>
    </>
  )
}
