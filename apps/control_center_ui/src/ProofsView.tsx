import type { ControlProofResponse } from './api/types'
import {
  FingerprintDisclosure,
  QueryContent,
  StatusBadge,
  Table,
  integer,
  proofStatusSummary,
} from './ui'
import type { Query } from './useQuery'

export function ProofsView({ proof }: { proof: Query<ControlProofResponse> }) {
  return (
    <>
      <h2>Proofs</h2>
      <QueryContent query={proof} label="control proofs">
        {(data) => {
          const summary = proofStatusSummary(data.proven, data.probes)
          return (
            <>
              <div className="proof-meta">
                <StatusBadge value={summary.value} tone={summary.tone} label={summary.label} />
                <span>
                  <span className="muted">Policy</span> <code>{data.policy_version}</code>
                </span>
                <span>
                  <span className="muted">Fingerprint</span>{' '}
                  <FingerprintDisclosure
                    value={data.policy_fingerprint}
                    label="Proof policy fingerprint"
                  />
                </span>
                <span>
                  <span className="muted">Commit</span>{' '}
                  <FingerprintDisclosure
                    value={data.git_sha}
                    shortLength={8}
                    label="Proof git commit"
                  />{' '}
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
