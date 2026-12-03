import { useRef, useState, type KeyboardEvent } from 'react'
import { api } from './api/client'
import { GatesView, JudgeView, RouterView } from './BaselineViews'
import { CasesView } from './CasesView'
import { SimulationView } from './SimulationView'
import { InlineProvenance, Status } from './ui'
import { useQuery } from './useQuery'

const tabs = [
  { id: 'gates', label: 'Gates & Proofs' },
  { id: 'router', label: 'Model Router' },
  { id: 'judge', label: 'Judge Calibration' },
  { id: 'cases', label: 'Cases & Traces' },
  { id: 'simulation', label: 'Defect Simulation' },
] as const

export function App() {
  const baseline = useQuery(api.baseline)
  const health = useQuery(api.health)
  const [active, setActive] = useState(0)
  const [casesOpened, setCasesOpened] = useState(false)
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([])
  const baselineData = baseline.state === 'ready' ? baseline.data : undefined
  const provenance = baselineData?.provenance ?? (health.state === 'ready' ? health.data.provenance : null)
  const baselineQuery = {
    ...baseline,
    retry: () => {
      baseline.retry()
      if (health.state === 'error') health.retry()
    },
  }
  const loadingProvenance = baseline.state === 'loading' || health.state === 'loading'

  function activate(index: number) {
    if (tabs[index].id === 'cases') setCasesOpened(true)
    setActive(index)
  }

  function onTabKey(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    let next: number
    switch (event.key) {
      case 'ArrowRight': next = (index + 1) % tabs.length; break
      case 'ArrowLeft': next = (index - 1 + tabs.length) % tabs.length; break
      case 'Home': next = 0; break
      case 'End': next = tabs.length - 1; break
      default: return
    }
    event.preventDefault()
    activate(next)
    tabRefs.current[next]?.focus()
  }

  const panels = [
    <GatesView baseline={baselineQuery} />,
    <RouterView baseline={baselineQuery} />,
    <JudgeView baseline={baselineQuery} />,
    casesOpened && <CasesView baseline={baselineData} />,
    <SimulationView baseline={baselineData} />,
  ]

  return (
    <>
      <header className="masthead">
        <div className="provenance-bar">
          <h1>Ironcrest Eval Lab</h1>
          <span className="badge synthetic">SYNTHETIC DATA</span>
          {provenance
            ? <InlineProvenance provenance={provenance} />
            : <span className="muted">{loadingProvenance ? 'Loading provenance…' : 'Provenance unavailable'}</span>}
          <span className="overall">
            <span className="muted">Baseline gate</span>{' '}
            {baselineData
              ? <Status value={baselineData.overall_gate} />
              : <span className="muted">{baseline.state === 'loading' ? 'Loading…' : 'Unavailable'}</span>}
          </span>
        </div>
      </header>
      <main>
        <div className="tablist" role="tablist" aria-label="Eval Lab views">
          {tabs.map(({ id, label }, index) => (
            <button
              key={id}
              ref={(element) => { tabRefs.current[index] = element }}
              type="button"
              role="tab"
              id={`tab-${id}`}
              aria-controls={`panel-${id}`}
              aria-selected={active === index}
              tabIndex={active === index ? 0 : -1}
              onClick={() => activate(index)}
              onKeyDown={(event) => onTabKey(event, index)}
            >{label}</button>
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
