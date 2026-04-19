import { useEffect, useState } from 'react'
import axios from 'axios'
import './App.css'

// ─── helpers ──────────────────────────────────────────────────────────────────

const LEVEL_CLASS = { success: 'badge-success', warning: 'badge-warning', error: 'badge-error' }
const LEVEL_ICON  = { success: '✅', warning: '⚠️', error: '🚨' }

function Badge({ level, label }) {
  return (
    <div className={`badge ${LEVEL_CLASS[level] || 'badge-info'}`}>
      {LEVEL_ICON[level] || 'ℹ️'} {label}
    </div>
  )
}

function Metric({ title, value }) {
  return (
    <div className="metric-card">
      <div className="metric-value">{value}</div>
      <div className="metric-title">{title}</div>
    </div>
  )
}

function ProbBar({ label, pct, color }) {
  return (
    <div className="prob-bar-row">
      <span className="prob-label">{label}</span>
      <div className="prob-track">
        <div className="prob-fill" style={{ width: `${pct}%`, background: color }} />
      </div>
      <span className="prob-pct">{pct}%</span>
    </div>
  )
}

function ModelCard({ model }) {
  const isPhish = model.verdict === 'Phishing'
  return (
    <div className={`model-card ${isPhish ? 'model-phish' : 'model-safe'} ${model.is_best ? 'model-best' : ''}`}>
      <div className="model-card-header">
        <span className="model-name">{model.name}</span>
        {model.is_best && <span className="best-tag">★ Best</span>}
        <span className={`model-verdict ${isPhish ? 'verdict-phish' : 'verdict-safe'}`}>
          {isPhish ? '🚨 Phishing' : '✅ Safe'}
        </span>
      </div>
      <ProbBar label="Phishing" pct={model.phishing_pct} color="#ef4444" />
      <ProbBar label="Safe"     pct={model.safe_pct}     color="#22c55e" />
    </div>
  )
}

// ─── main component ───────────────────────────────────────────────────────────

export default function App() {
  const [rawEmail, setRawEmail]   = useState('')
  const [loading, setLoading]     = useState(false)
  const [results, setResults]     = useState(null)
  const [error, setError]         = useState(null)
  const [appConfig, setAppConfig] = useState(null)
  const [showJson, setShowJson]   = useState(false)

  useEffect(() => {
    axios.get('/api/config')
      .then(r => setAppConfig(r.data))
      .catch(() => setAppConfig({}))
  }, [])

  async function handleAnalyze() {
    if (!rawEmail.trim()) {
      setError('Please paste or type an email to analyze.')
      return
    }
    setError(null)
    setResults(null)
    setLoading(true)

    const form = new FormData()
    form.append('raw_email', rawEmail)

    try {
      const { data } = await axios.post('/api/analyze', form)
      if (data.error) setError(data.error)
      else setResults(data)
    } catch (e) {
      setError(e.response?.data?.error || e.message)
    } finally {
      setLoading(false)
    }
  }

  function downloadReport() {
    const blob = new Blob([JSON.stringify(results, null, 2)], { type: 'application/json' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = 'phishguard_report.json'
    a.click()
  }

  const sev      = results?._severity
  const info     = results?.Information || {}
  const ensemble = results?.Ensemble    || {}
  const models   = results?.Models      || []
  const best     = results?.BestModel   || {}

  return (
    <div className="app">
      <header className="app-header">
        <div className="header-logo">🛡️</div>
        <div className="header-text">
          <h1>PhishGuard</h1>
          <p className="subtitle">AI-powered phishing detection · 4 ML models</p>
        </div>
        {appConfig?.models_loaded && (
          <div className="header-pills">
            {appConfig.models_loaded.map(m => (
              <span
                key={m}
                className={`pill ${m === appConfig.best_model ? 'pill-best' : ''}`}
              >
                {m.replace(/_/g, ' ')}
              </span>
            ))}
          </div>
        )}
      </header>

      <main className="app-main">
        {/* sidebar */}
        <aside className="sidebar">
          <h2>Loaded Models</h2>
          <p className="sidebar-hint">All models vote on every email.</p>
          {appConfig?.models_loaded?.map(m => (
            <div key={m} className="sidebar-model-row">
              <span className={`dot ${m === appConfig.best_model ? 'dot-best' : 'dot-ok'}`} />
              <span>{m.replace(/_/g, ' ')}</span>
              {m === appConfig.best_model && <span className="tag-best">best</span>}
            </div>
          ))}
        </aside>

        {/* main content */}
        <div className="content">
          <div className="input-card">
            <label className="input-label">📨 Paste Email Content</label>
            <textarea
              className="paste-area"
              rows={12}
              placeholder="Paste the full email here — headers, body, links, anything…"
              value={rawEmail}
              onChange={e => { setRawEmail(e.target.value); setResults(null); setError(null) }}
            />
            <div className="input-footer">
              <span className="char-count">
                {rawEmail.length} chars · {rawEmail.split(/\s+/).filter(Boolean).length} words
              </span>
              <div className="btn-row">
                {rawEmail && (
                  <button
                    className="btn-secondary"
                    onClick={() => { setRawEmail(''); setResults(null); setError(null) }}
                  >
                    Clear
                  </button>
                )}
                <button className="btn-primary" onClick={handleAnalyze} disabled={loading}>
                  {loading ? '⏳ Analyzing…' : '🔍 Analyze Email'}
                </button>
              </div>
            </div>
          </div>

          {error && <div className="alert alert-error">⚠️ {error}</div>}

          {results && sev && (
            <div className="results">
              <Badge level={sev.level} label={sev.label} />

              {/* verdict */}
              <section className="result-section verdict-section">
                <h2>Final Verdict</h2>
                {sev.level === 'success' && (
                  <p className="verdict verdict-ok">✅ This email appears to be <strong>LEGITIMATE</strong>.</p>
                )}
                {sev.level === 'warning' && (
                  <p className="verdict verdict-warn">⚠️ This email is <strong>SUSPICIOUS</strong> — some models flagged it.</p>
                )}
                {sev.level === 'error' && (
                  <p className="verdict verdict-bad">🚨 This is likely a <strong>PHISHING</strong> email. Do not click any links!</p>
                )}
              </section>

              {/* metrics */}
              <div className="metrics-row">
                <Metric title="Ensemble"    value={ensemble.verdict === 'Phishing' ? '🚨 Phishing' : '✅ Safe'} />
                <Metric title="Votes Phish" value={`${ensemble.votes_phishing} / ${ensemble.total_models}`} />
                <Metric title="Best Model"  value={best.name} />
                <Metric title="Duration"    value={`${info.DurationSeconds}s`} />
                <Metric title="Words"       value={info.WordCount} />
              </div>

              {/* best model */}
              {best.name && (
                <section className="result-section">
                  <h3>★ Best Model — {best.name}</h3>
                  <div className="best-model-box">
                    <ProbBar label="Phishing" pct={best.phishing_pct} color="#ef4444" />
                    <ProbBar label="Safe"     pct={best.safe_pct}     color="#22c55e" />
                    <p className="best-verdict">
                      Verdict:{' '}
                      <strong className={best.verdict === 'Phishing' ? 'text-red' : 'text-green'}>
                        {best.verdict}
                      </strong>
                    </p>
                  </div>
                </section>
              )}

              {/* all models */}
              <section className="result-section">
                <h3>All Model Predictions</h3>
                <div className="models-grid">
                  {models.map(m => <ModelCard key={m.name} model={m} />)}
                </div>
              </section>

              {/* ensemble vote bar */}
              <section className="result-section">
                <h3>Ensemble Vote</h3>
                <div className="ensemble-bar-wrap">
                  <div className="ensemble-bar">
                    <div
                      className="ensemble-phish-fill"
                      style={{ width: `${(ensemble.votes_phishing / ensemble.total_models) * 100}%` }}
                    />
                  </div>
                  <div className="ensemble-labels">
                    <span>🚨 {ensemble.votes_phishing} Phishing</span>
                    <span>✅ {ensemble.votes_safe} Safe</span>
                  </div>
                </div>
              </section>

              {/* json / download */}
              <section className="result-section">
                <div className="btn-row">
                  <button className="btn-secondary" onClick={() => setShowJson(v => !v)}>
                    {showJson ? 'Hide' : 'Show'} Raw JSON
                  </button>
                  <button className="btn-secondary" onClick={downloadReport}>
                    ⬇ Download Report
                  </button>
                </div>
                {showJson && (
                  <pre className="json-block">{JSON.stringify(results, null, 2)}</pre>
                )}
              </section>
            </div>
          )}
        </div>
      </main>
    </div>
  )
}
