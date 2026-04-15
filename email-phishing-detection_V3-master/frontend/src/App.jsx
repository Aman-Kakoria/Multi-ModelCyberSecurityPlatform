import { useEffect, useState } from 'react'
import axios from 'axios'
import './App.css'

// ─── tiny helpers ─────────────────────────────────────────────────────────────

const LEVEL_CLASS = { success: 'badge-success', warning: 'badge-warning', error: 'badge-error', failed: 'badge-failed' }
const LEVEL_ICON  = { success: '✅', warning: '⚠️', error: '🚨', failed: '❌' }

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

function WarnList({ title, items }) {
  if (!items || items.length === 0) return null
  return (
    <section className="result-section">
      <h3>{title}</h3>
      <ul className="warn-list">
        {items.map((item, i) => <li key={i} className="warn-item">{item}</li>)}
      </ul>
    </section>
  )
}

// ─── main component ───────────────────────────────────────────────────────────

export default function App() {
  const [tab, setTab]             = useState('upload')
  const [file, setFile]           = useState(null)
  const [rawEmail, setRawEmail]   = useState('')
  const [useAi, setUseAi]         = useState(false)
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
    if (tab === 'upload' && !file) {
      setError('Please upload an .eml or .msg file.')
      return
    }
    if (tab === 'paste' && !rawEmail.trim()) {
      setError('Please paste raw email content.')
      return
    }

    setError(null)
    setResults(null)
    setLoading(true)

    const form = new FormData()
    form.append('use_ai', useAi ? 'true' : 'false')
    if (tab === 'upload') form.append('file', file)
    else form.append('raw_email', rawEmail)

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
    a.download = 'analysis_report.json'
    a.click()
  }

  // ── derived display values ─────────────────────────────────────────────────
  const sev         = results?._severity
  const info        = results?.Information     || {}
  const analysis    = results?.Analysis        || {}
  const headers     = analysis.Headers         || {}
  const body        = analysis.Body            || {}
  const attachments = analysis.Attachments     || {}
  const ai          = analysis.AI_Analysis     || {}

  const suspHeaders = headers.Suspicious_Headers        || []
  const suspBody    = body.Suspicious_Elements          || []
  const suspAttach  = attachments.Suspicious_Indicators || []
  const links       = body.Links                        || []

  return (
    <div className="app">
      {/* header */}
      <header className="app-header">
        <h1>📧 Email Phishing Detector</h1>
        <p className="subtitle">Upload an email file or paste raw content to analyze phishing risk.</p>
      </header>

      <main className="app-main">
        {/* sidebar */}
        <aside className="sidebar">
          <h2>Options</h2>

          <label className="toggle-row">
            <input
              type="checkbox"
              checked={useAi}
              onChange={e => setUseAi(e.target.checked)}
              disabled={appConfig != null && !appConfig.ai_configured}
            />
            Enable AI analysis
            {appConfig != null && !appConfig.ai_configured && (
              <span className="tag tag-off"> (no key)</span>
            )}
          </label>

          <label className="toggle-row disabled">
            <input type="checkbox" checked={!!appConfig?.vt_configured} readOnly disabled />
            VirusTotal configured
          </label>

          <label className="toggle-row disabled">
            <input type="checkbox" checked={!!appConfig?.ocr_enabled} readOnly disabled />
            OCR enabled
          </label>
        </aside>

        {/* content */}
        <div className="content">
          {/* tabs */}
          <div className="tabs">
            <button
              className={`tab-btn ${tab === 'upload' ? 'active' : ''}`}
              onClick={() => { setTab('upload'); setFile(null); setError(null) }}
            >
              Upload Email
            </button>
            <button
              className={`tab-btn ${tab === 'paste' ? 'active' : ''}`}
              onClick={() => { setTab('paste'); setRawEmail(''); setError(null) }}
            >
              Paste Raw Email
            </button>
          </div>

          {/* input */}
          <div className="input-area">
            {tab === 'upload' ? (
              <div className="upload-zone">
                <input
                  id="file-input"
                  type="file"
                  accept=".eml,.msg"
                  onChange={e => { setFile(e.target.files[0]); setError(null) }}
                />
                <label htmlFor="file-input" className="upload-label">
                  {file ? `📎 ${file.name}` : '⬆ Choose an .eml or .msg file'}
                </label>
              </div>
            ) : (
              <textarea
                className="paste-area"
                rows={12}
                placeholder="Paste raw email content here…"
                value={rawEmail}
                onChange={e => setRawEmail(e.target.value)}
              />
            )}
          </div>

          {error && <div className="alert alert-error">{error}</div>}

          <button className="btn-primary" onClick={handleAnalyze} disabled={loading}>
            {loading ? '⏳ Analyzing…' : '🔍 Analyze Email'}
          </button>

          {/* results */}
          {results && sev && (
            <div className="results">
              <Badge level={sev.level} label={sev.label} />

              <section className="result-section">
                <h2>Final Verdict</h2>
                {sev.level === 'success' && (
                  <p className="verdict verdict-ok">✅ This email appears to be <strong>LEGITIMATE</strong>.</p>
                )}
                {sev.level === 'warning' && (
                  <p className="verdict verdict-warn">⚠️ This email is <strong>SUSPICIOUS</strong>. Please review carefully.</p>
                )}
                {sev.level === 'error' && (
                  <p className="verdict verdict-bad">🚨 This is likely a <strong>PHISHING</strong> email!</p>
                )}
                {sev.level === 'failed' && (
                  <div>
                    <p className="verdict verdict-bad">❌ Analysis could not be completed.</p>
                    {results.Error && (
                      <pre className="error-detail">{results.Error}</pre>
                    )}
                  </div>
                )}
              </section>

              <div className="metrics-row">
                <Metric title="Status"      value={info.Status ?? 'N/A'} />
                <Metric title="Duration"    value={`${info.DurationSeconds ?? 'N/A'} s`} />
                <Metric title="Links Found" value={links.length} />
                <Metric title="Attachments" value={Object.keys(attachments.Data || {}).length} />
              </div>

              <section className="result-section">
                <h3>Quick Summary</h3>
                <table className="summary-table">
                  <tbody>
                    <tr><td>Filename</td><td><code>{info.Filename || 'N/A'}</code></td></tr>
                    <tr><td>AI Enabled</td><td><code>{String(info.AI_Enabled)}</code></td></tr>
                    <tr><td>VirusTotal</td><td><code>{String(info.VT_Enabled)}</code></td></tr>
                  </tbody>
                </table>
              </section>

              {Object.keys(ai).length > 0 && !ai.error && (
                <section className="result-section">
                  <h3>AI Analysis</h3>
                  <p><strong>Verdict:</strong> {ai.verdict}</p>
                  {ai.explanation && <p>{ai.explanation}</p>}
                </section>
              )}

              <WarnList title="Suspicious Headers"      items={suspHeaders} />
              <WarnList title="Suspicious Body Elements" items={suspBody} />
              <WarnList title="Suspicious Attachments"  items={suspAttach} />

              {links.length > 0 && (
                <section className="result-section">
                  <h3>Extracted Links</h3>
                  <ul className="link-list">
                    {links.map((link, i) => <li key={i}><code>{link}</code></li>)}
                  </ul>
                </section>
              )}

              <section className="result-section">
                <button className="btn-secondary" onClick={() => setShowJson(v => !v)}>
                  {showJson ? 'Hide' : 'Show'} Full JSON Results
                </button>
                {showJson && (
                  <pre className="json-block">{JSON.stringify(results, null, 2)}</pre>
                )}
              </section>

              <button className="btn-secondary" onClick={downloadReport}>
                ⬇ Download JSON Report
              </button>
            </div>
          )}
        </div>
      </main>
    </div>
  )
}
