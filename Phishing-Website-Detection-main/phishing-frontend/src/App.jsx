import { useState } from 'react'
import './App.css'

const featureDescriptions = {
  "IP in URL": "URL uses an IP address instead of a domain name",
  "@ Symbol": "URL contains '@' which redirects the browser",
  "URL Length": "URL is suspiciously long (≥54 chars)",
  "URL Depth": "Number of sub-pages in the URL path",
  "Redirection": "URL has '//' in path indicating redirection",
  "HTTPS in Domain": "Domain part contains 'https' token (deceptive)",
  "Tiny URL": "URL uses a URL shortening service",
  "Prefix/Suffix": "Domain contains '-' separator (suspicious)",
  "Domain Exists": "Domain does not resolve via DNS",
  "DNS Age": "Domain age (placeholder)",
  "DNS End": "Domain end period (placeholder)",
  "Web Traffic": "Domain popularity/traffic rank",
  "iFrame": "Page uses hidden iframes",
  "Mouse Over": "Page uses onMouseOver to hide real link",
  "Forwarding": "Page redirects more than 2 times",
}

function FeatureRow({ name, value }) {
  const suspicious = value === 1
  return (
    <div className={`feature-row ${suspicious ? 'f-suspicious' : 'f-safe'}`}>
      <span className="feature-icon">{suspicious ? '⚠' : '✓'}</span>
      <div className="feature-info">
        <div className="feature-name">{name}</div>
        <div className="feature-desc">{featureDescriptions[name] || ''}</div>
      </div>
      <span className={`badge ${suspicious ? 'badge-red' : 'badge-green'}`}>
        {name === 'URL Depth' ? `Depth: ${value}` : suspicious ? 'Suspicious' : 'Safe'}
      </span>
    </div>
  )
}

export default function App() {
  const [url, setUrl] = useState('')
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  async function checkUrl(e) {
    e.preventDefault()
    if (!url.trim()) return
    setLoading(true)
    setResult(null)
    setError('')
    try {
      const res = await fetch('http://localhost:8080/predict', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: url.trim() })
      })
      const data = await res.json()
      if (data.error) setError(data.error)
      else setResult(data)
    } catch {
      setError('Cannot connect to backend. Run: python api.py')
    } finally {
      setLoading(false)
    }
  }

  const suspiciousCount = result?.features?.filter(f => f.value === 1).length ?? 0
  const total = result?.features?.length ?? 1
  const riskPct = Math.round((suspiciousCount / total) * 100)

  // Verdict based on suspicious feature count
  function getVerdict(count) {
    if (count >= 5) return { label: 'URL is Not Safe', emoji: '🚨', level: 'danger' }
    if (count >= 3) return { label: 'URL is Suspicious', emoji: '⚠️', level: 'warning' }
    return { label: 'URL Appears Safe', emoji: '✅', level: 'ok' }
  }
  const verdict = result ? getVerdict(suspiciousCount) : null

  return (
    <div className="app">
      <header className="header">
        <div className="logo">🛡️</div>
        <h1>Phishing URL Detector</h1>
        <p>Analyze any URL for phishing indicators using an MLP classifier</p>
      </header>

      <main className="main">
        <form className="search-form" onSubmit={checkUrl}>
          <input
            className="url-input"
            type="text"
            placeholder="Enter a URL — e.g. https://example.com"
            value={url}
            onChange={e => setUrl(e.target.value)}
            disabled={loading}
          />
          <button className="analyze-btn" type="submit" disabled={loading || !url.trim()}>
            {loading ? <span className="spinner" /> : 'Analyze'}
          </button>
        </form>

        {error && <div className="error-box">⚠️ {error}</div>}

        {result && (
          <div className="results">
            {/* Verdict banner */}
            <div className={`verdict verdict-${verdict.level}`}>
              <span className="verdict-emoji">{verdict.emoji}</span>
              <div>
                <h2>{verdict.label}</h2>
                <code className="verdict-url">{result.url}</code>
                <p className="verdict-hint">
                  {suspiciousCount >= 5
                    ? `${suspiciousCount} suspicious features detected — high risk`
                    : suspiciousCount >= 3
                    ? `${suspiciousCount} suspicious features detected — proceed with caution`
                    : `Only ${suspiciousCount} suspicious feature${suspiciousCount !== 1 ? 's' : ''} detected`}
                </p>
                {!result.reachable && (
                  <p className="unreachable-note">⚠ Domain unreachable — HTML features defaulted to suspicious</p>
                )}
              </div>
            </div>

            {/* Stats */}
            <div className="stats">
              <div className="stat">
                <div className="stat-num">{total}</div>
                <div className="stat-lbl">Features</div>
              </div>
              <div className="stat stat-warn">
                <div className="stat-num">{suspiciousCount}</div>
                <div className="stat-lbl">Suspicious</div>
              </div>
              <div className="stat stat-ok">
                <div className="stat-num">{total - suspiciousCount}</div>
                <div className="stat-lbl">Safe</div>
              </div>
              <div className="stat">
                <div className="stat-num">{riskPct}%</div>
                <div className="stat-lbl">Risk Score</div>
              </div>
            </div>

            {/* Risk bar */}
            <div className="risk-bar-wrap">
              <div className="risk-bar-track">
                <div
                  className="risk-bar-fill"
                  style={{
                    width: `${riskPct}%`,
                    background: verdict.level === 'danger'
                      ? 'linear-gradient(90deg,#f97316,#ef4444)'
                      : verdict.level === 'warning'
                      ? 'linear-gradient(90deg,#fbbf24,#f97316)'
                      : 'linear-gradient(90deg,#4ade80,#22c55e)'
                  }}
                />
              </div>
              <div className="risk-bar-labels">
                <span>0% Safe</span><span>100% Phishing</span>
              </div>
            </div>

            {/* Feature breakdown */}
            <div className="features-section">
              <h3>Feature Breakdown</h3>
              <div className="features-list">
                {result.features.map(f => (
                  <FeatureRow key={f.name} name={f.name} value={f.value} />
                ))}
              </div>
            </div>
          </div>
        )}
      </main>

      <footer className="footer">
        Phishing Detector · MLP Classifier · React + Flask
      </footer>
    </div>
  )
}
