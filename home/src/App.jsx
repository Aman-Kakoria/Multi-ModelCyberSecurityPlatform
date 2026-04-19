import './App.css'

const projects = [
  {
    id: 1,
    title: 'Phishing Website Detection',
    description:
      'Detect malicious phishing URLs using machine learning. Paste any URL and get an instant prediction with confidence score.',
    url: 'http://localhost:5173',
    icon: '🌐',
    color: '#e74c3c',
    tags: ['URL Analysis', 'ML Model', 'XGBoost'],
  },
  {
    id: 2,
    title: 'Email Phishing Detection',
    description:
      'Analyze email content and headers to identify phishing attempts. Paste raw email text for deep analysis with ML-powered detection.',
    url: 'http://localhost:5174',
    icon: '📧',
    color: '#e67e22',
    tags: ['Email Analysis', 'NLP', 'Flask API'],
  },
  {
    id: 3,
    title: 'Network Intrusion Detection',
    description:
      'Detect network intrusions using deep learning on network traffic features. Supports demo, batch, and manual input modes.',
    url: 'http://localhost:5175',
    icon: '🛡️',
    color: '#2980b9',
    tags: ['NIDS', 'Deep Learning', 'UNSW-NB15'],
  },
  {
    id: 4,
    title: 'Malware Detection',
    description:
      'Analyze PE files to detect malware using machine learning on static features. Upload executables for instant threat classification.',
    url: 'http://localhost:5176',
    icon: '🦠',
    color: '#8e44ad',
    tags: ['PE Analysis', 'Static Analysis', 'ML Model'],
  },
]

function ProjectCard({ project }) {
  return (
    <div className="card" style={{ '--accent': project.color }}>
      <div className="card-icon">{project.icon}</div>
      <h2 className="card-title">{project.title}</h2>
      <p className="card-desc">{project.description}</p>
      <div className="card-tags">
        {project.tags.map((tag) => (
          <span key={tag} className="tag">
            {tag}
          </span>
        ))}
      </div>
      <a
        href={project.url}
        target="_blank"
        rel="noopener noreferrer"
        className="card-btn"
        style={{ background: project.color }}
      >
        Launch →
      </a>
    </div>
  )
}

export default function App() {
  return (
    <div className="app">
      <header className="hero">
        <div className="hero-badge">AI-Powered Security</div>
        <h1 className="hero-title">
          <span className="hero-shield">🔐</span> CyberSecurity Platform
        </h1>
        <p className="hero-sub">
          A unified suite of machine-learning tools to detect phishing, analyze
          emails, and identify network intrusions in real time.
        </p>
        <div className="hero-stats">
          <div className="stat">
            <span className="stat-num">4</span>
            <span className="stat-label">Detection Modules</span>
          </div>
          <div className="stat-divider" />
          <div className="stat">
            <span className="stat-num">ML</span>
            <span className="stat-label">Powered Analysis</span>
          </div>
          <div className="stat-divider" />
          <div className="stat">
            <span className="stat-num">Real-time</span>
            <span className="stat-label">Threat Detection</span>
          </div>
        </div>
      </header>

      <main className="main">
        <h2 className="section-title">Choose a Module</h2>
        <div className="grid">
          {projects.map((p) => (
            <ProjectCard key={p.id} project={p} />
          ))}
        </div>
      </main>

      <footer className="footer">
        <p>CyberSecurity Platform &mdash; All modules run locally on your machine.</p>
        <div className="port-info">
          <span>Home :3000</span>
          <span>Phishing Web :5173 / API :8080</span>
          <span>Email Phishing :5174 / API :5000</span>
          <span>NIDS :5175 / API :8001</span>
          <span>Malware :5176 / API :8000</span>
        </div>
      </footer>
    </div>
  )
}
