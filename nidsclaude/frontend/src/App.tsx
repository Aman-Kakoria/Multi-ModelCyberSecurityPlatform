import { useEffect, useState, useRef, useCallback } from "react";
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, LineChart, Line,
} from "recharts";
import {
  Shield, Play, Square, Upload, Search, Bug,
  RefreshCw, AlertTriangle, CheckCircle, Info,
} from "lucide-react";
import {
  getOptions, demoFlow, predictManual, batchPredict, malwareAnalyze,
  type Options, type PredictResult, type DemoResult, type MalwareResult,
} from "./api";

// ─── constants ───────────────────────────────────────────────────────────────
const CLASS_COLORS: Record<string, string> = {
  Normal:         "#22c55e",
  Generic:        "#ef4444",
  Exploits:       "#f97316",
  Reconnaissance: "#eab308",
};
const ICONS: Record<string, string> = {
  Normal: "✅", Generic: "🔴", Exploits: "🟠", Reconnaissance: "🟡",
};

type Mode = "demo" | "batch" | "manual" | "malware";
interface FeedRow { id: number; cls: string; conf: string; status: string; }

function classBadge(cls: string) {
  const map: Record<string, string> = {
    Normal: "badge-green", Generic: "badge-red",
    Exploits: "badge-orange", Reconnaissance: "badge-yellow",
  };
  return <span className={`badge ${map[cls] ?? "badge-green"}`}>{cls}</span>;
}

function ProbBars({ probs }: { probs: Record<string, number> }) {
  const sorted = Object.entries(probs).sort((a, b) => b[1] - a[1]);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
      {sorted.map(([cls, p]) => (
        <div key={cls} className="prob-bar-wrap">
          <div className="prob-bar-label">
            <span>{cls}</span>
            <span style={{ color: "var(--muted)" }}>{(p * 100).toFixed(1)}%</span>
          </div>
          <div className="prob-bar-bg">
            <div className="prob-bar-fill" style={{ width: `${p * 100}%`, background: CLASS_COLORS[cls] ?? "#64748b" }} />
          </div>
        </div>
      ))}
    </div>
  );
}

// ═══════════════ DEMO MODE ════════════════════════════════════════════════════
function DemoMode({ opts, onFlow }: { opts: Options; onFlow: (r: DemoResult) => void }) {
  const [running, setRunning] = useState(false);
  const [attackProb, setAttackProb] = useState(0.4);
  const [speed, setSpeed] = useState(5);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const tick = useCallback(async () => {
    try { const r = await demoFlow(attackProb); onFlow(r); } catch { /**/ }
    timerRef.current = setTimeout(tick, 1000 / speed);
  }, [attackProb, speed, onFlow]);

  useEffect(() => {
    if (running) { timerRef.current = setTimeout(tick, 1000 / speed); }
    else { if (timerRef.current) clearTimeout(timerRef.current); }
    return () => { if (timerRef.current) clearTimeout(timerRef.current); };
  }, [running, tick, speed]);

  return (
    <div className="card" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div style={{ fontWeight: 600, fontSize: 15 }}>Demo Mode Controls</div>
      <div className="grid-2">
        <div>
          <div className="label">Attack Probability</div>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <input type="range" min={0} max={1} step={0.05} value={attackProb} onChange={e => setAttackProb(Number(e.target.value))} style={{ flex: 1 }} />
            <span style={{ width: 36, color: "var(--muted)" }}>{(attackProb * 100).toFixed(0)}%</span>
          </div>
        </div>
        <div>
          <div className="label">Flows per Second</div>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <input type="range" min={1} max={20} step={1} value={speed} onChange={e => setSpeed(Number(e.target.value))} style={{ flex: 1 }} />
            <span style={{ width: 24, color: "var(--muted)" }}>{speed}</span>
          </div>
        </div>
      </div>
      <div style={{ display: "flex", gap: 10 }}>
        <button className="btn btn-success" onClick={() => setRunning(true)} disabled={running}><Play size={14} /> Start</button>
        <button className="btn btn-danger" onClick={() => setRunning(false)} disabled={!running}><Square size={14} /> Stop</button>
        {running && <span style={{ color: "var(--green)", display: "flex", alignItems: "center", gap: 6 }}><span className="spinner" /> Live</span>}
      </div>
    </div>
  );
}

// ═══════════════ MANUAL INPUT ═════════════════════════════════════════════════
function ManualMode({ opts }: { opts: Options }) {
  const [proto, setProto] = useState("tcp");
  const [service, setService] = useState("-");
  const [state, setState] = useState("fin");
  const [nums, setNums] = useState<number[]>(() => opts.demo_templates["Normal"].slice(3));
  const [result, setResult] = useState<PredictResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [showRef, setShowRef] = useState(false);

  function loadTemplate(cls: string) {
    const t = opts.demo_templates[cls];
    setProto(opts.proto_options[t[0]] ?? "tcp");
    setService(opts.service_options[t[1]] ?? "-");
    setState(opts.state_options[t[2]] ?? "fin");
    setNums(t.slice(3));
    setResult(null);
  }

  async function predict() {
    setLoading(true);
    try { const r = await predictManual(proto, service, state, nums); setResult(r); }
    finally { setLoading(false); }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="card">
        <div style={{ fontWeight: 600, marginBottom: 12 }}>Load a Scenario Instantly</div>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          {Object.keys(opts.demo_templates).map(cls => (
            <button key={cls} className="btn btn-ghost" onClick={() => loadTemplate(cls)}>{ICONS[cls]} {cls}</button>
          ))}
        </div>
      </div>

      <div className="card">
        <button className="btn btn-ghost" style={{ width: "100%", justifyContent: "space-between" }} onClick={() => setShowRef(v => !v)}>
          <span>📋 Reference Guide (typical values per class)</span><span>{showRef ? "▲" : "▼"}</span>
        </button>
        {showRef && (
          <div style={{ marginTop: 12, overflowX: "auto" }}>
            <table className="feed-table">
              <thead><tr><th>Feature</th><th>✅ Normal</th><th>🔴 Generic</th><th>🟠 Exploits</th><th>🟡 Recon</th></tr></thead>
              <tbody>
                {[["Protocol","tcp","tcp","tcp","tcp"],["Service","http","- (none)","- (none)","- (none)"],
                  ["State","FIN","INT","FIN","REQ"],["Duration (s)","0.039","~0.000","~0.487","~0.187"],
                  ["Src Packets","12","2","10","10"],["Dst Packets","10","0","8","0"],
                  ["Rate (pkt/s)","1382","125000","58","79"],["Src TTL ←KEY","31","254","254","254"],
                  ["Dst TTL ←KEY","29","0","252","0"]].map(row => (
                  <tr key={row[0]}>{row.map((c, i) => <td key={i} style={i===0?{fontWeight:600}:{}}>{c}</td>)}</tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card">
        <div style={{ fontWeight: 600, marginBottom: 12 }}>Feature Values</div>
        <div className="grid-3" style={{ marginBottom: 16 }}>
          <div>
            <div className="label">Protocol (proto)</div>
            <select className="input" value={proto} onChange={e => setProto(e.target.value)}>
              {opts.proto_options.map(o => <option key={o}>{o}</option>)}
            </select>
          </div>
          <div>
            <div className="label">Service</div>
            <select className="input" value={service} onChange={e => setService(e.target.value)}>
              {opts.service_options.map(o => <option key={o}>{o}</option>)}
            </select>
          </div>
          <div>
            <div className="label">Connection State</div>
            <select className="input" value={state} onChange={e => setState(e.target.value)}>
              {opts.state_options.map(o => <option key={o}>{o}</option>)}
            </select>
          </div>
        </div>
        <div className="grid-3">
          {opts.num_meta.map((m, i) => (
            <div key={i}>
              <div className="label" title={m.help}>{m.label}</div>
              <input type="number" className="input" value={nums[i] ?? 0} step={m.step}
                onChange={e => { const n = [...nums]; n[i] = parseFloat(e.target.value) || 0; setNums(n); }} />
            </div>
          ))}
        </div>
        <div style={{ marginTop: 16 }}>
          <button className="btn btn-primary" onClick={predict} disabled={loading}>
            {loading ? <span className="spinner" /> : <Search size={14} />} Predict Now
          </button>
        </div>
      </div>

      {result && (
        <div className="card">
          <div style={{ marginBottom: 12 }}>
            {result.predicted_class === "Normal" ? (
              <div className="alert-banner alert-normal"><CheckCircle size={18} /> NORMAL TRAFFIC — Confidence: {(result.confidence * 100).toFixed(2)}%</div>
            ) : (
              <div className="alert-banner alert-attack"><AlertTriangle size={18} /> ATTACK DETECTED: {result.predicted_class} — {(result.confidence * 100).toFixed(2)}%</div>
            )}
          </div>
          <div style={{ fontWeight: 600, marginBottom: 8 }}>Class Probabilities</div>
          <ProbBars probs={result.probabilities} />
        </div>
      )}
    </div>
  );
}

// ═══════════════ BATCH MODE ═══════════════════════════════════════════════════
function BatchMode() {
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<Awaited<ReturnType<typeof batchPredict>> | null>(null);
  const [error, setError] = useState("");

  async function handleFile(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0]; if (!f) return;
    setLoading(true); setError(""); setResult(null);
    try { setResult(await batchPredict(f)); }
    catch (err: unknown) { setError(String((err as {response?:{data?:{detail?:string}}})?.response?.data?.detail ?? "Upload failed")); }
    finally { setLoading(false); }
  }

  function downloadCsv() {
    if (!result) return;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([result.csv], { type: "text/csv" }));
    a.download = "nids_results.csv"; a.click();
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="card">
        <div style={{ fontWeight: 600, marginBottom: 8 }}>Upload CSV for Batch Prediction</div>
        <div style={{ color: "var(--muted)", fontSize: 12, marginBottom: 12 }}>
          Required columns: proto · service · state · dur · spkts · dpkts · sbytes · dbytes · rate · sttl · dttl · sload · dload · smean · dmean · sinpkt · dinpkt · ct_state_ttl · ct_srv_src · ct_srv_dst
        </div>
        <label className="btn btn-ghost" style={{ display: "inline-flex" }}>
          <Upload size={14} /> {loading ? <><span className="spinner" /> Analyzing…</> : "Choose CSV file"}
          <input type="file" accept=".csv" style={{ display: "none" }} onChange={handleFile} />
        </label>
        {error && <div style={{ color: "var(--red)", marginTop: 8 }}>{error}</div>}
      </div>

      {result && (
        <>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3,1fr)", gap: 12 }}>
            {[["Total Flows", result.total.toLocaleString(), "var(--text)"],
              ["Attacks Found", result.attacks.toLocaleString(), "var(--red)"],
              ["Attack Rate", result.total > 0 ? ((result.attacks/result.total)*100).toFixed(1)+"%" : "0%", "var(--text)"]
            ].map(([l,v,c]) => (
              <div key={String(l)} className="kpi-card">
                <div className="kpi-value" style={{ color: String(c) }}>{v}</div>
                <div className="kpi-label">{l}</div>
              </div>
            ))}
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
            <div className="card">
              <div style={{ fontWeight: 600, marginBottom: 10 }}>Prediction Distribution</div>
              <ResponsiveContainer width="100%" height={200}>
                <BarChart data={Object.entries(result.counts).map(([k,v]) => ({name:k,count:v}))}>
                  <XAxis dataKey="name" tick={{fill:"#94a3b8",fontSize:11}} />
                  <YAxis tick={{fill:"#94a3b8",fontSize:11}} />
                  <Tooltip contentStyle={{background:"#1e293b",border:"1px solid #334155",borderRadius:8}} />
                  <Bar dataKey="count" radius={[4,4,0,0]}>
                    {Object.keys(result.counts).map(k => <Cell key={k} fill={CLASS_COLORS[k]??"#64748b"} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
            <div className="card">
              <div style={{ fontWeight: 600, marginBottom: 10 }}>Traffic Mix</div>
              <ResponsiveContainer width="100%" height={200}>
                <PieChart>
                  <Pie data={Object.entries(result.counts).filter(([,v])=>v>0).map(([k,v])=>({name:k,value:v}))}
                    cx="50%" cy="50%" outerRadius={80} dataKey="value"
                    label={({name,percent})=>`${name} ${(percent*100).toFixed(0)}%`} labelLine={false}>
                    {Object.keys(result.counts).map(k => <Cell key={k} fill={CLASS_COLORS[k]??"#64748b"} />)}
                  </Pie>
                  <Tooltip contentStyle={{background:"#1e293b",border:"1px solid #334155",borderRadius:8}} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>
          <div className="card">
            <div style={{ display:"flex",justifyContent:"space-between",alignItems:"center",marginBottom:12 }}>
              <div style={{ fontWeight:600 }}>Sample Predictions (first 100)</div>
              <button className="btn btn-ghost" onClick={downloadCsv}>⬇ Download Full Results CSV</button>
            </div>
            <div style={{ overflowX:"auto" }}>
              <table className="feed-table">
                <thead><tr><th>Predicted Class</th><th>Confidence</th></tr></thead>
                <tbody>
                  {result.sample.slice(0,100).map((row,i) => (
                    <tr key={i}>
                      <td>{classBadge(String(row.predicted_class))}</td>
                      <td>{(Number(row.confidence)*100).toFixed(1)}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

// ═══════════════ MALWARE ANALYSIS ════════════════════════════════════════════
function MalwareMode() {
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<MalwareResult | null>(null);
  const [error, setError] = useState("");
  const [tab, setTab] = useState(0);
  const [pdfLoading, setPdfLoading] = useState(false);
  const fileRef = useRef<File | null>(null);

  async function handleFile(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0]; if (!f) return;
    fileRef.current = f;
    setLoading(true); setError(""); setResult(null);
    try { setResult(await malwareAnalyze(f, "")); }
    catch (err: unknown) { setError(String((err as {response?:{data?:{detail?:string}}})?.response?.data?.detail ?? "Analysis failed")); }
    finally { setLoading(false); }
  }

  async function downloadPdf() {
    if (!fileRef.current) return;
    setPdfLoading(true);
    try {
      const form = new FormData();
      form.append("file", fileRef.current);
      const r = await fetch("http://localhost:8001/api/malware/pdf", { method: "POST", body: form });
      const blob = await r.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `malware_report_${fileRef.current.name}.pdf`;
      a.click();
    } finally { setPdfLoading(false); }
  }

  const riskColors: Record<string, string> = {
    "HIGH RISK":"#ef4444","MEDIUM RISK":"#f97316","LOW RISK":"#eab308","CLEAN / UNKNOWN":"#22c55e",
  };
  const tabItems = result ? [
    result.strings.urls,
    result.strings.ips,
    result.strings.registry,
    result.strings.functions,
    result.strings.sample,
  ] : [];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="card">
        <div style={{ fontWeight: 600, marginBottom: 8 }}>🦠 Malware Analysis Framework</div>
        <div style={{ color: "var(--muted)", fontSize: 12, marginBottom: 12 }}>
          Upload any file to compute hashes, extract strings, scan via VirusTotal, and generate a PDF report.
        </div>
        <label className="btn btn-primary" style={{ display: "inline-flex" }}>
          <Bug size={14} /> {loading ? <><span className="spinner" /> Analyzing…</> : "Upload & Analyze File"}
          <input type="file" style={{ display: "none" }} onChange={handleFile} />
        </label>
        {error && <div style={{ color: "var(--red)", marginTop: 8 }}>{error}</div>}
      </div>

      {result && (
        <>
          <div className="risk-banner" style={{
            background: (riskColors[result.risk.verdict] ?? "#64748b") + "22",
            border: `2px solid ${riskColors[result.risk.verdict] ?? "#64748b"}`,
            color: riskColors[result.risk.verdict] ?? "#64748b",
          }}>
            {result.risk.verdict} — Score: {result.risk.score}/100
          </div>
          {result.risk.reasons.length > 0 && (
            <div className="card">{result.risk.reasons.map((r,i) => <div key={i} style={{color:"var(--muted)",fontSize:13}}>• {r}</div>)}</div>
          )}

          <div className="card">
            <div style={{ fontWeight: 600, marginBottom: 10 }}>🔐 Cryptographic Hashes</div>
            <div className="grid-3">
              {(["MD5","SHA1","SHA256"] as const).map(k => (
                <div key={k}>
                  <div className="label">{k}</div>
                  <div className="mono" style={{wordBreak:"break-all",background:"var(--bg)",padding:"6px 10px",borderRadius:6,fontSize:11}}>
                    {(result.hashes as Record<string,string|number>)[k]}
                  </div>
                </div>
              ))}
            </div>
            <div style={{color:"var(--muted)",fontSize:12,marginTop:8}}>
              Size: {result.hashes.Size.toLocaleString()} bytes ({(result.hashes.Size/1024).toFixed(1)} KB)
            </div>
          </div>

          {result.vt_report && (
            <div className="card">
              <div style={{ fontWeight: 600, marginBottom: 10 }}>🌐 VirusTotal Results</div>
              {result.vt_report.stats ? (
                <>
                  <div style={{ display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:12,marginBottom:12 }}>
                    {Object.entries(result.vt_report.stats).slice(0,4).map(([k,v]) => (
                      <div key={k} className="kpi-card"><div className="kpi-value" style={{fontSize:20}}>{v}</div><div className="kpi-label">{k}</div></div>
                    ))}
                  </div>
                  {result.vt_report.results && (
                    <div style={{overflowX:"auto"}}>
                      <table className="feed-table">
                        <thead><tr><th>Engine</th><th>Detection</th></tr></thead>
                        <tbody>
                          {Object.entries(result.vt_report.results)
                            .filter(([,info]) => ["malicious","suspicious"].includes(info.category))
                            .slice(0,20)
                            .map(([eng,info]) => <tr key={eng}><td>{eng}</td><td style={{color:"var(--red)"}}>{info.result}</td></tr>)}
                        </tbody>
                      </table>
                    </div>
                  )}
                </>
              ) : result.vt_report.error ? (
                <div style={{color:"var(--red)"}}>Error: {result.vt_report.error}</div>
              ) : null}
            </div>
          )}

          <div className="card">
            <div style={{ fontWeight: 600, marginBottom: 10 }}>🔍 Extracted Strings</div>
            <div style={{ display:"flex",gap:20,marginBottom:12 }}>
              {[["Total",result.strings.total],["URLs",result.strings.urls.length],
                ["IPs",result.strings.ips.length],["Registry",result.strings.registry.length],
                ["Susp. APIs",result.strings.functions.length]].map(([k,v]) => (
                <div key={String(k)}><div className="kpi-value" style={{fontSize:20}}>{v}</div><div className="kpi-label">{k}</div></div>
              ))}
            </div>
            <div className="tab-bar">
              {["🌐 URLs","📡 IPs","🗝 Registry","⚙ API Calls","📄 All Strings"].map((t,i) => (
                <button key={i} className={`tab-btn ${tab===i?"active":""}`} onClick={() => setTab(i)}>{t}</button>
              ))}
            </div>
            <div style={{ maxHeight: 300, overflowY: "auto" }}>
              {tabItems[tab]?.map((s,i) => (
                <div key={i} className="mono" style={{padding:"3px 0",borderBottom:"1px solid #33415533",fontSize:12}}>{s}</div>
              ))}
              {(tabItems[tab]?.length ?? 0) === 0 && <div style={{color:"var(--muted)",padding:8}}>None found.</div>}
            </div>
          </div>

          <div>
            <button className="btn btn-primary" onClick={downloadPdf} disabled={pdfLoading}>
              {pdfLoading ? <span className="spinner" /> : "⬇"} Download PDF Report
            </button>
          </div>
        </>
      )}
    </div>
  );
}

// ═══════════════ ROOT APP ═════════════════════════════════════════════════════
export default function App() {
  const [opts, setOpts] = useState<Options | null>(null);
  const [mode, setMode] = useState<Mode>("demo");
  const [total, setTotal] = useState(0);
  const [attacks, setAttacks] = useState(0);
  const [classCounts, setClassCounts] = useState<Record<string, number>>({});
  const [confHistory, setConfHistory] = useState<number[]>([]);
  const [feed, setFeed] = useState<FeedRow[]>([]);
  const [alert, setAlert] = useState<{ type: "attack"|"normal"|"idle"; msg: string }>(
    { type: "idle", msg: "Press ▶ Start in Demo Mode to begin live detection." }
  );
  const totalRef = useRef(0);

  useEffect(() => {
    getOptions().then(o => {
      setOpts(o);
      setClassCounts(Object.fromEntries(o.classes.map(c => [c, 0])));
    });
  }, []);

  const handleFlow = useCallback((r: DemoResult) => {
    totalRef.current += 1;
    const id = totalRef.current;
    setTotal(id);
    if (r.predicted_class !== "Normal") setAttacks(a => a + 1);
    setClassCounts(cc => ({ ...cc, [r.predicted_class]: (cc[r.predicted_class] ?? 0) + 1 }));
    setConfHistory(h => [...h.slice(-99), r.confidence]);
    setFeed(f => [{ id, cls: r.predicted_class, conf: (r.confidence * 100).toFixed(1) + "%", status: r.predicted_class !== "Normal" ? "🚨 ATTACK" : "✅ OK" }, ...f.slice(0, 19)]);
    setAlert(r.predicted_class !== "Normal"
      ? { type: "attack", msg: `ATTACK DETECTED: ${r.predicted_class} — Confidence: ${(r.confidence * 100).toFixed(2)}%` }
      : { type: "normal", msg: `Normal traffic — Confidence: ${(r.confidence * 100).toFixed(2)}%` });
  }, []);

  function resetStats() {
    totalRef.current = 0;
    setTotal(0); setAttacks(0);
    setClassCounts(Object.fromEntries((opts?.classes ?? []).map(c => [c, 0])));
    setConfHistory([]); setFeed([]);
    setAlert({ type: "idle", msg: "Stats reset." });
  }

  if (!opts) {
    return (
      <div style={{ display:"flex",alignItems:"center",justifyContent:"center",height:"100vh",gap:12 }}>
        <span className="spinner" style={{ width:32,height:32,borderWidth:3 }} />
        <span style={{ color:"var(--muted)" }}>Connecting to backend…</span>
      </div>
    );
  }

  const barData = Object.entries(classCounts).map(([k, v]) => ({ name: k, count: v }));
  const pieData = Object.entries(classCounts).filter(([, v]) => v > 0).map(([k, v]) => ({ name: k, value: v }));
  const confData = confHistory.map((v, i) => ({ i, v }));
  const attackRate = total > 0 ? ((attacks / total) * 100).toFixed(1) + "%" : "0%";

  const nav = [
    { id: "demo" as Mode,    label: "Demo Mode",       icon: <Play size={15} /> },
    { id: "batch" as Mode,   label: "Batch Mode",       icon: <Upload size={15} /> },
    { id: "manual" as Mode,  label: "Manual Input",     icon: <Search size={15} /> },
    { id: "malware" as Mode, label: "Malware Analysis", icon: <Bug size={15} /> },
  ];

  return (
    <div className="layout">
      <aside className="sidebar">
        <div style={{ display:"flex",alignItems:"center",gap:10,padding:"4px 0 12px" }}>
          <Shield size={28} color="#3b82f6" />
          <div>
            <div style={{ fontWeight:700,fontSize:14 }}>NIDS Dashboard</div>
            <div style={{ color:"var(--muted)",fontSize:11 }}>Control Panel</div>
          </div>
        </div>
        <hr style={{ border:"none",borderTop:"1px solid var(--border)",margin:"0 0 8px" }} />
        {nav.map(n => (
          <button key={n.id} className={`nav-item ${mode === n.id ? "active" : ""}`} onClick={() => setMode(n.id)}>
            {n.icon} {n.label}
          </button>
        ))}
        <hr style={{ border:"none",borderTop:"1px solid var(--border)",margin:"8px 0" }} />
        <button className="nav-item" onClick={resetStats}><RefreshCw size={15} /> Reset Stats</button>
        <div style={{ marginTop:"auto",paddingTop:16,display:"flex",flexDirection:"column",gap:4 }}>
          <div style={{ color:"var(--muted)",fontSize:11 }}>Dataset: UNSW-NB15</div>
          <div style={{ color:"var(--muted)",fontSize:11 }}>Classes: Normal · Generic · Exploits · Reconnaissance</div>
          <div style={{ color:"var(--muted)",fontSize:11 }}>Accuracy: 93.40%</div>
          <div style={{ color:"var(--muted)",fontSize:11 }}>Features: 20 (3 cat + 17 num)</div>
        </div>
      </aside>

      <main className="main">
        <div style={{ textAlign:"center",paddingBottom:8 }}>
          <h1 style={{ fontSize:24,fontWeight:700,display:"flex",alignItems:"center",justifyContent:"center",gap:10 }}>
            <Shield size={28} color="#3b82f6" /> Network Intrusion Detection System
          </h1>
          <div style={{ color:"var(--muted)",fontSize:13,marginTop:4 }}>
            Keras Deep Learning · UNSW-NB15 Dataset · 4 Traffic Classes
          </div>
        </div>

        {mode === "demo" && (
          <div className={`alert-banner alert-${alert.type}`}>
            {alert.type === "attack" ? <AlertTriangle size={18} /> : alert.type === "normal" ? <CheckCircle size={18} /> : <Info size={18} />}
            {alert.msg}
          </div>
        )}

        <div className="kpi-grid">
          {[
            ["Total Flows",    total.toLocaleString(),          "var(--text)"],
            ["Attacks",        attacks.toLocaleString(),         "var(--red)"],
            ["Normal",         (total-attacks).toLocaleString(), "var(--green)"],
            ["Attack Rate",    attackRate,                       "var(--text)"],
            ["Model Accuracy", "93.40%",                         "var(--accent)"],
          ].map(([l,v,c]) => (
            <div key={String(l)} className="kpi-card">
              <div className="kpi-value" style={{ color: String(c) }}>{v}</div>
              <div className="kpi-label">{l}</div>
            </div>
          ))}
        </div>

        <div className="chart-grid">
          <div className="card">
            <div style={{ fontWeight:600,marginBottom:10 }}>Detections by Class</div>
            <ResponsiveContainer width="100%" height={180}>
              <BarChart data={barData} margin={{top:4,right:4,left:-20,bottom:0}}>
                <XAxis dataKey="name" tick={{fill:"#94a3b8",fontSize:10}} />
                <YAxis tick={{fill:"#94a3b8",fontSize:10}} />
                <Tooltip contentStyle={{background:"#1e293b",border:"1px solid #334155",borderRadius:8}} />
                <Bar dataKey="count" radius={[4,4,0,0]}>
                  {barData.map(d => <Cell key={d.name} fill={CLASS_COLORS[d.name]??"#64748b"} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="card">
            <div style={{ fontWeight:600,marginBottom:10 }}>Traffic Mix</div>
            <ResponsiveContainer width="100%" height={180}>
              <PieChart>
                {pieData.length > 0 && (
                  <Pie data={pieData} cx="50%" cy="50%" outerRadius={70} dataKey="value"
                    label={({name,percent})=>`${name} ${(percent*100).toFixed(0)}%`} labelLine={false}>
                    {pieData.map(d => <Cell key={d.name} fill={CLASS_COLORS[d.name]??"#64748b"} />)}
                  </Pie>
                )}
                <Tooltip contentStyle={{background:"#1e293b",border:"1px solid #334155",borderRadius:8}} />
              </PieChart>
            </ResponsiveContainer>
            {pieData.length === 0 && <div style={{textAlign:"center",color:"var(--muted)",fontSize:13,marginTop:-90}}>No data yet</div>}
          </div>
          <div className="card">
            <div style={{ fontWeight:600,marginBottom:10 }}>Confidence Over Time</div>
            <ResponsiveContainer width="100%" height={180}>
              <LineChart data={confData} margin={{top:4,right:8,left:-20,bottom:0}}>
                <XAxis dataKey="i" hide />
                <YAxis domain={[0,1]} tick={{fill:"#94a3b8",fontSize:10}} />
                <Tooltip formatter={(v: number) => (v*100).toFixed(1)+"%"} contentStyle={{background:"#1e293b",border:"1px solid #334155",borderRadius:8}} />
                <Line type="monotone" dataKey="v" stroke="#3b82f6" dot={false} strokeWidth={1.5} />
              </LineChart>
            </ResponsiveContainer>
            {confData.length === 0 && <div style={{textAlign:"center",color:"var(--muted)",fontSize:13,marginTop:-90}}>No data yet</div>}
          </div>
        </div>

        <div className="card">
          <div style={{ fontWeight:600,marginBottom:10 }}>Live Detection Feed (last 20 flows)</div>
          {feed.length > 0 ? (
            <table className="feed-table">
              <thead><tr><th>#</th><th>Predicted Class</th><th>Confidence</th><th>Status</th></tr></thead>
              <tbody>
                {feed.map(r => (
                  <tr key={r.id}>
                    <td style={{color:"var(--muted)"}}>{r.id}</td>
                    <td>{classBadge(r.cls)}</td>
                    <td>{r.conf}</td>
                    <td>{r.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <div style={{color:"var(--muted)",padding:"8px 0"}}>No flows processed yet.</div>}
        </div>

        {mode === "demo"    && <DemoMode opts={opts} onFlow={handleFlow} />}
        {mode === "manual"  && <ManualMode opts={opts} />}
        {mode === "batch"   && <BatchMode />}
        {mode === "malware" && <MalwareMode />}
      </main>
    </div>
  );
}
