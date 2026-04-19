import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch

# ── shared helpers ────────────────────────────────────────────────────────────
BG   = '#0d1117'
TEXT = '#e6edf3'
SUB  = '#8b949e'
EDGE = '#30363d'

def make_fig(w=14, h=6):
    fig, ax = plt.subplots(figsize=(w, h))
    fig.patch.set_facecolor(BG)
    ax.set_facecolor(BG)
    ax.axis('off')
    return fig, ax

def node(ax, cx, cy, w, h, color, title, sub='', radius=0.25):
    rect = FancyBboxPatch((cx - w/2, cy - h/2), w, h,
                          boxstyle=f"round,pad=0.05,rounding_size={radius}",
                          linewidth=1.8, edgecolor=color,
                          facecolor=color + '28', zorder=3)
    ax.add_patch(rect)
    ty = cy + (0.18 if sub else 0)
    ax.text(cx, ty, title, ha='center', va='center',
            fontsize=8.5, fontweight='bold', color=TEXT, zorder=4)
    if sub:
        ax.text(cx, cy - 0.22, sub, ha='center', va='center',
                fontsize=7, color=SUB, zorder=4)

def arrow(ax, x1, y1, x2, y2, label='', color=SUB):
    ax.annotate('', xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle='->', color=color, lw=1.5),
                zorder=2)
    if label:
        mx, my = (x1+x2)/2, (y1+y2)/2 + 0.18
        ax.text(mx, my, label, ha='center', va='bottom',
                fontsize=6.8, color=SUB, style='italic', zorder=4)

def save(fig, name):
    plt.tight_layout()
    fig.savefig(name, dpi=180, bbox_inches='tight',
                facecolor=fig.get_facecolor())
    print(f'Saved: {name}')
    plt.close(fig)


# ══════════════════════════════════════════════════════════════════════════════
# DIAGRAM 1 — Phishing Website Detection Data Flow
# ══════════════════════════════════════════════════════════════════════════════
fig, ax = make_fig(16, 5)
ax.set_xlim(0, 16); ax.set_ylim(0, 5)

C = '#388bfd'   # blue

ax.text(8, 4.65, 'Phishing Website Detection — Data Flow',
        ha='center', fontsize=12, fontweight='bold', color=TEXT)

steps = [
    (1.4,  2.5, 'User',          'Submits URL',        '#8b949e'),
    (3.6,  2.5, 'React Frontend',':5173',               C),
    (6.0,  2.5, 'Flask Backend', ':8080',               C),
    (8.6,  2.5, 'Feature\nExtraction', 'WHOIS / DNS',   C),
    (11.2, 2.5, 'XGBoost\nModel','30+ features',        C),
    (13.6, 2.5, 'JSON Response', 'Verdict + Score',     C),
]

for (cx, cy, t, s, c) in steps:
    node(ax, cx, cy, 2.0, 1.1, c, t, s)

labels = ['URL input', 'POST /api/predict', 'extract(url)',
          'predict(X)', 'phishing / legit']
xs = [cx for (cx,_,_,_,_) in steps]
for i in range(len(steps)-1):
    x1 = xs[i] + 1.0
    x2 = xs[i+1] - 1.0
    arrow(ax, x1, 2.5, x2, 2.5, labels[i], C)

# return arrow at bottom
ax.annotate('', xy=(3.6, 1.8), xytext=(13.6, 1.8),
            arrowprops=dict(arrowstyle='->', color='#3fb950', lw=1.4,
                            connectionstyle='arc3,rad=0.0'), zorder=2)
ax.text(8.6, 1.55, 'Response: verdict + confidence score',
        ha='center', fontsize=7, color='#3fb950', style='italic')

save(fig, 'dataflow_phishing.png')


# ══════════════════════════════════════════════════════════════════════════════
# DIAGRAM 2 — Email Phishing Detection Data Flow
# ══════════════════════════════════════════════════════════════════════════════
fig, ax = make_fig(18, 7)
ax.set_xlim(0, 18); ax.set_ylim(0, 7)

C = '#3fb950'

ax.text(9, 6.6, 'Email Phishing Detection — Data Flow',
        ha='center', fontsize=12, fontweight='bold', color=TEXT)

# main pipeline (top row)
main = [
    (1.3,  5.0, 'User',          'Upload .eml/.msg',   '#8b949e'),
    (3.8,  5.0, 'React Frontend',':5174',               C),
    (6.4,  5.0, 'Flask Backend', ':8000',               C),
    (9.0,  5.0, 'Email Parser',  'email_parser.py',     C),
    (11.6, 5.0, 'Security\nAnalyser', 'security_analyzer.py', C),
    (14.2, 5.0, 'Report\nGenerator', 'report_generator.py',  C),
    (16.7, 5.0, 'JSON Report',   'Threat verdict',      C),
]
for (cx,cy,t,s,c) in main:
    node(ax, cx, cy, 2.1, 1.0, c, t, s)
for i in range(len(main)-1):
    arrow(ax, main[i][0]+1.05, 5.0, main[i+1][0]-1.05, 5.0, '', C)

# sub-components branching down from Security Analyser
subs = [
    (8.2,  2.8, 'SPF / DKIM\n/ DMARC', 'Header auth',     C),
    (10.6, 2.8, 'Typosquatting\nDetect', 'Levenshtein',    C),
    (13.0, 2.8, 'URL Pattern\nScan',   'Regex + VT',       '#d2a679'),
    (15.4, 2.8, 'Attachment\nHasher',  'MD5/SHA256',       C),
]
for (cx,cy,t,s,c) in subs:
    node(ax, cx, cy, 1.9, 1.0, c, t, s)
    arrow(ax, 11.6, 4.5, cx, cy+0.5, '', SUB)

# optional external
node(ax, 9.5,  1.1, 2.2, 0.85, '#d2a679', 'VirusTotal API', 'Optional')
node(ax, 12.4, 1.1, 2.2, 0.85, '#a371f7', 'OpenRouter AI',  'Optional')
node(ax, 6.4,  1.1, 2.2, 0.85, C,         'SQLite Cache',   'VT results')

arrow(ax, 13.0, 2.3, 9.5,  1.55, 'query hash/url', '#d2a679')
arrow(ax, 6.4,  4.5, 6.4,  1.55, '',               C)
arrow(ax, 11.6, 4.5, 12.4, 1.55, 'AI verdict',     '#a371f7')

ax.text(9, 0.35, 'Optional integrations require API keys configured in environment variables',
        ha='center', fontsize=7, color=SUB, style='italic')

save(fig, 'dataflow_email.png')


# ══════════════════════════════════════════════════════════════════════════════
# DIAGRAM 3 — NIDS & Malware Analysis Data Flow
# ══════════════════════════════════════════════════════════════════════════════
fig, ax = make_fig(18, 7.5)
ax.set_xlim(0, 18); ax.set_ylim(0, 7.5)

C = '#f78166'

ax.text(9, 7.1, 'NIDS & Malware Analysis — Data Flow',
        ha='center', fontsize=12, fontweight='bold', color=TEXT)

# ── NIDS path (top) ───────────────────────────────────────────────────────────
ax.text(0.3, 6.3, 'Path A: Network Intrusion Detection',
        fontsize=8.5, color=C, fontweight='bold')

nids = [
    (1.5,  5.4, 'User',            'Traffic features',    '#8b949e'),
    (3.9,  5.4, 'React Frontend',  ':5175 (TypeScript)',  C),
    (6.5,  5.4, 'FastAPI Backend', ':8001',               C),
    (9.1,  5.4, 'Preprocessor',    'data_preprocessing',  C),
    (11.7, 5.4, 'TensorFlow\nModel','UNSW-NB15',          C),
    (14.5, 5.4, 'Classification',  'Normal/Exploit/Recon',C),
]
for (cx,cy,t,s,c) in nids:
    node(ax, cx, cy, 2.2, 1.0, c, t, s)
for i in range(len(nids)-1):
    arrow(ax, nids[i][0]+1.1, 5.4, nids[i+1][0]-1.1, 5.4, '', C)

# batch CSV path
node(ax, 9.1, 3.9, 2.2, 0.85, C, 'Batch CSV Upload', '/predict/batch')
arrow(ax, 6.5, 4.9, 9.1, 4.28, 'CSV file', C)
arrow(ax, 9.1, 4.28, 11.7, 4.9, '', C)

# ── Malware path (bottom) ─────────────────────────────────────────────────────
ax.text(0.3, 3.1, 'Path B: Malware Analysis',
        fontsize=8.5, color='#d2a679', fontweight='bold')

mal = [
    (1.5,  2.2, 'User',           'File upload',         '#8b949e'),
    (4.0,  2.2, 'FastAPI Backend',':8001',                '#d2a679'),
    (6.8,  2.2, 'Malware\nAnalyser','malware_analysis.py','#d2a679'),
    (9.5,  2.2, 'Hash\nExtractor', 'MD5/SHA1/SHA256',    '#d2a679'),
    (12.2, 2.2, 'String &\nPE Parser','imports + URLs',  '#d2a679'),
    (15.0, 2.2, 'PDF Report\nGen','analysis report',     '#d2a679'),
]
for (cx,cy,t,s,c) in mal:
    node(ax, cx, cy, 2.2, 1.0, c, t, s)
for i in range(len(mal)-1):
    arrow(ax, mal[i][0]+1.1, 2.2, mal[i+1][0]-1.1, 2.2, '', '#d2a679')

# VirusTotal for malware
node(ax, 9.5, 0.7, 2.4, 0.75, '#d2a679', 'VirusTotal API', 'File hash lookup (optional)')
arrow(ax, 9.5, 1.72, 9.5, 1.08, 'query hash', '#d2a679')

save(fig, 'dataflow_nids.png')
