import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

fig, ax = plt.subplots(1, 1, figsize=(18, 12))
ax.set_xlim(0, 18)
ax.set_ylim(0, 12)
ax.axis('off')
fig.patch.set_facecolor('#0d1117')
ax.set_facecolor('#0d1117')

# ── colour palette ──────────────────────────────────────────────
C_DASH   = '#1f6feb'   # home dashboard  – blue
C_FISH   = '#388bfd'   # phishing web    – lighter blue
C_EMAIL  = '#3fb950'   # email           – green
C_NIDS   = '#f78166'   # NIDS            – red/orange
C_FE     = '#8b949e'   # frontend boxes  – grey
C_BE     = '#58a6ff'   # backend boxes
C_ARROW  = '#8b949e'
C_TEXT   = '#e6edf3'
C_SUBTEXT= '#8b949e'
C_BORDER = '#30363d'

def box(ax, x, y, w, h, color, text, subtext='', radius=0.3, alpha=0.9):
    fancy = FancyBboxPatch((x, y), w, h,
                           boxstyle=f"round,pad=0.05,rounding_size={radius}",
                           linewidth=1.5, edgecolor=color,
                           facecolor=color + '22', zorder=3)
    ax.add_patch(fancy)
    ty = y + h / 2 + (0.18 if subtext else 0)
    ax.text(x + w/2, ty, text, ha='center', va='center',
            fontsize=9, fontweight='bold', color=C_TEXT, zorder=4)
    if subtext:
        ax.text(x + w/2, y + h/2 - 0.22, subtext, ha='center', va='center',
                fontsize=7.5, color=C_SUBTEXT, zorder=4)

def arrow(ax, x1, y1, x2, y2, color=C_ARROW, style='->'):
    ax.annotate('', xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle=style, color=color,
                                lw=1.4, connectionstyle='arc3,rad=0.0'),
                zorder=2)

def dbl_arrow(ax, x1, y1, x2, y2, color=C_ARROW):
    arrow(ax, x1, y1, x2, y2, color, '<->')

# ── title ────────────────────────────────────────────────────────
ax.text(9, 11.4, 'Multi-Model CyberSecurity Platform — System Architecture',
        ha='center', va='center', fontsize=13, fontweight='bold',
        color=C_TEXT)

# ════════════════════════════════════════════════════════════════
# USER  (far left)
# ════════════════════════════════════════════════════════════════
box(ax, 0.3, 5.2, 1.6, 1.2, '#8b949e', 'User', 'Browser')

# ════════════════════════════════════════════════════════════════
# HOME DASHBOARD  (centre-left)
# ════════════════════════════════════════════════════════════════
box(ax, 2.8, 4.9, 2.6, 1.8, C_DASH, 'Home Dashboard',
    'React + Vite  :3000')

# arrow: user → dashboard
dbl_arrow(ax, 1.9, 5.8, 2.8, 5.8, C_DASH)

# ════════════════════════════════════════════════════════════════
# MODULE COLUMNS   x positions: 6.5, 10.0, 13.5
# ════════════════════════════════════════════════════════════════
modules = [
    # (x,   color,   name,                  fe_port, be_port, be_tech,     dataset)
    (6.3,  C_FISH,  'Phishing Website',     ':5173', ':8080', 'Flask',     'PhishTank + XGBoost'),
    (9.8,  C_EMAIL, 'Email Phishing',       ':5174', ':8000', 'Flask',     'NLP + VirusTotal'),
    (13.3, C_NIDS,  'NIDS & Malware',       ':5175', ':8001', 'FastAPI',   'UNSW-NB15 + TensorFlow'),
]

for (mx, mc, mname, fe_p, be_p, be_tech, dataset) in modules:
    # module header label
    ax.text(mx + 1.7, 10.8, mname, ha='center', va='center',
            fontsize=9.5, fontweight='bold', color=mc)

    # frontend box
    box(ax, mx, 9.0, 3.4, 1.2, C_FE,
        f'Frontend  {fe_p}', 'React + Vite')

    # backend box
    box(ax, mx, 7.0, 3.4, 1.4, mc,
        f'Backend  {be_p}', be_tech + '  REST API')

    # ML / data box
    box(ax, mx, 5.2, 3.4, 1.2, mc,
        'ML Model / Engine', dataset, radius=0.2)

    # frontend ↔ backend
    dbl_arrow(ax, mx+1.7, 9.0, mx+1.7, 8.4, mc)
    # backend ↔ model
    dbl_arrow(ax, mx+1.7, 7.0, mx+1.7, 6.4, mc)

    # dashboard → frontend  (angled arrows from dashboard right edge)
    dbl_arrow(ax, 5.4, 5.8, mx + 0.2, 9.5, mc)

# ════════════════════════════════════════════════════════════════
# EXTERNAL SERVICES  (bottom band)
# ════════════════════════════════════════════════════════════════
box(ax, 7.5, 2.5, 3.0, 1.1, '#d2a679', 'VirusTotal API',  'Optional – Email & NIDS')
box(ax, 11.2, 2.5, 3.0, 1.1, '#a371f7', 'OpenRouter AI',   'Optional – Email verdict')

# NIDS backend → VirusTotal
arrow(ax, 15.0, 7.0, 9.0, 3.6,  '#d2a679')
# Email backend → VirusTotal
arrow(ax, 11.5, 7.0, 9.0, 3.3,  '#d2a679')
# Email backend → OpenRouter
arrow(ax, 11.5, 7.2, 12.7, 3.6, '#a371f7')

# ════════════════════════════════════════════════════════════════
# SQLITE CACHE  (bottom-left)
# ════════════════════════════════════════════════════════════════
box(ax, 4.2, 2.5, 2.8, 1.1, C_EMAIL, 'SQLite Cache',
    'VT result caching')
# Email backend → SQLite
arrow(ax, 11.5, 7.0, 5.6, 3.6, C_EMAIL)

# ════════════════════════════════════════════════════════════════
# LEGEND
# ════════════════════════════════════════════════════════════════
legend_items = [
    (C_DASH,  'Home Dashboard'),
    (C_FISH,  'Phishing Website Module'),
    (C_EMAIL, 'Email Phishing Module'),
    (C_NIDS,  'NIDS & Malware Module'),
    ('#d2a679','External API'),
    ('#a371f7','AI Service'),
]
lx, ly = 0.3, 4.5
ax.text(lx, ly, 'Legend', color=C_TEXT, fontsize=8, fontweight='bold')
for i, (lc, lt) in enumerate(legend_items):
    ry = ly - 0.45 * (i + 1)
    rect = FancyBboxPatch((lx, ry - 0.12), 0.35, 0.28,
                          boxstyle="round,pad=0.02",
                          facecolor=lc+'44', edgecolor=lc, lw=1.2)
    ax.add_patch(rect)
    ax.text(lx + 0.5, ry + 0.02, lt, color=C_SUBTEXT, fontsize=7.5, va='center')

# ════════════════════════════════════════════════════════════════
# SAVE
# ════════════════════════════════════════════════════════════════
plt.tight_layout()
plt.savefig('architecture.png', dpi=180, bbox_inches='tight',
            facecolor=fig.get_facecolor())
print("Saved: architecture.png")
