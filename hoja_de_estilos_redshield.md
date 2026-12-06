@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=JetBrains+Mono:wght@500;600&family=Plus+Jakarta+Sans:wght@600;700;800&display=swap');

html, body, [class*="css"], .stMarkdown, input, textarea, select {
  font-family: 'DM Sans', system-ui, sans-serif;
}

h1, h2, h3, h4, .hero-t, .k-v, .logo, .sec-h {
  font-family: 'Plus Jakarta Sans', system-ui, sans-serif;
}

.mono, .qcard-id {
  font-family: 'JetBrains Mono', ui-monospace, monospace;
  font-variant-numeric: tabular-nums;
}

/* Fondo oscuro único y continuo con haces de luz suaves */
.stApp {
  background-color: #080713;
  background-image:
    radial-gradient(ellipse 68% 44% at 80% -6%, rgba(196, 161, 255, 0.22) 0%, rgba(110, 231, 216, 0.06) 42%, transparent 74%),
    radial-gradient(ellipse 55% 38% at 20% 52%, rgba(138, 180, 255, 0.09) 0%, transparent 65%),
    radial-gradient(ellipse 55% 36% at 50% 104%, rgba(196, 161, 255, 0.16) 0%, transparent 68%);
  background-attachment: fixed;
  color: #f4f3ff;
  text-shadow: 0 2px 12px rgba(4, 3, 12, 0.92);
}

[data-testid="stHeader"] { background: transparent; }
#MainMenu, footer { visibility: hidden; }

.block-container {
  padding-top: 1.05rem;
  padding-bottom: 2.8rem;
  max-width: 1200px;
}

[data-testid="stSidebar"] {
  background: #0b0a18;
  border-right: 1px solid rgba(255, 255, 255, .09);
}

h1, h2, h3, h4, h5 {
  color: #fff;
  letter-spacing: -.015em;
}

/* Intro cinematográfica estilo video al iniciar */
.rs-splash {
  position: fixed;
  inset: 0;
  z-index: 99999;
  background: radial-gradient(circle at 50% 45%, #15112e 0%, #080713 72%);
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  pointer-events: none;
  animation: rsSplashOut 0.8s cubic-bezier(.22, 1, .36, 1) 2.0s forwards;
}

.rs-splash-badge {
  display: flex;
  align-items: center;
  gap: 18px;
  animation: rsLogoReveal 1.2s cubic-bezier(.16, 1, .3, 1) forwards;
}

.rs-splash-icon {
  width: 60px;
  height: 60px;
  border-radius: 50%;
  background: radial-gradient(circle at 30% 30%, #ffffff, #c4a1ff 55%, #5b3ca3 100%);
  box-shadow: 0 0 50px rgba(196, 161, 255, 0.65);
  position: relative;
  display: grid;
  place-items: center;
}

.rs-splash-icon::after {
  content: "";
  width: 28px;
  height: 28px;
  border-radius: 50%;
  border: 3.5px solid #080713;
  border-right-color: transparent;
  transform: rotate(-35deg);
}

.rs-splash-title {
  font-family: 'Plus Jakarta Sans', sans-serif;
  font-size: 2.6rem;
  font-weight: 800;
  letter-spacing: 0.2em;
  color: #f4f3ff;
  text-transform: uppercase;
  text-shadow: 0 0 28px rgba(196, 161, 255, 0.55);
}

.rs-splash-sub {
  margin-top: 14px;
  font-size: 0.86rem;
  color: #c4a1ff;
  letter-spacing: 0.16em;
  text-transform: uppercase;
  opacity: 0;
  animation: rsFadeUp 0.7s ease 0.55s forwards;
}

@keyframes rsLogoReveal {
  0% { opacity: 0; transform: scale(0.84) translateY(12px); filter: blur(10px); }
  100% { opacity: 1; transform: scale(1) translateY(0); filter: blur(0); }
}

@keyframes rsFadeUp {
  from { opacity: 0; transform: translateY(8px); }
  to { opacity: 1; transform: translateY(0); }
}

@keyframes rsSplashOut {
  to { opacity: 0; visibility: hidden; }
}

.logo-wrap { display: flex; align-items: center; gap: 10px; padding-top: .2rem; }
.logo-dot {
  width: 14px; height: 14px; border-radius: 50%;
  background: linear-gradient(135deg, #ffffff, #c4a1ff);
  box-shadow: 0 0 14px rgba(196, 161, 255, .85);
}
.logo { font-size: 1.15rem; font-weight: 700; color: #fff; letter-spacing: -.02em; white-space: nowrap; }
.kicker { font-size: .8rem; font-weight: 600; color: #c4a1ff; margin-bottom: .35rem; letter-spacing: .02em; }

/* Título Hero y encabezados con sombra para resaltar sobre el fondo único */
.hero-t {
  font-size: 2.55rem;
  font-weight: 700;
  line-height: 1.1;
  margin: 0 0 .55rem;
  max-width: 780px;
  letter-spacing: -.03em;
  background: linear-gradient(180deg, #ffffff 30%, rgba(196, 161, 255, 0.88) 100%);
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
  filter: drop-shadow(0 4px 18px rgba(4, 3, 12, 0.95));
}

h1, h2, h3, h4, .sec-h, .k-v, .logo, .qcard-id, .ev b {
  text-shadow: 0 2px 14px rgba(4, 3, 12, 0.96), 0 0 26px rgba(8, 7, 19, 0.85);
}

.sub, .k-t, .k-n, .sec-s, .qcard-meta, .ev .ev-desc {
  text-shadow: 0 1px 10px rgba(4, 3, 12, 0.96);
}

.sub { color: rgba(244, 243, 255, .78); font-size: .95rem; margin: 0 0 1.25rem; max-width: 760px; line-height: 1.5; }
.nav-sep { border-bottom: 1px solid rgba(196, 161, 255, .14); margin: 4px 0 18px; }

/* Sin cuadros ni bordes separadores: todo fluye sobre el mismo fondo */
.card, .kpi, .ev, .pend, div[data-testid="stVerticalBlockBorderWrapper"] {
  position: relative;
  background: transparent !important;
  border: none !important;
  box-shadow: none !important;
  border-radius: 0 !important;
}
.kpi::before, .card::before {
  display: none !important;
}
.card { padding: 10px 4px; margin-bottom: 10px; }
.kpi { padding: 12px 4px; min-height: 96px; }
.k-t { font-size: .8rem; color: rgba(244, 243, 255, .72); font-weight: 500; }
.k-v { font-size: 2.1rem; font-weight: 800; color: #fff; line-height: 1.15; letter-spacing: -.025em; margin: 6px 0 4px; font-variant-numeric: tabular-nums; }
.k-n { font-size: .8rem; color: rgba(244, 243, 255, .64); font-variant-numeric: tabular-nums; }

.qrow { padding: 8px 0 10px; border-bottom: 1px solid rgba(196, 161, 255, .14); }
.qcard-top { display: flex; align-items: center; gap: 7px; font-size: .88rem; flex-wrap: wrap; }
.qcard-id { font-weight: 600; font-size: .92rem; color: #fff; }
.qcard-meta { font-size: .8rem; color: rgba(244, 243, 255, .66); margin-top: 3px; font-variant-numeric: tabular-nums; }
.muted { color: rgba(244, 243, 255, .65); }
.sec-h { font-size: 1.05rem; font-weight: 700; color: #fff; margin: 0 0 3px; letter-spacing: -.01em; }
.sec-s { font-size: .82rem; color: rgba(244, 243, 255, .64); margin: 0 0 10px; line-height: 1.4; }

.ev { padding: 10px 4px; margin-bottom: 8px; border-bottom: 1px solid rgba(255, 255, 255, .08) !important; }
.ev-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
.ev b { font-size: .9rem; color: #fff; font-weight: 600; }
.ev .ev-desc { color: rgba(244, 243, 255, .82); font-size: .84rem; margin-top: 5px; line-height: 1.45; }
.ev .ev-alt { color: rgba(196, 161, 255, .78); font-size: .78rem; margin-top: 5px; font-style: italic; }

.fila { display: flex; justify-content: space-between; gap: 14px; padding: 8px 0; border-bottom: 1px solid rgba(255, 255, 255, .09); font-size: .84rem; }
.fila:last-child { border-bottom: none; }
.fila span:first-child { color: rgba(244, 243, 255, .64); min-width: 130px; }
.fila span:last-child { text-align: right; color: #fff; }
.leyenda { display: flex; gap: 14px; flex-wrap: wrap; font-size: .78rem; color: rgba(244, 243, 255, .75); padding: 8px 2px; margin: 4px 0 8px; }
.pend { padding: 10px 4px; color: rgba(244, 243, 255, .82); font-size: .86rem; }

.prog-wrap { margin-top: 12px; }
.prog-row { margin-bottom: 13px; }
.prog-row:last-child { margin-bottom: 0; }
.prog-hd { display: flex; justify-content: space-between; font-size: .82rem; margin-bottom: 5px; }
.prog-track { height: 7px; border-radius: 999px; background: rgba(255, 255, 255, .10); overflow: hidden; }
.prog-fill { height: 100%; border-radius: 999px; }

.cm-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 12px; }
.cm-cell { padding: 12px; text-align: center; border-bottom: 1px solid rgba(196, 161, 255, .16); }
.cm-val { font-size: 1.65rem; font-weight: 700; font-variant-numeric: tabular-nums; }
.cm-lbl { font-size: .76rem; color: rgba(244, 243, 255, .70); margin-top: 3px; }

/* Botones tipo píldora sobre el fondo único */
.stButton > button, .stDownloadButton > button {
  border-radius: 999px;
  border: 1px solid rgba(196, 161, 255, .24);
  background: rgba(196, 161, 255, .08);
  color: #f4f3ff;
  font-weight: 500;
  min-height: 2.25rem;
  font-size: .82rem;
  cursor: pointer;
  text-shadow: none;
  transition: all .18s ease;
}
.stButton > button:hover, .stDownloadButton > button:hover {
  border-color: #c4a1ff;
  color: #fff;
  background: rgba(196, 161, 255, .20);
}
.stButton > button[kind="primary"], .stButton > button[data-testid="baseButton-primary"] {
  background: linear-gradient(135deg, #c4a1ff 0%, #9b6dff 100%);
  color: #080713;
  border: none;
  font-weight: 700;
  box-shadow: 0 0 24px rgba(196, 161, 255, .38);
}
.stButton > button[kind="primary"]:hover, .stButton > button[data-testid="baseButton-primary"]:hover {
  background: linear-gradient(135deg, #d6beff 0%, #ad85ff 100%);
  color: #080713;
}

[class*="st-key-nav_"] button {
  border: none !important;
  border-radius: 999px !important;
  background: transparent !important;
  color: rgba(244, 243, 255, .68) !important;
  font-weight: 500 !important;
  font-size: .86rem !important;
  min-height: 2.2rem !important;
  padding: 4px 12px !important;
  box-shadow: none !important;
}
[class*="st-key-nav_"] button:hover { color: #fff !important; background: rgba(196, 161, 255, .10) !important; }
[class*="st-key-nav_"] button[kind="primary"],
[class*="st-key-nav_"] button[data-testid="baseButton-primary"] {
  color: #fff !important;
  background: rgba(196, 161, 255, .20) !important;
}

[data-testid="stDataFrame"] { background: transparent; overflow: hidden; }
.stTabs [data-baseweb="tab-list"] { gap: 8px; border-bottom: 1px solid rgba(196, 161, 255, .16); }
.stTabs [data-baseweb="tab"] { color: rgba(244, 243, 255, .64); border-radius: 0; padding: 8px 12px; }
.stTabs [aria-selected="true"] { color: #fff !important; border-bottom: 2px solid #c4a1ff; }
[class*="st-key-go_"] { position: absolute !important; left: -9999px; width: 1px; height: 1px; overflow: hidden; opacity: 0; }

/* Horizonte luminoso final integrado al mismo fondo */
.rs-horizon-footer {
  position: relative;
  padding: 38px 16px 42px;
  text-align: center;
  margin-top: 28px;
  background: radial-gradient(ellipse at 50% 105%, rgba(196, 161, 255, 0.36) 0%, rgba(110, 231, 216, 0.08) 38%, transparent 72%);
  overflow: hidden;
}

.rs-horizon-footer::after {
  content: "";
  position: absolute;
  bottom: 0;
  left: 12%;
  right: 12%;
  height: 2px;
  background: linear-gradient(90deg, transparent, #ffffff, #c4a1ff, #ffffff, transparent);
  box-shadow: 0 0 26px 4px rgba(196, 161, 255, 0.72);
}

/* Responsivo optimizado para 1024x1920 */
@media (max-width: 1100px) {
  .block-container {
    max-width: 1024px;
    padding-left: 1.25rem;
    padding-right: 1.25rem;
  }
  [data-testid="stHorizontalBlock"] {
    flex-wrap: wrap;
    gap: 0.75rem;
  }
  .kpi { min-height: 92px; }
  .k-v { font-size: 1.8rem; }
}

@media (max-width: 850px) {
  .hero-t { font-size: 1.85rem; }
  .rs-splash-title { font-size: 1.85rem; }
}

@media (prefers-reduced-motion: reduce) {
  *, .rs-splash { animation: none !important; transition: none !important; }
  .rs-splash { display: none; }
}