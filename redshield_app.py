"""
RedShield · Cajathon 2026 · Eje 3 (Descubrir redes de riesgo ocultas)
Ejecutar:  python -m streamlit run redshield_app.py

Todos los datos de la demostración son SINTÉTICOS.
El sistema no acusa a nadie: la prioridad ordena qué revisar primero y toda
decisión que afecte a una persona la toma un analista.
"""
import hashlib
import hmac
import json
import math
import os
import time
import zlib
from datetime import datetime

import pandas as pd
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components
from pyvis.network import Network

import redshield_core as rc

st.set_page_config(page_title="RedShield", page_icon="🛡️", layout="wide")

# ------------------------------------------------------------------ identidad visual
C = dict(rojo="#fc4f4f", naranja="#ff8a62", amarillo="#f5d66f", verde="#96f0a8", lila="#c4a1ff",
         azul="#8ab4ff", celeste="#6ee7d8", rosa="#ff9ad5", gris="#9a97b5", blanco="#f4f3ff")
NIVEL_COL = {"Alta": C["rojo"], "Media": C["amarillo"], "Baja": C["verde"]}
REL_COL = {"Alta relevancia": C["rojo"], "Revisar": C["amarillo"], "Contextualizar": C["verde"]}
ESCALA = [[0, C["verde"]], [.3, "#f5e27a"], [.6, C["naranja"]], [1, C["rojo"]]]
PANELES = ["Inicio", "Casos", "Detalle del caso", "Evolución", "Efectividad", "Datos y control"]
ESTADOS = ["Pendiente", "En investigación", "Requiere escalamiento", "Relación legítima"]
USUARIOS = {"Jurado": "Jurado", "Ana Torres": "Analista", "Luis Paredes": "Supervisor"}
CUENTAS_PERSONAL = ["Ana Torres", "Luis Paredes"]
# Permisos por rol. «Jurado» es el rol de visitante: solo lectura y con datos mínimos (se asigna al entrar).
PANELES_ROL = {"Jurado": [p for p in PANELES if p != "Inicio"], "Analista": [p for p in PANELES if p != "Inicio"],
               "Supervisor": PANELES}
TABS_DATOS = {
    "Jurado": ["Calidad", "Roles", "Privacidad", "Equidad por zona"],
    "Analista": ["Calidad", "Roles", "Decisiones", "Privacidad", "Equidad por zona"],
    "Supervisor": ["Subir archivo", "Calidad", "Historial", "Roles", "Decisiones", "Privacidad", "Equidad por zona"]}
# Claves: se guardan como hash (SHA-256). Para cambiarlas sin tocar el código, define en los «Secrets» de Streamlit:
#   [claves]
#   supervisor = "..."
#   analista = "..."
_SAL = "redshield-2026|"
_HASH_DEFECTO = {"Luis Paredes": "a9d5757b398bc56e7cf59cb7f0103e0dbb80be95cb362829986f98e090db4eca",
                 "Ana Torres": "022fab0c0d7c27e8e0d6cacd06a8db6a72116c9e3002d5d1fa09d6c48c737cff"}


def _h(clave):
    return hashlib.sha256((_SAL + clave).encode("utf-8")).hexdigest()


def hashes_claves():
    h = dict(_HASH_DEFECTO)
    try:
        sec = st.secrets.get("claves", {})
        if sec.get("supervisor"):
            h["Luis Paredes"] = _h(str(sec["supervisor"]))
        if sec.get("analista"):
            h["Ana Torres"] = _h(str(sec["analista"]))
    except Exception:
        pass
    return h


TIPOS_CONEXION = ["Dispositivo", "Teléfono", "IP", "Correo", "Negocio", "Dirección", "Referencia"]
ESTILO = {"persona": (C["azul"], "dot"), "negocio": (C["lila"], "hexagon"), "dispositivo": (C["naranja"], "square"),
          "telefono": (C["amarillo"], "triangle"), "direccion": (C["verde"], "diamond"),
          "ip": (C["celeste"], "triangleDown"), "correo": (C["rosa"], "star")}
COM_COL = [C["azul"], C["rosa"], C["celeste"], C["amarillo"], C["lila"], C["naranja"]]
LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "redshield_auditoria.jsonl")
OPC_GRAFO = ('{"physics":{"solver":"forceAtlas2Based","forceAtlas2Based":{"gravitationalConstant":-60,'
             '"springLength":110,"avoidOverlap":0.4},"stabilization":{"iterations":160}},'
             '"interaction":{"hover":true,"tooltipDelay":120,"navigationButtons":true},"edges":{"smooth":false}}')

st.markdown("""<style>
@import url('https://fonts.googleapis.com/css2?family=Hanken+Grotesk:wght@400;500;600;700;800&display=swap');
html, body, [class*="css"], .stMarkdown, .stButton button, input, textarea {font-family:'Hanken Grotesk',sans-serif;}
.stApp {
  background:
    radial-gradient(900px 520px at 8% -5%, rgba(132, 94, 247, 0.22), transparent 60%),
    radial-gradient(760px 460px at 92% 4%, rgba(110, 231, 216, 0.09), transparent 58%),
    linear-gradient(180deg, #070611 0%, #0d0b1d 55%, #120f29 100%);
  background-attachment: fixed;
  color: #f4f3ff;
}
[data-testid="stHeader"] {background:transparent;}
#MainMenu, footer {visibility:hidden;}
.block-container {padding-top:1.15rem;padding-bottom:2.8rem;max-width:1460px;}
[data-testid="stSidebar"] {
  background:rgba(10, 9, 22, 0.94);
  border-right:1px solid rgba(255,255,255,.08);
  backdrop-filter:blur(16px);
}
h1,h2,h3,h4,h5 {color:#fff;letter-spacing:-.015em;}
.logo-wrap {display:flex;align-items:center;gap:10px;padding-top:.15rem;}
.logo-mark {
  width:34px;height:34px;border-radius:10px;display:inline-flex;align-items:center;justify-content:center;
  background:linear-gradient(135deg, rgba(196,161,255,.26), rgba(110,231,216,.16));
  border:1px solid rgba(196,161,255,.42);font-size:1.05rem;
}
.logo {font-size:1.35rem;font-weight:800;color:#fff;letter-spacing:-.03em;line-height:1.1;}
.logo-sub {font-size:.72rem;color:rgba(255,255,255,.55);font-weight:500;display:block;}
.eyebrow {
  display:inline-block;font-size:.72rem;font-weight:700;letter-spacing:.09em;text-transform:uppercase;
  color:#c4a1ff;background:rgba(196,161,255,.12);border:1px solid rgba(196,161,255,.28);
  padding:3px 10px;border-radius:999px;margin-bottom:.45rem;
}
.hero-t {font-size:2.35rem;font-weight:700;line-height:1.1;color:#fff;margin:.15rem 0 .4rem;max-width:860px;letter-spacing:-.025em;}
.sub {color:rgba(255,255,255,.72);font-size:1rem;margin:0 0 1.15rem;max-width:860px;line-height:1.45;}
.notice-bar {
  display:inline-flex;align-items:center;gap:8px;font-size:.8rem;color:rgba(255,255,255,.68);
  background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.09);border-radius:999px;
  padding:4px 13px;margin:8px 0 4px;
}
.notice-dot {width:7px;height:7px;border-radius:50%;background:#6ee7d8;display:inline-block;}
.card {
  background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.11);border-radius:18px;
  padding:16px 20px;margin-bottom:12px;backdrop-filter:blur(10px);
}
.kpi {
  position:relative;overflow:hidden;background:rgba(255,255,255,.048);border:1px solid rgba(255,255,255,.11);
  border-radius:18px;padding:16px 19px;min-height:112px;backdrop-filter:blur(10px);
}
.kpi-bar {position:absolute;top:0;left:0;right:0;height:3px;opacity:.9;}
.k-t {font-size:.8rem;color:rgba(255,255,255,.64);font-weight:600;letter-spacing:.01em;}
.k-v {font-size:2.05rem;font-weight:700;color:#fff;line-height:1.15;letter-spacing:-.025em;margin:5px 0 4px;font-variant-numeric:tabular-nums;}
.k-n {font-size:.79rem;color:rgba(255,255,255,.56);}
.qcard {
  background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.10);border-left:4px solid #c4a1ff;
  border-radius:14px;padding:10px 14px;margin-bottom:4px;transition:transform .18s ease,background .2s ease,border-color .2s ease;
}
.qcard:hover {background:rgba(255,255,255,.075);transform:translateX(2px);}
.qcard-top {display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:4px;}
.qcard-id {font-weight:700;font-size:.98rem;color:#fff;}
.qcard-meta {font-size:.82rem;color:rgba(255,255,255,.68);font-variant-numeric:tabular-nums;}
.badge {display:inline-block;padding:2px 10px;border-radius:999px;font-size:.72rem;font-weight:700;color:#120f21;}
.badge.Alta {background:#fc4f4f;} .badge.Media {background:#f5d66f;} .badge.Baja {background:#96f0a8;}
.tag {display:inline-block;padding:2px 9px;border-radius:999px;font-size:.72rem;font-weight:600;
  border:1px solid rgba(255,255,255,.24);background:rgba(255,255,255,.05);color:#fff;margin-left:5px;}
.tag-hoy {border-color:rgba(110,231,216,.5);color:#6ee7d8;background:rgba(110,231,216,.1);}
.muted {color:rgba(255,255,255,.62);}
.sec-h {font-size:1.08rem;font-weight:700;color:#fff;margin:0 0 2px;letter-spacing:-.01em;}
.sec-s {font-size:.86rem;color:rgba(255,255,255,.6);margin:0 0 10px;line-height:1.4;}
.ev {background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.10);border-left:4px solid #c4a1ff;
  border-radius:14px;padding:11px 14px;margin-bottom:9px;}
.ev b {font-size:.95rem;color:#fff;}
.ev .ev-desc {color:rgba(255,255,255,.82);font-size:.88rem;margin-top:4px;line-height:1.4;}
.ev .ev-alt {color:rgba(255,255,255,.58);font-size:.8rem;margin-top:4px;font-style:italic;}
.fila {display:flex;justify-content:space-between;gap:14px;padding:8px 0;border-bottom:1px solid rgba(255,255,255,.08);font-size:.9rem;}
.fila:last-child {border-bottom:none;}
.fila span:first-child {color:rgba(255,255,255,.58);min-width:135px;} .fila span:last-child {text-align:right;color:#fff;}
.leyenda {display:flex;gap:14px;flex-wrap:wrap;font-size:.82rem;color:rgba(255,255,255,.74);
  background:rgba(255,255,255,.035);border:1px solid rgba(255,255,255,.08);border-radius:12px;padding:8px 12px;margin:6px 0 8px;}
.pend {border:1px dashed rgba(196,161,255,.35);background:rgba(196,161,255,.05);border-radius:14px;padding:12px 16px;color:rgba(255,255,255,.82);font-size:.9rem;}
.stButton > button, .stDownloadButton > button {border-radius:999px;border:1px solid rgba(255,255,255,.22);
  background:rgba(255,255,255,.05);color:#fff;font-weight:600;min-height:2.45rem;font-size:.88rem;}
.stButton > button:hover, .stDownloadButton > button:hover {border-color:#c4a1ff;color:#fff;background:rgba(196,161,255,.15);}
.stButton > button[kind="primary"], .stButton > button[data-testid="baseButton-primary"] {
  background:linear-gradient(135deg,#c9bcff 0%,#efeaff 100%);color:#161229;border:none;font-weight:700;}
div[data-testid="stVerticalBlockBorderWrapper"] {border-color:rgba(255,255,255,.11)!important;border-radius:18px;background:rgba(255,255,255,.035);}
[data-testid="stDataFrame"] {border:1px solid rgba(255,255,255,.10);border-radius:14px;overflow:hidden;}
.stTabs [data-baseweb="tab-list"] {gap:6px;border-bottom:1px solid rgba(255,255,255,.1);}
.stTabs [data-baseweb="tab"] {color:rgba(255,255,255,.68);border-radius:10px 10px 0 0;padding:8px 14px;}
.stTabs [aria-selected="true"] {color:#fff!important;background:rgba(196,161,255,.1);}
.stButton > button *, .stDownloadButton > button * {pointer-events:none;}
.stButton > button, .stDownloadButton > button {cursor:pointer;
  transition:transform .16s ease,border-color .2s ease,background .2s ease,box-shadow .2s ease;}
.stButton > button:hover, .stDownloadButton > button:hover {transform:translateY(-1px);box-shadow:0 6px 18px rgba(130,100,255,.25);}
.stButton > button:active, .stDownloadButton > button:active {transform:scale(.97);}
[class*="st-key-go_"] {position:absolute !important;left:-9999px;width:1px;height:1px;overflow:hidden;opacity:0;}
@keyframes rsUp {from{opacity:0;transform:translateY(8px);} to{opacity:1;transform:none;}}
@keyframes rsFade {from{opacity:0;} to{opacity:1;}}
.hero-t, .sub, .kpi, .card, .ev, .leyenda, .pend, .qcard {animation:rsUp .45s cubic-bezier(.2,.7,.2,1) backwards;}
.kpi, .card, .ev {transition:transform .2s ease,border-color .25s ease,background .25s ease;}
.kpi:hover, .card:hover {transform:translateY(-2px);border-color:rgba(196,161,255,.38);background:rgba(255,255,255,.07);}
.ev:hover {transform:translateX(3px);background:rgba(255,255,255,.075);}
.fila {transition:background .2s ease;} .fila:hover {background:rgba(255,255,255,.035);}
[data-testid="stPlotlyChart"], [data-testid="stDataFrame"], iframe, [data-testid="stAlert"],
[data-testid="stExpander"], [data-testid="stImage"] {animation:rsFade .55s ease backwards;}
@media (prefers-reduced-motion: reduce){*{animation:none !important;transition:none !important;}}
@media(max-width:850px){.hero-t{font-size:1.85rem;}}
</style>""", unsafe_allow_html=True)

# ------------------------------------------------------------------ estado y auditoría
ss = st.session_state


def cargar_log():
    try:
        with open(LOG_PATH, encoding="utf-8") as f:
            return [json.loads(x) for x in f if x.strip()]
    except (OSError, ValueError):
        return []


def escribir_log(e):
    ss.log.append(e)
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
    except OSError:
        pass            # en un servidor de solo lectura el registro queda solo en la sesión


for k, v in dict(panel="Inicio", caso=None, zona=None, prov=None, preview=None, foco=None, t0={},
                 importaciones=[], usuario="Jurado", aviso=None, ult_sel=None, fallos=0, bloqueo=0.0, login_msg=None).items():
    ss.setdefault(k, v)
if "log" not in ss:
    ss.log = cargar_log()


def registrar(caso, accion, detalle=""):
    ahora = time.time()
    seg = round(ahora - ss.t0.get(caso, ahora)) if accion in ESTADOS else None
    escribir_log(dict(ts=datetime.now().strftime("%Y-%m-%d %H:%M:%S"), usuario=ss.usuario, rol=USUARIOS[ss.usuario],
                      caso=caso, accion=accion, detalle=detalle, segundos=seg, fuente=ss.fuente_id))


def decidir(caso, accion):
    registrar(caso, accion, ss.get(f"nota_{caso}", ""))


def agregar_evidencia(caso):
    t = ss.get(f"evid_{caso}", "").strip()
    if t:
        registrar(caso, "Evidencia agregada", t)
        ss[f"evid_{caso}"] = ""


def ir(panel):
    ss.panel = panel


def ingresar():
    u, clave = ss.get("login_user"), ss.get("login_pw") or ""
    if time.time() < ss.bloqueo:
        ss.login_msg = f"Demasiados intentos. Espera {int(ss.bloqueo - time.time()) + 1} s."
        return
    if u in CUENTAS_PERSONAL and hmac.compare_digest(_h(clave), hashes_claves()[u]):
        ss.usuario, ss.fallos, ss.login_msg, ss.login_pw = u, 0, None, ""
        ss.panel = "Inicio" if USUARIOS[u] == "Supervisor" else "Casos"
        ss.caso = ss.foco = None
    else:
        ss.fallos += 1
        if ss.fallos >= 5:
            ss.fallos, ss.bloqueo = 0, time.time() + 30
        ss.login_msg = "Clave incorrecta."
        ss.login_pw = ""


def salir():
    ss.usuario, ss.panel, ss.caso, ss.foco, ss.login_msg = "Jurado", "Casos", None, None, None


def abrir(caso):
    ss.caso, ss.panel, ss.foco = caso, "Detalle del caso", None


def ubicar(caso):
    ss.mapa_foco = caso
    ss.mapa_n = ss.get("mapa_n", 0) + 1


def elegir(nivel, nombre):
    if nivel == 0:
        ss.zona, ss.prov, ss.preview = nombre, None, None
    elif nivel == 1:
        ss.prov, ss.preview = nombre, None
    else:
        ss.preview = nombre


def subir(nivel):
    if nivel == 0:
        ss.zona = ss.prov = ss.preview = None
    else:
        ss.prov = ss.preview = None


# ------------------------------------------------------------------ datos
@st.cache_resource(show_spinner=False)
def datos_demo():
    return rc.generar_datos()


@st.cache_resource(show_spinner="Analizando conexiones…")
def correr(sols, refs):
    return rc.analizar(sols, refs)


imp = ss.get("datos_import")
sols, refs = (imp["sols"], imp["refs"]) if imp else datos_demo()
try:
    R = correr(sols, tuple(map(tuple, refs)))
except ValueError as e:                      # archivo importado sin redes analizables: se vuelve a la demo
    ss.pop("datos_import", None)
    ss.aviso, imp = str(e), None
    sols, refs = datos_demo()
    R = correr(sols, tuple(map(tuple, refs)))
ss.fuente_id = f"import:{imp['nombre']}" if imp else "sintetico"
D, G = R["d"], R["G"]

EST = {}
for e in ss.log:
    if e.get("fuente") == ss.fuente_id and e["accion"] in ESTADOS:
        EST[e["caso"]] = e["accion"]
DF = R["df"].copy()
DF["estado"] = DF.id.map(EST).fillna("Pendiente")

with st.sidebar:
    st.markdown('<div class="logo-wrap"><span class="logo-mark">🛡️</span>'
                '<div><span class="logo">RedShield</span><span class="logo-sub">Alertas de riesgo</span></div></div>',
                unsafe_allow_html=True)
    st.write("")
    ROL = USUARIOS[ss.usuario]
    if ROL == "Jurado":
        st.markdown('<span class="tag">Modo visitante · Solo lectura</span>', unsafe_allow_html=True)
        st.write("")
        with st.expander("Acceso del personal"):
            st.selectbox("Cuenta", CUENTAS_PERSONAL, key="login_user")
            st.text_input("Clave", type="password", key="login_pw")
            st.button("Ingresar", on_click=ingresar, use_container_width=True)
            if ss.login_msg:
                st.error(ss.login_msg)
    else:
        st.markdown(f"**{ss.usuario}** · `{ROL}`")
        st.button("Cerrar sesión", on_click=salir, use_container_width=True)
    st.divider()
    st.slider("Horas disponibles hoy", 2, 40, 12, key="horas",
              help="RedShield selecciona los casos que caben en ese tiempo para cubrir el mayor monto en alerta.")
    st.caption("Calcula qué casos priorizar primero.")
    st.toggle("Aprender de tus revisiones", key="calib",
              help="Da menos peso a las alertas que el equipo suele marcar como normales. Requiere al menos 3 revisiones por tipo.")
    st.divider()
    fuente_txt = f"Archivo: {imp['nombre']}" if imp else "Datos de prueba"
    st.caption(f"● {fuente_txt}  \n● La decisión final siempre es humana")

PESOS = rc.calibrar_pesos(DF, EST)
CALIBRADO = bool(ss.get("calib")) and any(v["aplica"] for v in PESOS.values())
if CALIBRADO:
    DF["prioridad"] = rc.aplicar_pesos(DF, PESOS)
    DF["nivel"] = DF.prioridad.map(rc.nivel)
    DF["indice"] = (0.75 * DF.prioridad + 25 * DF.exposicion / max(DF.exposicion.max(), 1)).round(1)
    DF = DF.sort_values("indice", ascending=False).reset_index(drop=True)
if ss.get("calib") and not CALIBRADO:
    st.sidebar.caption("Faltan al menos 3 decisiones por tipo de alerta para ajustar el orden.")

cand = DF[(DF.prioridad >= rc.ALERTA) & (DF.estado != "Relación legítima")]
PLAN = rc.plan_revision([(r.id, round(r.indice * 10), r.esfuerzo_h) for r in cand.itertuples()], ss.horas)
DF["hoy"] = DF.id.isin(PLAN)
cand = DF.loc[cand.index]
ROL = USUARIOS[ss.usuario]
PERMITIDOS = PANELES_ROL[ROL]
if ss.panel not in PERMITIDOS:
    ss.panel = PERMITIDOS[0]
S = R["serie"]


# ------------------------------------------------------------------ utilidades de interfaz
def money(x):
    return f"S/ {x:,.0f}"


def kpi(col, titulo, valor, nota, accent="#c4a1ff"):
    col.markdown(
        f'<div class="kpi"><div class="kpi-bar" style="background:{accent}"></div>'
        f'<div class="k-t">{titulo}</div><div class="k-v">{valor}</div>'
        f'<div class="k-n">{nota}</div></div>', unsafe_allow_html=True)


def badge(n):
    return f'<span class="badge {n}">{n}</span>'


def rgba(h, a):
    h = h.lstrip("#")
    return f"rgba({int(h[:2], 16)},{int(h[2:4], 16)},{int(h[4:], 16)},{a})"


def tema(fig, alto=320):
    fig.update_layout(template="plotly_dark", height=alto, margin=dict(l=10, r=10, t=26, b=10),
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font=dict(color="#f4f3ff", family="Hanken Grotesk, sans-serif"),
                      legend=dict(orientation="h", y=-0.18))
    fig.update_xaxes(gridcolor="rgba(255,255,255,.07)")
    fig.update_yaxes(gridcolor="rgba(255,255,255,.07)")
    return fig


def titulo(t, sub=None):
    st.markdown(f"## {t}")
    if sub:
        st.markdown(f'<div class="sub">{sub}</div>', unsafe_allow_html=True)


def sec(t, sub=None):
    st.markdown(f'<div class="sec-h">{t}</div>', unsafe_allow_html=True)
    if sub:
        st.markdown(f'<div class="sec-s">{sub}</div>', unsafe_allow_html=True)


def texto_claro(s):
    """Traduce frases técnicas del motor a lenguaje cotidiano para perfiles no técnicos."""
    if s.get("tipo") == "ia":
        return ("Patrón distinto al habitual", "Este grupo tiene conexiones diferentes al promedio (señal referencial)",
                "Ser diferente no significa irregularidad; solo sugiere revisarlo")
    return s["titulo"], s["texto"], s["alt"]


def etq(n):
    a = G.nodes[n]
    return f"{rc.ETQ_TIPO[a['tipo']]} · {rc.etiqueta_nodo(a)}"


def seleccion(ev):
    return ((ev.get("selection") or {}).get("rows", []) if ev else [])


# ------------------------------------------------------------------ navegación
ANCHOS = {"Inicio": .8, "Casos": .85, "Detalle del caso": 1.25, "Evolución": .95,
          "Efectividad": 1.0, "Datos y control": 1.25}
cols = st.columns([1.45] + [ANCHOS[p] for p in PERMITIDOS])
cols[0].markdown('<div class="logo-wrap"><span class="logo-mark">🛡️</span>'
                 '<div><span class="logo">RedShield</span><span class="logo-sub">Revisión inteligente</span></div></div>',
                 unsafe_allow_html=True)
for c, p in zip(cols[1:], PERMITIDOS):
    c.button(p, key=f"nav_{p}", type="primary" if ss.panel == p else "secondary",
             use_container_width=True, on_click=ir, args=(p,))
st.markdown('<div class="notice-bar"><span class="notice-dot"></span>'
            'Guía de revisión con datos de prueba · La prioridad ordena qué ver primero, no acusa a nadie.</div>',
            unsafe_allow_html=True)
if ss.aviso:
    st.warning(f"No se pudo leer el archivo cargado: {ss.aviso} Se volvió a los datos de prueba.")
    ss.aviso = None


# ================================================================== 1. INICIO
MAPA_HTML = r'''<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
html,body{margin:0;height:100%;background:transparent;font-family:'Hanken Grotesk',system-ui,-apple-system,'Segoe UI',sans-serif;color:#f4f3ff;overflow:hidden}
#w{position:relative;width:100%;height:100%;border-radius:18px;overflow:hidden;border:1px solid rgba(255,255,255,.14);
  background:radial-gradient(ellipse at 50% 42%,rgba(150,120,255,.14),rgba(255,255,255,.02) 72%);animation:fade .8s ease backwards}
svg{width:100%;height:100%;display:block;touch-action:none;cursor:grab;user-select:none;-webkit-user-select:none}
svg.drag{cursor:grabbing}
.n{cursor:pointer}
.n .c{vector-effect:non-scaling-stroke;stroke:rgba(255,255,255,.75);stroke-width:1.5px;transition:fill-opacity .3s ease,stroke-width .2s ease}
.n:hover .c{stroke-width:3.5px;stroke:#fff}
.lbl{fill:#0b0a14;text-anchor:middle;pointer-events:none;font-weight:600}
.lbl .b{font-weight:800}
.l0{animation:pop .75s cubic-bezier(.2,.8,.2,1) backwards;animation-delay:calc(var(--i)*80ms);transform-box:fill-box;transform-origin:center}
.sel .c{stroke:#fff;stroke-width:4px;animation:pulse 1.7s ease-in-out infinite}
/* conexiones tipo red neuronal */
.e line{vector-effect:non-scaling-stroke;stroke-linecap:round;fill:none}
.e .b{stroke-opacity:.5}
.e .f{stroke-opacity:.95;stroke-dasharray:.1 13;stroke-width:3px;animation:flow 1.5s linear infinite}
.e.hot .b{stroke:#fff!important;stroke-opacity:.95;stroke-width:3px}
.e.hot .f{stroke:#fff!important}
@keyframes flow{to{stroke-dashoffset:-13.1}}
@keyframes pop{from{opacity:0;transform:scale(.3)}to{opacity:1;transform:scale(1)}}
@keyframes pulse{50%{stroke-opacity:.4}}
@keyframes fade{from{opacity:0}to{opacity:1}}
@keyframes up{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
@media (prefers-reduced-motion: reduce){.e .f{animation:none}.l0{animation:none}.sel .c{animation:none}}
.bar{position:absolute;top:10px;left:12px;right:12px;display:flex;gap:8px;align-items:center;pointer-events:none}
.bar>*{pointer-events:auto}
#crumb{font-size:12.5px;color:rgba(255,255,255,.85);background:rgba(10,8,30,.55);padding:6px 12px;border-radius:999px;border:1px solid rgba(255,255,255,.14);backdrop-filter:blur(6px);margin-right:auto;pointer-events:none;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
button{font:inherit;color:#fff;background:rgba(10,8,30,.6);border:1px solid rgba(255,255,255,.28);border-radius:999px;min-width:34px;height:34px;padding:0 13px;cursor:pointer;font-size:15px;font-weight:700;backdrop-filter:blur(6px);transition:transform .18s ease,background .2s,border-color .2s}
button:hover{background:rgba(196,161,255,.25);border-color:#c4a1ff;transform:translateY(-1px)}
button:active{transform:scale(.94)}
button *{pointer-events:none}
#back{font-size:12.5px;font-weight:600;opacity:0;pointer-events:none;transition:opacity .25s}
#back.on{opacity:1;pointer-events:auto}
#hint{position:absolute;left:50%;bottom:14px;transform:translateX(-50%);font-size:12.5px;color:rgba(255,255,255,.8);background:rgba(10,8,30,.6);padding:7px 14px;border-radius:999px;border:1px solid rgba(255,255,255,.14);transition:opacity .6s;animation:up .7s .5s ease backwards;white-space:nowrap;max-width:92%;overflow:hidden;text-overflow:ellipsis}
#leg{position:absolute;right:12px;bottom:14px;font-size:11px;color:rgba(255,255,255,.75);text-align:center}
#leg i{display:block;width:120px;height:8px;border-radius:6px;margin-bottom:3px;background:linear-gradient(90deg,#96f0a8,#f5e27a 30%,#ff8a62 60%,#fc4f4f)}
#tip{position:absolute;pointer-events:none;background:rgba(10,8,30,.92);border:1px solid rgba(255,255,255,.2);border-radius:10px;padding:6px 10px;font-size:12px;max-width:260px;opacity:0;transition:opacity .15s;z-index:5}
#det{box-sizing:border-box;position:absolute;left:12px;bottom:44px;max-height:calc(100% - 100px);width:min(310px,46%);display:flex;flex-direction:column;background:rgba(15,12,40,.92);border:1px solid rgba(255,255,255,.2);border-radius:16px;padding:12px 14px;animation:up .35s ease backwards;backdrop-filter:blur(8px);z-index:4}
#det[hidden]{display:none}
#det .t{font-weight:800;font-size:15px;margin-bottom:2px}
#det .loc{font-size:12px;color:#c4a1ff;margin-bottom:3px}
#det .s{font-size:12.5px;color:rgba(255,255,255,.75);line-height:1.4;margin-bottom:8px}
#det .h{font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:rgba(255,255,255,.6);margin-bottom:5px}
#sig{overflow-y:auto;flex:1;min-height:0;padding-right:4px;margin-bottom:9px}
.sg{margin:0 0 6px;padding:7px 9px;border-radius:10px;background:rgba(255,255,255,.06);border-left:3px solid #f5d66f;font-size:12.5px;line-height:1.35}
.sg b{display:block;font-size:12.5px}
.sg .p{float:right;font-size:11px;color:rgba(255,255,255,.6);margin-left:6px}
.sg .a{display:block;margin-top:3px;font-size:11.5px;color:rgba(255,255,255,.62);font-style:italic}
#det .r{display:flex;gap:8px;align-items:center}
#msg{font-size:11.5px;color:#f5d66f}
#rev{background:linear-gradient(90deg,#c9bcff,#fff);color:#1b1730;border:none;font-size:13px}
</style></head><body>
<div id="w">
 <svg id="svg"><g id="world"><g id="edges"></g><g id="nodes"></g></g></svg>
 <div class="bar"><div id="crumb">Departamentos</div><button id="back">← Volver</button><button id="zin" title="Acercar">+</button><button id="zout" title="Alejar">−</button><button id="zhome" title="Vista inicial">⌂</button></div>
 <div id="hint">Acerca con la rueda o pellizca · toca un nodo: Departamento › Provincia › Distrito › Casos</div>
 <div id="leg"><i></i>prioridad baja → alta</div>
 <div id="tip"></div>
 <div id="det" hidden><div class="t"></div><div class="loc"></div><div class="s"></div><div class="h">Cuestiones sospechosas</div><div id="sig"></div><div class="r"><button id="rev">Revisar →</button><button id="x">✕</button><span id="msg"></span></div></div>
</div>
<script>
const DATA=__DATA__;
const STOPS=[[0,[150,240,168]],[.3,[245,226,122]],[.6,[255,138,98]],[1,[252,79,79]]];
function col(p){p=Math.max(0,Math.min(100,p))/100;for(let i=1;i<STOPS.length;i++){if(p<=STOPS[i][0]){const a=STOPS[i-1],b=STOPS[i],t=(p-a[0])/(b[0]-a[0]);return 'rgb('+a[1].map((v,j)=>Math.round(v+(b[1][j]-v)*t)).join(',')+')';}}return 'rgb(252,79,79)';}
const NS='http://www.w3.org/2000/svg',$=id=>document.getElementById(id);
const svg=$('svg'),world=$('world'),gE=$('edges'),gN=$('nodes'),wrap=$('w'),tip=$('tip'),det=$('det');
let W=600,H=500,k=1,tx=0,ty=0,k0=1,ext=1,raf=0,ready=false,sel=null,focus=null;
const Q=.34,SUF=['%','%',' máx.',' pts'];
const cl=(v,a,b)=>Math.max(a,Math.min(b,v));
const mk=(t,a)=>{const e=document.createElementNS(NS,t);for(const q in a)e.setAttribute(q,a[q]);return e;};

/* ---- árbol: departamento › provincia › distrito › caso ---- */
const T=(o,lvl,kids)=>Object.assign({},o,{lvl,kids});
const regs=DATA.regs.map(r=>T(r,0,r.provs.map(p=>T(p,1,p.dists.map(d=>T(d,2,d.cases.map(c=>T(c,3,[]))))))));
regs.sort((a,b)=>b.exp-a.exp);

/* ---- diseño: cada nodo es el centro de su celda y sus hijos giran a su alrededor ---- */
function lay(n){
  n.kids.sort((a,b)=>b.exp-a.exp||b.pct-a.pct);
  if(!n.kids.length){n.F=n.lvl===3?1:1.8;n.rho=0;n.r=Q*n.F;return;}
  n.kids.forEach(lay);
  const m=n.kids.length,Fm=Math.max(...n.kids.map(c=>c.F));
  n.rho=Math.max((2*Q+.25)/(1-Q)*Fm,m>1?(2*Q+.25)*Fm/(2*Math.sin(Math.PI/m)):0);
  n.F=n.rho+Fm;n.r=Q*n.F;
}
function place(n){
  const m=n.kids.length,ph=n.lvl*.55;
  n.kids.forEach((c,i)=>{const a=-Math.PI/2+ph+2*Math.PI*i/m;c.x=n.x+n.rho*Math.cos(a);c.y=n.y+n.rho*Math.sin(a);c.parent=n;place(c);});
}
regs.forEach(lay);
regs[0].x=0;regs[0].y=0;
{const ring=regs.slice(1),m=ring.length;
 if(m){const Fm=Math.max(...ring.map(c=>c.F));
  const rho=Math.max(Q*regs[0].F+Q*Fm+.3*Fm,m>1?(2*Q+.3)*Fm/(2*Math.sin(Math.PI/m)):0);
  ring.forEach((c,i)=>{const a=-Math.PI/2+2*Math.PI*i/m;c.x=rho*Math.cos(a);c.y=rho*Math.sin(a);});}}
regs.forEach(place);
const lv=[regs];for(let L=1;L<4;L++)lv.push(lv[L-1].flatMap(n=>n.kids));
const all=lv.flat();
ext=Math.max(...regs.map(r=>Math.hypot(r.x,r.y)+r.F));

/* ---- nodos ---- */
lv.forEach((arr,L)=>arr.forEach((n,i)=>{
  const g=mk('g',{class:'n'+(L===0?' l0':'')});g.style.setProperty('--i',i);g.__n=n;
  n.c=mk('circle',{class:'c',cx:n.x,cy:n.y,r:n.r,fill:col(n.pct)});
  n.t=mk('text',{class:'lbl',x:n.x,y:n.y});
  const a=mk('tspan',{class:'b'});a.textContent=n.n;
  const b=mk('tspan',{x:n.x,dy:'1.15em'});b.textContent=n.pct+SUF[L];
  n.t.append(a,b);g.append(n.c,n.t);n.g=g;gN.appendChild(g);
}));

/* ---- conexiones: centro → hijos, hijos vecinos y saltos de dos (malla neuronal) ---- */
const edges=[];
function E(a,b,owner,tipo){
  const hi=Math.max(a.pct,b.pct),lo=Math.min(a.pct,b.pct),c=col(hi);
  const g=mk('g',{class:'e'});
  const base=mk('line',{class:'b',x1:a.x,y1:a.y,x2:b.x,y2:b.y,stroke:c,'stroke-width':(1+1.8*lo/100).toFixed(2)});
  g.appendChild(base);
  if(hi>=50){g.appendChild(mk('line',{class:'f',x1:a.x,y1:a.y,x2:b.x,y2:b.y,stroke:c}));}
  gE.appendChild(g);
  edges.push({g,a,b,o:owner,d:tipo==='s'?[b]:[a,b],child:b});
}
function conectar(owner,hub,kids){
  const m=kids.length;
  kids.forEach(c=>E(hub,c,owner,'s'));
  if(m<2)return;
  for(let i=0;i<m;i++){if(m===2&&i===1)break;E(kids[i],kids[(i+1)%m],owner,'m');}
  if(m>=5)for(let i=0;i<m;i+=2)E(kids[i],kids[(i+2)%m],owner,'m');
}
conectar(null,regs[0],regs.slice(1));
all.forEach(n=>{if(n.kids.length)conectar(n,n,n.kids);});

/* ---- dibujo según el zoom ---- */
function render(){
  world.setAttribute('transform','translate('+tx+','+ty+') scale('+k+')');
  const S=Math.min(W,H),cx=(W/2-tx)/k,cy=(H/2-ty)/k;
  for(const n of all)n.cv=n.kids.length?cl((n.F*k-.34*S)/(.14*S),0,1):0;
  /* solo se abre la rama que contiene lo que la persona está mirando: el nodo visible más cercano al centro */
  let N=null,nd=1e9;
  for(const n of all){if(n.r*k<10)continue;const d=Math.hypot(cx-n.x,cy-n.y);if(d<nd){nd=d;N=n;}}
  if(sel&&Math.hypot(cx-sel.parent.x,cy-sel.parent.y)<sel.parent.F)N=sel;
  const chain=new Set();for(let m=N;m;m=m.parent)chain.add(m);
  for(const n of all)if(!chain.has(n))n.cv=0;
  for(const n of all){
    n.show=n.parent?n.parent.cv*n.parent.show:1;
    const sib=n.parent?n.parent.kids:regs;
    let sm=0,km=0;for(const s of sib)if(s!==n&&s.cv>sm)sm=s.cv;for(const c of n.kids)if(c.cv>km)km=c.cv;
    n.op=n.show*(1-.9*sm)*(1-.85*km);
    const g=n.g,sr=n.r*k;
    g.style.opacity=n.op.toFixed(3);
    g.style.display=n.op<.02?'none':'';
    g.style.pointerEvents=(n.show<.5||n.cv>.5||n.op<.35)?'none':'auto';
    n.c.setAttribute('fill-opacity',(.92-.4*n.cv).toFixed(3));
    n.t.style.fontSize=(Math.min(cl(sr*.2,10,16),Math.max(7,sr*1.75/(n.n.length*.56)))/k)+'px';
    n.t.style.opacity=cl((sr-18)/10,0,1)*(1-km)*(1-sm);
  }
  const rmx=Math.max(0,...regs.map(r=>r.cv));
  for(const e of edges){
    const base=e.o?e.o.cv*e.o.show:1;
    let dm=0;for(const x of e.d)if(x.cv>dm)dm=x.cv;
    const o=base*(1-.85*dm)*(e.o?1:1-.85*rmx);
    e.g.style.opacity=o.toFixed(3);e.g.style.display=o<.02?'none':'';
  }
  const path=['Departamentos'];
  let f=null;
  for(const m of [...chain].reverse()){if(m.lvl<3&&m.cv>.3){path.push(m.n);f=m;}}
  focus=f;
  if(sel)path.push(sel.n);
  const txt=path.join(' › ');if($('crumb').textContent!==txt)$('crumb').textContent=txt;
  $('back').classList.toggle('on',!!(f||sel));
}
function clampK(v){return cl(v,k0*.7,k0*600);}
function go(cx,cy,kk,dur){
  cancelAnimationFrame(raf);kk=clampK(kk);
  const a={x:(W/2-tx)/k,y:(H/2-ty)/k,l:Math.log(k)},b={x:cx,y:cy,l:Math.log(kk)},t0=performance.now();dur=dur||600;
  (function step(now){
    const t=Math.min(1,(now-t0)/dur),e=t<.5?4*t*t*t:1-Math.pow(-2*t+2,3)/2;
    k=Math.exp(a.l+(b.l-a.l)*e);tx=W/2-(a.x+(b.x-a.x)*e)*k;ty=H/2-(a.y+(b.y-a.y)*e)*k;render();
    if(t<1)raf=requestAnimationFrame(step);
  })(t0);
}
const home=()=>go(0,0,k0);
const FIT=.5,fit=(n,fr)=>go(n.x,n.y,Math.min(W,H)*(fr||FIT)/n.F);
function zoomAt(f,mx,my){const nk=clampK(k*f);f=nk/k;tx=mx-(mx-tx)*f;ty=my-(my-ty)*f;k=nk;render();}

/* ---- caso: ubicación + cuestiones sospechosas (el panel lateral de la app se mantiene) ---- */
function caseView(n,dur){
  const d=n.parent,kk=clampK(Math.min(W,H)*FIT/d.F),sh=W>560?.2*W/kk:0;
  go(n.x-sh,n.y,kk,dur);
}
function showCase(n){
  sel&&sel.g.classList.remove('sel');edges.forEach(e=>e.g.classList.toggle('hot',e.child===n&&e.d.length===1));
  sel=n;n.g.classList.add('sel');
  det.hidden=false;det.style.animation='none';void det.offsetWidth;det.style.animation='';
  det.querySelector('.t').textContent=n.n+' · prioridad '+n.nivel;
  det.querySelector('.loc').textContent='📍 '+n.ruta.join(' › ');
  det.querySelector('.s').textContent=n.per+' personas · '+n.ex+' · '+n.est;
  const box=$('sig');box.textContent='';
  if(!n.sig.length){const q=document.createElement('div');q.className='sg';q.textContent='Sin señales relevantes en este caso.';box.appendChild(q);}
  n.sig.forEach(s=>{
    const q=document.createElement('div');q.className='sg';
    const b=document.createElement('b'),p=document.createElement('span'),a=document.createElement('span'),t=document.createElement('span');
    p.className='p';p.textContent='+'+s.p;b.textContent=s.t;b.appendChild(p);
    t.textContent=s.x;a.className='a';a.textContent='Podría ser: '+s.a;
    q.append(b,t,a);box.appendChild(q);
  });
  box.scrollTop=0;$('msg').textContent='';
}
function hideDet(){det.hidden=true;sel&&sel.g.classList.remove('sel');edges.forEach(e=>e.g.classList.remove('hot'));sel=null;}
function clickNode(n){
  hideHint();
  if(n.lvl===3){showCase(n);caseView(n);}else{hideDet();fit(n);}
}
function openCase(id){
  try{for(const b of window.parent.document.querySelectorAll('button')){if(b.textContent.trim()==='abrir_'+id){b.click();return;}}}catch(e){}
  $('msg').textContent='Ábrelo desde la cola de casos (derecha).';
}
$('rev').onclick=()=>sel&&openCase(sel.n);
$('x').onclick=hideDet;
$('zin').onclick=()=>go((W/2-tx)/k,(H/2-ty)/k,k*1.7,350);
$('zout').onclick=()=>go((W/2-tx)/k,(H/2-ty)/k,k/1.7,350);
$('zhome').onclick=()=>{hideDet();home();};
$('back').onclick=()=>{
  if(sel){const d=sel.parent;hideDet();fit(d);return;}
  focus&&focus.parent?fit(focus.parent):home();
};
let hinted=false;function hideHint(){if(!hinted){hinted=true;$('hint').style.opacity=0;}}
const ptr=new Map();let moved=false,downN=null,pinch=null;
svg.addEventListener('pointerdown',e=>{
  cancelAnimationFrame(raf);hideHint();try{svg.setPointerCapture(e.pointerId);}catch(_){}
  ptr.set(e.pointerId,{x:e.clientX,y:e.clientY});
  if(ptr.size===1){moved=false;const g=e.target.closest&&e.target.closest('.n');downN=g?g.__n:null;svg.classList.add('drag');}
  else{moved=true;pinch=null;}
});
svg.addEventListener('pointermove',e=>{
  const p=ptr.get(e.pointerId);
  if(!p){hover(e);return;}
  if(ptr.size===1){
    const dx=e.clientX-p.x,dy=e.clientY-p.y;
    if(!moved&&Math.hypot(dx,dy)<5)return;
    moved=true;tx+=dx;ty+=dy;p.x=e.clientX;p.y=e.clientY;tip.style.opacity=0;render();
  }else if(ptr.size===2){
    p.x=e.clientX;p.y=e.clientY;
    const [a,b]=[...ptr.values()],d=Math.hypot(a.x-b.x,a.y-b.y),mx=(a.x+b.x)/2,my=(a.y+b.y)/2,r=svg.getBoundingClientRect();
    if(pinch){zoomAt(d/pinch.d,mx-r.left,my-r.top);tx+=mx-pinch.mx;ty+=my-pinch.my;render();}
    pinch={d,mx,my};
  }
});
function up(e){
  if(!ptr.has(e.pointerId))return;ptr.delete(e.pointerId);pinch=null;
  if(ptr.size===0){svg.classList.remove('drag');if(!moved&&downN&&e.type==='pointerup')clickNode(downN);downN=null;}
}
svg.addEventListener('pointerup',up);svg.addEventListener('pointercancel',up);
svg.addEventListener('wheel',e=>{e.preventDefault();cancelAnimationFrame(raf);hideHint();const d=e.deltaMode===1?e.deltaY*16:e.deltaY,r=svg.getBoundingClientRect();zoomAt(Math.exp(-d*.0016),e.clientX-r.left,e.clientY-r.top);},{passive:false});
svg.addEventListener('dblclick',e=>{if(e.target.closest&&e.target.closest('.n'))return;const r=svg.getBoundingClientRect();zoomAt(1.9,e.clientX-r.left,e.clientY-r.top);});
function hover(e){
  if(e.pointerType==='touch')return;
  const g=e.target.closest&&e.target.closest('.n');
  if(!g||ptr.size){tip.style.opacity=0;return;}
  const r=wrap.getBoundingClientRect();tip.textContent=g.__n.h;tip.style.opacity=1;
  tip.style.left=Math.min(e.clientX-r.left+14,r.width-270)+'px';tip.style.top=(e.clientY-r.top+14)+'px';
}
svg.addEventListener('pointerleave',()=>tip.style.opacity=0);
function layout(){
  const r=wrap.getBoundingClientRect();W=r.width||600;H=r.height||500;
  k0=Math.min(W,H)/(2*ext*1.06);
  if(!ready){ready=true;k=k0;tx=W/2;ty=H/2;}
  render();
}
new ResizeObserver(layout).observe(wrap);layout();
/* si se llega desde la cola de casos: vuelo directo hasta el caso */
if(DATA.foco){
  const n=lv[3].find(c=>c.n===DATA.foco);
  if(n){hideHint();setTimeout(()=>{showCase(n);caseView(n,1500);},450);}
}
</script></body></html>
'''


# Distritos de demostración: los datos sintéticos solo traen provincia. Si algún día el archivo trae una
# columna «distrito», se usa esa; si no, cada caso recibe de forma estable un distrito real de su provincia.
DISTRITOS = {
    "Trujillo": ["Trujillo", "La Esperanza", "El Porvenir", "Huanchaco", "Víctor Larco Herrera"],
    "Ascope": ["Ascope", "Chicama", "Paiján", "Casa Grande"],
    "Chepén": ["Chepén", "Pacanga", "Pueblo Nuevo"],
    "Pacasmayo": ["Pacasmayo", "San Pedro de Lloc", "Guadalupe"],
    "Lima": ["Cercado de Lima", "San Juan de Lurigancho", "Ate", "Comas"],
    "Huaral": ["Huaral", "Chancay", "Aucallama"],
    "Cañete": ["San Vicente de Cañete", "Imperial", "Mala"],
    "Huaura": ["Huacho", "Huaura", "Végueta"],
    "Huancayo": ["Huancayo", "El Tambo", "Chilca"],
    "Tarma": ["Tarma", "Acobamba", "La Unión"],
    "Jauja": ["Jauja", "Marco", "Sausa"],
    "Satipo": ["Satipo", "Mazamari", "Pangoa"],
    "Pasco": ["Chaupimarca", "Yanacancha", "Simón Bolívar"],
    "Oxapampa": ["Oxapampa", "Villa Rica", "Pozuzo"],
    "Daniel Carrión": ["Yanahuanca", "Chacayán", "Paucar"],
    "Arequipa": ["Cayma", "Cerro Colorado", "Yanahuara", "Paucarpata"],
    "Camaná": ["Camaná", "Samuel Pastor", "Ocoña"],
    "Islay": ["Mollendo", "Cocachacra", "Punta de Bombón"],
    "Caylloma": ["Chivay", "Majes", "Cabanaconde"],
}


def distrito_de(r):
    d = getattr(r, "distrito", None)
    if isinstance(d, str) and d.strip():
        return d.strip()
    cat = DISTRITOS.get(r.provincia) or ["Sin distrito"]
    return cat[zlib.crc32(sorted(r.ids)[0].encode()) % len(cat)]


def datos_mapa(foco=None):
    """Departamentos › provincias › distritos › casos. Todo se envía de una vez; el zoom revela cada nivel en el navegador."""
    regs = []
    for z in sorted(D.zona.unique()):
        cs = DF[DF.zona == z]
        al = cs[cs.prioridad >= rc.ALERTA]
        provs = []
        for p in sorted(D[D.zona == z].provincia.unique()):
            sdp, csp = D[D.provincia == p], DF[DF.provincia == p]
            alp = csp[csp.prioridad >= rc.ALERTA]
            por_dist = {}
            for r in csp.head(10).itertuples():
                sig = [dict(t=s["titulo"], x=s["texto"], a=s["alt"], p=int(s["pts"]))
                       for s in r.senales if s["tipo"] != "ia" and s["pts"] > 0]
                dis = distrito_de(r)
                por_dist.setdefault(dis, []).append(dict(
                    n=r.id, pct=int(r.prioridad), exp=int(r.exposicion), nivel=r.nivel, per=int(r.personas),
                    ex=money(r.exposicion), est=r.estado, sig=sig, ruta=[z, p, dis],
                    h=f"{r.id} · prioridad {r.nivel} · {r.personas} personas · {money(r.exposicion)}"))
            dists = [dict(n=dn, pct=max(c["pct"] for c in cc), exp=sum(c["exp"] for c in cc),
                          h=f"{dn} · {len(cc)} casos · prioridad máxima {max(c['pct'] for c in cc)}", cases=cc)
                     for dn, cc in por_dist.items()]
            provs.append(dict(n=p, pct=round(100 * alp.solicitudes.sum() / max(len(sdp), 1)), exp=int(alp.exposicion.sum()),
                              h=f"{p} · {len(alp)} casos con alerta · {money(alp.exposicion.sum())} bajo revisión", dists=dists))
        regs.append(dict(n=z, pct=round(100 * al.solicitudes.sum() / max(len(D[D.zona == z]), 1)), exp=int(al.exposicion.sum()),
                         h=f"{z} · {len(al)} casos con alerta · {money(al.exposicion.sum())} bajo revisión", provs=provs))
    return dict(regs=regs, foco=foco)


def html_mapa():
    foco = ss.get("mapa_foco")
    if foco not in set(DF.id):
        foco = None
    datos = datos_mapa(foco)
    # el contador hace que «Ubicar» vuelva a lanzar el vuelo aunque se elija el mismo caso otra vez
    return MAPA_HTML.replace("__DATA__", json.dumps(datos, ensure_ascii=False).replace("</", "<\\/")) + f"<!--{ss.get('mapa_n', 0)}-->"


def p_inicio():
    st.markdown('<span class="eyebrow">Resumen general</span>', unsafe_allow_html=True)
    st.markdown('<div class="hero-t">Monitoreo de alertas</div>', unsafe_allow_html=True)
    pend = DF[(DF.estado == "Pendiente") & (DF.prioridad >= rc.ALERTA)]
    alta = pend[pend.nivel == "Alta"]
    if len(pend):
        t = pend.iloc[0]
        res = (f"Tienes <b>{len(pend)} casos pendientes</b> ({len(alta)} urgentes). "
               f"El principal es <b>{t.id}</b>: {t.personas} personas y {money(t.exposicion)} por revisar.")
    else:
        res = "No quedan casos pendientes de prioridad media o alta."
    st.markdown(f'<div class="sub">{res}</div>', unsafe_allow_html=True)

    activos = DF[(DF.prioridad >= rc.ALERTA) & (DF.estado != "Relación legítima")]
    c = st.columns(4)
    kpi(c[0], "Solicitudes", f"{len(D):,}", f"{D.id_persona.nunique():,} personas", C["lila"])
    kpi(c[1], "Grupos detectados", R["redes"], f"{len(DF)} con señales por revisar", C["celeste"])
    kpi(c[2], "Pendientes", len(pend), f"{len(alta)} de prioridad alta", C["rojo"])
    kpi(c[3], "Monto bajo revisión", money(activos.exposicion.sum()), "No es pérdida confirmada", C["amarillo"])
    st.write("")

    izq, der = st.columns([1.55, 1], gap="large")
    with izq:
        sec("Mapa de riesgo", "Toca un círculo para acercar: Departamento › Provincia › Distrito › Caso.")
        components.html(html_mapa(), height=540)
        for cid in DF.id:                      # botones ocultos: el mapa los pulsa para abrir un caso
            st.button(f"abrir_{cid}", key=f"go_{cid}", on_click=abrir, args=(cid,))

    with der:
        cobertura = cand[cand.id.isin(PLAN)].exposicion.sum() / max(cand.exposicion.sum(), 1)
        sec("Prioridades para hoy",
            f"Plan de {ss.horas} h: <b>{len(PLAN)} casos</b> · cubre {round(100 * cobertura)}% del monto en alerta.")
        for r in cand.head(6).itertuples():
            a, b1, b2 = st.columns([2.55, .85, .85])
            hoy = '<span class="tag tag-hoy">Hoy</span>' if r.hoy else ""
            borde = NIVEL_COL.get(r.nivel, C["lila"])
            a.markdown(
                f'<div class="qcard" style="border-left-color:{borde}">'
                f'<div class="qcard-top"><span class="qcard-id">{r.id}</span>'
                f'<span>{badge(r.nivel)}{hoy}</span></div>'
                f'<div class="qcard-meta">{r.personas} personas · {money(r.exposicion)} · {r.estado}</div></div>',
                unsafe_allow_html=True)
            b1.button("Ubicar", key=f"cola_{r.id}", on_click=ubicar, args=(r.id,), use_container_width=True)
            b2.button("Abrir", key=f"open_{r.id}", on_click=abrir, args=(r.id,), use_container_width=True)
        if cand.empty:
            st.info("No quedan casos por revisar.")

    st.write("")
    a, b = st.columns([1, 1.7], gap="large")
    with a:
        with st.container(border=True):
            sec("Casos por prioridad", "Distribución total del portafolio analizado")
            cnt = DF.nivel.value_counts().reindex(["Alta", "Media", "Baja"], fill_value=0)
            fig = go.Figure(go.Pie(labels=cnt.index, values=cnt.values, hole=.64, sort=False, textinfo="value",
                                   marker=dict(colors=[NIVEL_COL[n] for n in cnt.index], line=dict(color="#110e24", width=2))))
            fig.add_annotation(text=f"<b>{cnt.sum()}</b><br>casos", showarrow=False, font=dict(size=18))
            st.plotly_chart(tema(fig, 285), use_container_width=True)
    with b:
        with st.container(border=True):
            sec("Alertas por día", "Solicitudes vinculadas según nivel de prioridad")
            fig = go.Figure()
            for n in ("Alta", "Media", "Baja"):
                fig.add_bar(x=S.dia, y=S[f"vinculadas_{n}"], name=n, marker_color=NIVEL_COL[n])
            fig.update_layout(barmode="stack", yaxis_title="Solicitudes")
            st.plotly_chart(tema(fig, 285), use_container_width=True)


# ================================================================== 2. CASOS
def p_inv():
    titulo("Casos", "Haz clic en una fila para ver por qué se marcó y revisar sus conexiones.")
    with st.container(border=True):
        f = st.columns([1.0, 1.15, 1.15, 1.25, 1.25])
        prio = f[0].multiselect("Prioridad", ["Alta", "Media", "Baja"], default=["Alta", "Media", "Baja"])
        est = f[1].multiselect("Estado", ESTADOS, default=ESTADOS)
        tip = f[2].multiselect("Qué comparten", TIPOS_CONEXION, default=[])
        lo, hi = DF.f_ini.min().date(), DF.f_fin.max().date()
        rango = f[3].date_input("Fechas", value=(lo, hi), min_value=lo, max_value=hi)
        emin, emax = int(DF.exposicion.min()), int(DF.exposicion.max())
        exp = f[4].slider("Monto (S/)", emin, emax, (emin, emax), step=500) if emin < emax else (emin, emax)
        orden = st.selectbox("Ordenar por", ["Orden sugerido", "Mayor monto", "Mayor prioridad", "Más reciente"])

    m = DF.nivel.isin(prio) & DF.estado.isin(est) & DF.exposicion.between(*exp)
    if tip:
        m &= DF.tipos.map(lambda t: any(x in t for x in tip))
    if isinstance(rango, (tuple, list)) and len(rango) == 2:
        m &= (DF.f_fin.dt.date >= rango[0]) & (DF.f_ini.dt.date <= rango[1])
    col = {"Orden sugerido": "indice", "Mayor monto": "exposicion", "Mayor prioridad": "prioridad",
           "Más reciente": "f_fin"}[orden]
    v = DF[m].sort_values(col, ascending=False).reset_index(drop=True)

    c = st.columns(4)
    kpi(c[0], "Casos mostrados", len(v), f"de {len(DF)} en total", C["lila"])
    kpi(c[1], "Solicitudes", int(v.solicitudes.sum()), f"{int(v.personas.sum())} personas", C["celeste"])
    kpi(c[2], "Monto por revisar", money(v.exposicion.sum()), "No es pérdida confirmada", C["amarillo"])
    kpi(c[3], "En el plan de hoy", int(v.hoy.sum()), f"según {ss.horas} h disponibles", C["verde"])
    st.write("")
    if v.empty:
        st.info("No hay casos con esos filtros. Prueba ampliando la prioridad o las fechas.")
        return
    t = pd.DataFrame({"Caso": v.id, "Solicitudes": v.solicitudes, "Personas": v.personas, "Negocios": v.negocios,
                      "Alertas": v.n_senales, "Monto": v.exposicion, "Prioridad": v.nivel,
                      "Nivel (0-100)": v.prioridad, "Estado": v.estado, "Hoy": v.hoy.map({True: "Sí", False: ""})})
    ev = st.dataframe(t, hide_index=True, use_container_width=True, on_select="rerun", selection_mode="single-row",
                      key="tabla_inv", height=min(60 + 35 * len(t), 540),
                      column_config={"Nivel (0-100)": st.column_config.ProgressColumn("Nivel (0-100)", format="%d", min_value=0, max_value=100),
                                     "Monto": st.column_config.NumberColumn("Monto", format="S/ %d")})
    fila = seleccion(ev)
    if fila:
        abrir(v.iloc[fila[0]].id)
        st.rerun()
    st.caption("El nivel (0 a 100) solo ordena qué revisar primero; los casos bajos suelen ser familias o negocios normales.")
    if ROL != "Jurado":
        st.download_button("Descargar lista (CSV)", t.to_csv(index=False).encode("utf-8"),
                           file_name="redshield_casos.csv", mime="text/csv")


# ================================================================== 3. DETALLE DEL CASO
def dibujar(r, foco, mostrar_sol, por_comunidad, hojas, casos_rel=True):
    ids = {f"persona:{p}" for p in r.ids}
    sup = R["sup"]
    com = rc.comunidades_caso(G, [n for n in r.nodos if n not in sup]) if por_comunidad else {}

    def k(n):
        return sum(1 for x in G.neighbors(n) if x in ids)

    mostrar = [n for n in r.nodos if G.nodes[n]["tipo"] == "persona" or n in sup or hojas or n == foco
               or k(n) >= 2 or G.degree(n) >= 2]
    vec = (set(G.neighbors(foco)) | {foco}) if foco else None
    net = Network(height="560px", width="100%", bgcolor="#0b091c", font_color="#f4f3ff", cdn_resources="in_line")
    net.set_options(OPC_GRAFO)
    for n in mostrar:
        a = G.nodes[n]
        t = a["tipo"]
        col, forma = ESTILO[t]
        if t == "persona" and por_comunidad:
            col = COM_COL[com.get(n, 0) % len(COM_COL)]
        puente = t == "persona" and a["valor"] in r.brid
        if n in sup:
            col = C["gris"]
        op = 1 if vec is None or n in vec else .2
        kk = k(n)
        net.add_node(n, label=rc.etiqueta_nodo(a), shape=forma,
                     size=(26 if puente else 16) if t == "persona" else 14 + 6 * min(kk, 8),
                     color={"background": rgba(col, op), "border": rgba(C["rojo"] if puente else "#ffffff", op)},
                     borderWidth=4 if (puente or n == foco) else 1.5,
                     shapeProperties={"borderDashes": [4, 4] if n in sup else False},
                     title=(f"{rc.ETQ_TIPO[t]}: {rc.etiqueta_nodo(a)}" + ("" if t == "persona" else f" · {kk} persona(s) aquí")
                            + (" · persona que une grupos" if puente else "") + (" · punto común excluido" if n in sup else "")))
    shown = set(mostrar)
    for u, v, dd in G.subgraph(shown).edges(data=True):
        enf = vec is None or u == foco or v == foco
        if dd["rel"] == "ref":
            net.add_edge(u, v, color=rgba(C["lila"], .95 if enf else .12), dashes=True, width=2.2)
        elif dd["rel"] == "declara":
            net.add_edge(u, v, color=rgba(C["lila"], .6 if enf else .1), width=1.6)
        else:
            net.add_edge(u, v, color=rgba("#ffffff", .34 if enf else .06), width=1.4, dashes=(u in sup or v in sup))
    if casos_rel:
        info = DF.set_index("id")
        yo = info.loc[r.id]
        net.add_node(f"caso:{r.id}", label=f"{r.id}\n{int(yo.prioridad)} pts", shape="circle", size=36, borderWidth=3,
                     color={"background": rgba(C["blanco"], .95), "border": rgba(NIVEL_COL[yo.nivel], 1)},
                     font={"color": "#0b0a14", "size": 14},
                     title=f"Caso {r.id} · prioridad {yo.nivel} · {int(yo.personas)} personas · {money(yo.exposicion)}")
        for n in mostrar:
            if G.nodes[n]["tipo"] == "persona":
                net.add_edge(f"caso:{r.id}", n, color=rgba(C["blanco"], .3 if vec is None or n in vec else .06), dashes=True, width=1.2)
        for n in mostrar:
            for cid in sorted(R["nodo_casos"].get(n, set()) - {r.id}):
                if cid not in info.index:
                    continue
                cn, c_ = f"caso:{cid}", info.loc[cid]
                op = 1 if vec is None or n in vec else .2
                if cn not in net.node_ids:
                    net.add_node(cn, label=f"{cid}\n{int(c_.prioridad)} pts", shape="circle", size=30, borderWidth=2,
                                 color={"background": rgba(C["blanco"], .95 * op), "border": rgba(C["lila"], op)},
                                 font={"color": "#0b0a14", "size": 13},
                                 title=f"Caso {cid} · prioridad {c_.nivel} · {int(c_.personas)} personas · {money(c_.exposicion)}")
                net.add_edge(n, cn, color=rgba(C["blanco"], .8 * op), dashes=True, width=2,
                             title=f"{etq(n)} también aparece en {cid}")
    if mostrar_sol:
        for s in D[D.id_persona.isin(r.ids)].itertuples():
            sid = f"sol:{s.id_solicitud}"
            net.add_node(sid, label=str(s.id_solicitud), shape="dot", size=8, color=rgba("#ffffff", .85),
                         title=f"Solicitud {s.id_solicitud} · {money(s.monto)} · {s.fecha:%d/%m %H:%M}", font={"size": 9})
            net.add_edge(f"persona:{s.id_persona}", sid, color=rgba("#ffffff", .22), width=1)
    components.html(net.generate_html(), height=580)


def fila_info(a, b):
    return f'<div class="fila"><span>{a}</span><span>{b}</span></div>'


def p_red():
    if ss.caso not in set(DF.id):
        ss.caso = DF.id.iloc[0]
    ids = list(DF.id)
    top = st.columns([1.15, 3, 1.2])
    top[0].button("← Volver a Casos", key="volver", on_click=ir, args=("Casos",), use_container_width=True)
    sel = top[1].selectbox("Seleccionar caso", ids, index=ids.index(ss.caso), label_visibility="collapsed",
                           format_func=lambda c: f"{c} · prioridad {DF.set_index('id').at[c, 'nivel']} · "
                                                 f"{money(DF.set_index('id').at[c, 'exposicion'])}")
    ss.caso = sel
    r = DF.set_index("id").loc[sel]
    r = r.rename("x")
    r.id = sel
    ss.t0.setdefault(sel, time.time())
    estado = r["estado"]
    st.markdown(f'<div class="card" style="padding:14px 20px"><span style="font-size:1.45rem;font-weight:800">{sel}</span> '
                f'{badge(r["nivel"])} <span class="tag">{estado}</span> '
                f'<span class="muted" style="margin-left:10px">{r["personas"]} personas · {r["negocios"]} negocios · '
                f'{r["solicitudes"]} solicitudes · {money(r["exposicion"])} · {r["provincia"]} ({r["zona"]})</span></div>',
                unsafe_allow_html=True)

    h = st.columns(4)
    kpi(h[0], "Personas enlace", len(r["brid"]), "unen grupos distintos" if r["brid"] else "ninguna detectada", C["rojo"])
    kpi(h[1], "Subgrupos", r["comunidades"], "grupos dentro del caso", C["lila"])
    kpi(h[2], "Distancia máxima", f"{r['saltos']} pasos", "entre dos personas", C["celeste"])
    kpi(h[3], "Puntos comunes excluidos", r["n_ctx"], "ej. cabinas o asesores", C["gris"])
    st.write("")

    izq, der = st.columns([1.8, 1], gap="large")
    caso = types_ns(r, sel)
    with izq:
        sec("1. Mapa de conexiones", "Acércate o elige un elemento para ver con quién se relaciona.")
        o = st.columns([2.1, 1, 1.05, 1.05, 1])
        nodos_sel = ["Ninguna"] + sorted(r["nodos"], key=lambda n: (G.nodes[n]["tipo"] != "persona", etq(n)))
        foco = o[0].selectbox("Enfocar elemento", nodos_sel, format_func=lambda n: n if n == "Ninguna" else etq(n))
        m_sol = o[1].toggle("Solicitudes", value=False, disabled=ROL == "Jurado",
                            help="Solo personal autorizado." if ROL == "Jurado" else "Muestra cada solicitud individual.")
        m_com = o[2].toggle("Subgrupos", value=False, help="Colorea a las personas según el subgrupo al que pertenecen.")
        m_hoj = o[3].toggle("Datos únicos", value=False, help="Muestra también datos que no se comparten.")
        m_cas = o[4].toggle("Otros casos", value=True, help="Muestra otros casos que comparten algún dato con este.")
        dibujar(caso, None if foco == "Ninguna" else foco, m_sol, m_com, m_hoj, m_cas)
        st.markdown('<div class="leyenda">' + "".join(
            f'<span><span style="color:{ESTILO[t][0]}">●</span> {rc.ETQ_TIPO[t]}</span>' for t in ESTILO)
            + f'<span><span style="color:{C["rojo"]}">◎</span> Persona enlace</span>'
            f'<span><span style="color:{C["gris"]}">●</span> Punto común excluido</span>'
            f'<span><span style="color:{C["blanco"]}">⬤</span> Caso</span>'
            '<span>┅ Referencia</span></div>', unsafe_allow_html=True)

        if foco != "Ninguna":
            st.markdown(f"##### Conexiones de {etq(foco)}")
            vec = [{"Tipo": rc.ETQ_TIPO[G.nodes[x]["tipo"]], "Dato": rc.etiqueta_nodo(G.nodes[x]),
                    "Relación": {"usa": "usa", "declara": "declara", "ref": "se refieren"}[G.edges[foco, x]["rel"]],
                    "Caso": R["persona_caso"].get(G.nodes[x]["valor"], "—") if G.nodes[x]["tipo"] == "persona" else "—"}
                   for x in G.neighbors(foco)]
            st.dataframe(pd.DataFrame(vec), hide_index=True, use_container_width=True)
            otros = sorted(R["nodo_casos"].get(foco, set()) - {sel})
            if otros:
                st.markdown("También aparece en:")
                cc = st.columns(min(len(otros), 5))
                for i, c_ in enumerate(otros):
                    cc[i % len(cc)].button(f"Abrir {c_}", key=f"ent_{c_}", on_click=abrir, args=(c_,), use_container_width=True)
            if foco in R["sup"]:
                st.info("Este elemento lo usan muchas personas en distintos días (ej. cabina de internet o asesor). Por eso no se usa para unirlas en un mismo caso.")

        with st.expander("Personas clave y puntos comunes"):
            if r["brid"]:
                for p, cs in r["brid"].items():
                    st.write(f"**Persona enlace {p}**: " + (f"conecta este caso con {', '.join(cs)}." if cs
                                                        else "une dos subgrupos dentro de este caso."))
            else:
                st.write("No hay personas enlace en este caso.")
            sups = [n for n in r["nodos"] if n in R["sup"]]
            for n in sups:
                a = G.nodes[n]
                st.write(f"**Punto común {etq(n)}**: usado por {G.degree(n)} personas en "
                         f"{round((a['fmax'] - a['fmin']).total_seconds() / 86400)} días (posible cabina o asesor).")
            per_tbl = R["per"][R["per"].Caso == sel].drop(columns="Caso").sort_values("Centralidad (%)", ascending=False).rename(
                columns={"Elementos compartidos": "Datos compartidos", "Conexiones directas": "Contactos directos",
                         "Conexiones indirectas": "Contactos indirectos", "Nodo de enlace": "¿Enlace clave?",
                         "Centralidad (%)": "Peso en la red (%)"})
            st.dataframe(per_tbl, hide_index=True, use_container_width=True)
        if ROL != "Jurado":
            with st.expander("Ver solicitudes del caso"):
                vista = D[D.id_persona.isin(r["ids"])].sort_values("fecha")[["id_solicitud", "id_persona", "id_negocio", "fecha", "monto",
                                                                               "dispositivo", "telefono", "direccion", "ip", "correo"]].copy()
                vista["telefono"] = vista.telefono.map(lambda x: rc.mask_tel(x) if pd.notna(x) else x)
                vista["direccion"] = vista.direccion.map(lambda x: rc.mask_dir(x) if pd.notna(x) else x)
                vista["ip"] = vista.ip.map(lambda x: rc.mask_ip(x) if pd.notna(x) else x)
                vista["correo"] = vista.correo.map(lambda x: rc.mask_mail(x) if pd.notna(x) else x)
                st.dataframe(vista, hide_index=True, use_container_width=True)
                st.download_button("Descargar solicitudes (CSV)", vista.to_csv(index=False).encode("utf-8"),
                                   file_name=f"{sel}.csv", mime="text/csv")

    with der:
        sen = sorted([s for s in r["senales"] if s["pts"] > 0], key=lambda s: -s["pts"])
        tipos = {}
        for n in r["nodos"]:
            tipos[G.nodes[n]["tipo"]] = tipos.get(G.nodes[n]["tipo"], 0) + 1
        ent = " · ".join(f"{v} {rc.ETQ_TIPO[k].lower()}{'s' if v > 1 and k != 'ip' else ''}" for k, v in tipos.items())
        alts = []
        for s in sen:
            if s["alt"] not in alts and s["tipo"] != "ia":
                alts.append(s["alt"])
        motivo = "; ".join(s["texto"][0].lower() + s["texto"][1:] for s in sen[:2]) or "sin alertas relevantes"
        sec("Resumen simple")
        st.markdown('<div class="card">'
                    + fila_info("Cómo se conectan", r["ruta_txt"] or "—")
                    + fila_info("Pasos de separación", r["saltos"])
                    + fila_info("Qué incluye", ent)
                    + fila_info("Actividad", f"{r['solicitudes']} solicitudes · {r['f_ini']:%d/%m} al {r['f_fin']:%d/%m}")
                    + fila_info("Motivo principal", motivo)
                    + fila_info("Posible razón normal", " · ".join(alts[:2]) or "—") + '</div>', unsafe_allow_html=True)

        sec("2. ¿Por qué se marcó?", "Cada tarjeta es una pista, no una acusación.")
        for s in sen:
            t_ev, x_ev, a_ev = texto_claro(s)
            st.markdown(f'<div class="ev" style="border-left-color:{REL_COL[s["rel"]]}"><b>{t_ev}</b> '
                        f'<span class="tag" style="border-color:{REL_COL[s["rel"]]}">{s["rel"]}</span>'
                        f'<div class="ev-desc">{x_ev}</div>'
                        f'<div class="ev-alt">Podría ser normal: {a_ev}</div></div>', unsafe_allow_html=True)

        sec("3. En pocas palabras")
        st.markdown(f'<div class="card">{r["explicacion"]}</div>', unsafe_allow_html=True)

        sec("4. Tu decisión")
        with st.container(border=True):
            st.text_area("Nota de revisión (qué verificaste)", key=f"nota_{sel}", height=80,
                         value="" if ROL == "Jurado" else next((e["detalle"] for e in reversed(ss.log) if e["caso"] == sel
                                     and e["accion"] in ESTADOS and e.get("fuente") == ss.fuente_id), ""), disabled=ROL == "Jurado")
            b = st.columns(3)
            opciones_dec = [("✓ Es normal", "Relación legítima"),
                            ("🔍 En revisión", "En investigación"),
                            ("⚠️ Escalar", "Requiere escalamiento")]
            for c_, (etq_btn, acc) in zip(b, opciones_dec):
                c_.button(etq_btn, key=f"dec_{acc}", on_click=decidir, args=(sel, acc), use_container_width=True,
                          disabled=ROL == "Jurado", type="primary" if estado == acc else "secondary")
            with st.expander("Agregar dato adicional"):
                st.text_input("Describe lo encontrado", key=f"evid_{sel}", disabled=ROL == "Jurado")
                st.button("Guardar nota", key="b_evid", on_click=agregar_evidencia, args=(sel,), disabled=ROL == "Jurado")
            hist = [] if ROL == "Jurado" else [e for e in ss.log if e["caso"] == sel and e.get("fuente") == ss.fuente_id]
            if hist:
                st.dataframe(pd.DataFrame(hist)[["ts", "usuario", "accion", "detalle"]].rename(
                    columns={"ts": "Fecha", "usuario": "Responsable", "accion": "Decisión", "detalle": "Nota"}).iloc[::-1],
                    hide_index=True, use_container_width=True)
            if ROL == "Jurado":
                st.caption("Modo solo lectura: solo el personal autorizado puede guardar decisiones.")
            st.caption("RedShield nunca rechaza ni bloquea solicitudes automáticamente.")


def types_ns(r, sel):
    """Adapta la fila del caso para dibujar (acceso por atributo)."""
    class Caso:
        pass
    c = Caso()
    c.ids, c.nodos, c.brid, c.id = list(r["ids"]), list(r["nodos"]), r["brid"], sel
    return c


# ================================================================== 4. EVOLUCIÓN
def p_temporal():
    titulo("Evolución en el tiempo", "Mira si las conexiones crecen de golpe o siguen un ritmo normal.")
    n = st.slider("Comparar los últimos días", 3, 14, 7)
    fin = S.dia.max()
    a0 = fin - pd.Timedelta(days=n - 1)
    b0 = a0 - pd.Timedelta(days=n)
    A, B = S[S.dia >= a0], S[(S.dia >= b0) & (S.dia < a0)]
    ini = DF.f_ini.dt.normalize()

    def nuevos(lo, hi):
        return DF[(ini >= lo) & (ini <= hi) & (DF.prioridad >= rc.ALERTA)]
    NA, NB = nuevos(a0, fin), nuevos(b0, a0 - pd.Timedelta(days=1))
    c = st.columns(4)
    c[0].metric("Solicitudes", int(A.solicitudes.sum()), int(A.solicitudes.sum() - B.solicitudes.sum()), delta_color="off")
    c[1].metric("Nuevas conexiones", int(A.nuevas_conexiones.sum()), int(A.nuevas_conexiones.sum() - B.nuevas_conexiones.sum()), delta_color="off")
    c[2].metric("Casos nuevos", len(NA), len(NA) - len(NB), delta_color="off")
    c[3].metric("Monto nuevo en alerta", money(NA.exposicion.sum()), int(NA.exposicion.sum() - NB.exposicion.sum()), delta_color="off")
    st.caption(f"Últimos {n} días ({a0:%d/%m} al {fin:%d/%m}) frente a los {n} días previos ({b0:%d/%m} al {(a0 - pd.Timedelta(days=1)):%d/%m}).")

    izq, der = st.columns(2, gap="large")
    with izq:
        with st.container(border=True):
            sec("Solicitudes y conexiones por día")
            fig = go.Figure()
            fig.add_bar(x=S.dia, y=S.solicitudes, name="Solicitudes", marker_color=rgba(C["lila"], .75))
            fig.add_scatter(x=S.dia, y=S.nuevas_conexiones, name="Nuevas conexiones", mode="lines+markers",
                            line=dict(color=C["amarillo"], width=3))
            st.plotly_chart(tema(fig, 310), use_container_width=True)
    with der:
        with st.container(border=True):
            sec("Personas conectadas (acumulado)")
            fig = go.Figure(go.Scatter(x=S.dia, y=S.entidades_conectadas, mode="lines", fill="tozeroy",
                                       line=dict(color=C["celeste"], width=3), fillcolor=rgba(C["celeste"], .22)))
            st.plotly_chart(tema(fig, 310), use_container_width=True)

    izq, der = st.columns([1, 1.3], gap="large")
    with izq:
        sec(f"Últimos {min(7, len(S))} días")
        t = S.tail(7)[["dia", "solicitudes", "nuevas_conexiones"]].copy()
        t["dia"] = t.dia.dt.strftime("%a %d/%m")
        st.dataframe(t.rename(columns={"dia": "Día", "solicitudes": "Solicitudes", "nuevas_conexiones": "Nuevas conexiones"}),
                     hide_index=True, use_container_width=True)
        sec("Solicitudes muy seguidas", "Grupos con 4 o más solicitudes en menos de 3 días")
        rf = DF[DF.rafaga >= 4].sort_values("rafaga_ini", ascending=False)
        if rf.empty:
            st.write("No hubo concentraciones rápidas en menos de 3 días.")
        else:
            st.dataframe(pd.DataFrame({"Caso": rf.id, "Solicitudes en 72 h": rf.rafaga, "Inicio": rf.rafaga_ini.dt.strftime("%d/%m %H:%M"),
                                       "Prioridad": rf.nivel}), hide_index=True, use_container_width=True)
    with der:
        with st.container(border=True):
            sec("Cómo creció cada grupo", "Cantidad acumulada de personas en los casos principales")
            defecto = list(DF[DF.prioridad >= rc.ALERTA].id.head(4))
            sel = st.multiselect("Casos a comparar", list(DF.id), default=defecto)
            primero = D.groupby("id_persona").fecha.min().dt.normalize()
            fig = go.Figure()
            for i, cid in enumerate(sel):
                s = primero[DF.set_index("id").at[cid, "ids"]].value_counts().sort_index().cumsum()
                fig.add_scatter(x=s.index, y=s.values, name=cid, mode="lines+markers", line=dict(shape="hv", width=3, color=COM_COL[i % 6]))
            fig.update_layout(yaxis_title="Personas")
            st.plotly_chart(tema(fig, 310), use_container_width=True)


# ================================================================== 5. EFECTIVIDAD
def p_eval():
    titulo("¿Qué tan bien funciona?", "Resultados sobre casos simulados para verificar cuántos riesgos reales detecta sin generar falsas alarmas.")
    ev = R["ev"]
    reg = [e for e in ss.log if e.get("fuente") == ss.fuente_id and e["accion"] in ESTADOS and e.get("segundos") is not None]
    seg = pd.Series([e["segundos"] for e in reg]).median() if reg else None
    tiempo = (f"{seg / 60:.1f} min", f"promedio en {len(reg)} revisiones") if reg else \
        ("Sin mediciones", "se calcula al revisar casos")
    if ev is None:
        st.markdown('<div class="pend"><b>Sin resultados de prueba.</b> El archivo subido no indica qué casos eran reales o normales '
                    '(columna <i>etiqueta</i>), por eso no se muestran porcentajes estimados.</div>', unsafe_allow_html=True)
        c = st.columns(5)
        for col_, t in zip(c, ["Aciertos en alertas", "Casos detectados", "Falsas alarmas", "Frente a regla simple"]):
            kpi(col_, t, "—", "requiere datos etiquetados", C["gris"])
        kpi(c[4], "Tiempo por caso", tiempo[0], tiempo[1], C["lila"])
    else:
        st.markdown('<div class="pend">Prueba realizada con datos simulados que incluyen familias y cabinas de internet para comprobar que no se generen falsas alarmas.</div>',
                    unsafe_allow_html=True)
        st.write("")
        T = ev["tabla"].set_index("Método")
        rs, sql = T.loc["RedShield completo"], T.loc["Consulta SQL (dispositivo o teléfono compartido)"]
        c = st.columns(5)
        kpi(c[0], "Aciertos en alertas", f"{rs['Precisión (%)']}%", f"{rs['Verdaderos positivos']} de {rs['Alertas']} alertas eran riesgo", C["verde"])
        kpi(c[1], "Casos detectados", f"{rs['Recall (%)']}%", f"{rs['Verdaderos positivos']} de {ev['fraudes']} riesgos simulados", C["celeste"])
        kpi(c[2], "Falsas alarmas", int(rs["Falsos positivos"]), f"regla básica: {int(sql['Falsos positivos'])}", C["amarillo"])
        kpi(c[3], "Tiempo por caso", tiempo[0], tiempo[1], C["lila"])
        kpi(c[4], "Menos error vs regla simple", f"+{int(rs['Precisión (%)'] - sql['Precisión (%)'])} pts", "más aciertos al alertar", C["naranja"])
        st.write("")

        nombres_simples = {
            "Consulta SQL (dispositivo o teléfono compartido)": "Búsqueda básica",
            "Reglas por umbral (3+ personas por elemento)": "Regla fija (3+)",
            "RedShield sin señales temporales": "RedShield (sin fechas)",
            "RedShield completo": "RedShield completo",
        }
        T_vis = T.copy()
        T_vis.index = [nombres_simples.get(x, x) for x in T_vis.index]

        izq, der = st.columns([1.45, 1], gap="large")
        with izq:
            with st.container(border=True):
                sec("Comparación con métodos simples", "Más alto es mejor: evita revisar clientes normales por error.")
                fig = go.Figure()
                fig.add_bar(x=T_vis.index, y=T_vis["Precisión (%)"], name="Aciertos (%)", marker_color=C["lila"])
                fig.add_bar(x=T_vis.index, y=T_vis["Recall (%)"], name="Detectados (%)", marker_color=C["celeste"])
                fig.update_layout(barmode="group", yaxis_range=[0, 100])
                fig.update_xaxes(tickangle=-10)
                st.plotly_chart(tema(fig, 330), use_container_width=True)
        with der:
            with st.container(border=True):
                sec("Aciertos y errores", "Resumen de personas marcadas vs. reales")
                cf = ev["conf"]
                z = [[cf["tp"], cf["fn"]], [cf["fp"], cf["tn"]]]
                zc = [[cf["tp"] / max(cf["tp"] + cf["fn"], 1), cf["fn"] / max(cf["tp"] + cf["fn"], 1)],
                      [cf["fp"] / max(cf["fp"] + cf["tn"], 1), cf["tn"] / max(cf["fp"] + cf["tn"], 1)]]
                fig = go.Figure(go.Heatmap(z=zc, x=["Con alerta", "Sin alerta"], y=["Riesgo simulado", "Cliente normal"], text=z,
                                           texttemplate="%{text}", textfont=dict(size=22), showscale=False,
                                           colorscale=[[0, "#191634"], [1, "#8f7bff"]], xgap=4, ygap=4))
                fig.update_yaxes(autorange="reversed")
                st.plotly_chart(tema(fig, 330), use_container_width=True)

        with st.expander("Ver detalle técnico y casos donde falló"):
            tbl = ev["tabla"].copy()
            tbl["Método"] = tbl["Método"].map(lambda x: nombres_simples.get(x, x))
            tbl = tbl.rename(columns={"Verdaderos positivos": "Aciertos", "Falsos positivos": "Falsas alarmas",
                                      "Falsos negativos": "No detectados", "Precisión (%)": "Aciertos (%)",
                                      "Recall (%)": "Detectados (%)"})
            st.dataframe(tbl, hide_index=True, use_container_width=True)
            if ev["fallos"] is not None:
                st.markdown("**Casos difíciles o no detectados**")
                st.dataframe(ev["fallos"].rename(columns={"Qué era": "Descripción"}), hide_index=True, use_container_width=True)

    with st.expander("Historial de decisiones y ajuste automático"):
        dec = [e for e in ss.log if e.get("fuente") == ss.fuente_id and e["accion"] in ESTADOS]
        if not dec:
            st.caption("Aún no hay decisiones registradas en esta sesión.")
        else:
            ultimo = {e["caso"]: e["accion"] for e in dec}
            alertas = [c for c in ultimo if c in set(DF[DF.prioridad >= rc.ALERTA].id)]
            desc = sum(1 for c in alertas if ultimo[c] == "Relación legítima")
            c = st.columns(2)
            kpi(c[0], "Casos revisados", len(ultimo), f"{len(dec)} acciones registradas", C["lila"])
            kpi(c[1], "Descartados como normales", f"{desc} de {len(alertas)}" if alertas else "—", "de las alertas revisadas", C["verde"])
            if ROL != "Jurado":
                st.dataframe(pd.DataFrame(dec)[["ts", "usuario", "caso", "accion", "detalle", "segundos"]].iloc[::-1].rename(
                    columns={"ts": "Fecha", "usuario": "Responsable", "caso": "Caso", "accion": "Decisión", "detalle": "Nota",
                             "segundos": "Segundos"}), hide_index=True, use_container_width=True)
        if PESOS:
            tc = pd.DataFrame([dict(Señal=k.capitalize(), Revisiones=v["n"], Normales=v["legitimas"], Escalados=v["escaladas"],
                                    Ajuste=v["mult"],
                                    Estado="Activo" if v["aplica"] else f"Faltan {rc.MIN_CALIB - v['n']} revisiones")
                               for k, v in sorted(PESOS.items())])
            st.dataframe(tc, hide_index=True, use_container_width=True)
            st.caption("Si el equipo marca seguido un tipo de alerta como normal, su peso baja automáticamente al activar «Aprender de tus revisiones».")


# ================================================================== 6. DATOS Y CONTROL
def p_datos():
    titulo("Datos y control", "Carga de archivos, calidad de información, permisos por rol y privacidad.")
    nombres = TABS_DATOS[ROL]
    tabs = dict(zip(nombres, st.tabs(nombres)))
    if "Subir archivo" in tabs:
        with tabs["Subir archivo"]:
            st.markdown("Sube un archivo CSV o Excel para analizarlo con RedShield.")
            st.caption("Columnas obligatorias: " + ", ".join(rc.REQUERIDAS) + ".")
            st.download_button("Descargar plantilla CSV", rc.PLANTILLA.to_csv(index=False).encode("utf-8"),
                               file_name="plantilla_redshield.csv", mime="text/csv")
            f = st.file_uploader("Archivo CSV o Excel", type=["csv", "xlsx"])
            if f is not None:
                try:
                    raw = (pd.read_csv(f, dtype=str) if f.name.lower().endswith(".csv") else pd.read_excel(f, dtype=str))
                except Exception as ex:
                    st.error(f"No se pudo leer el archivo: {ex}")
                else:
                    limpio, refs_i, rep = rc.validar(raw)
                    st.dataframe(pd.DataFrame(rep, columns=["Revisión", "Resultado", "Estado"]), hide_index=True, use_container_width=True)
                    if limpio is None:
                        st.error("Corrige los errores indicados y vuelve a subir el archivo.")
                    elif ROL == "Supervisor" and st.button("Analizar este archivo", type="primary"):
                        ss.datos_import = dict(sols=limpio, refs=refs_i, nombre=f.name)
                        ss.importaciones.append(dict(fecha=datetime.now().strftime("%Y-%m-%d %H:%M:%S"), usuario=ss.usuario,
                                                     archivo=f.name, filas=len(limpio), estado="Aplicado"))
                        ss.foco = ss.caso = None
                        st.rerun()
            if imp and st.button("Volver a los datos de prueba"):
                ss.pop("datos_import", None)
                ss.caso = None
                st.rerun()
    if "Calidad" in tabs:
        with tabs["Calidad"]:
            cols_ = ["id_persona", "id_negocio", "dispositivo", "telefono", "direccion", "ip", "correo", "provincia", "monto"]
            q = pd.DataFrame({"Dato": cols_, "Completitud (%)": [round(100 * (1 - D[c].isna().mean())) for c in cols_],
                              "Valores distintos": [int(D[c].nunique()) for c in cols_]})
            st.dataframe(q, hide_index=True, use_container_width=True,
                         column_config={"Completitud (%)": st.column_config.ProgressColumn("Completitud (%)", format="%d%%", min_value=0, max_value=100)})
            c = st.columns(4)
            kpi(c[0], "Duplicados", int(D.id_solicitud.duplicated().sum()), "solicitudes repetidas", C["lila"])
            kpi(c[1], "Direcciones unificadas", int(D.direccion.nunique() - D.direccion_n.nunique()), "escritas distinto", C["celeste"])
            kpi(c[2], "Teléfonos unificados", int(D.telefono_orig.nunique() - D.telefono.nunique()), "con 1 dígito distinto", C["amarillo"])
            kpi(c[3], "Puntos comunes excluidos", len(R["sup"]), "cabinas o asesores", C["gris"])
    if "Historial" in tabs:
        with tabs["Historial"]:
            if ss.importaciones:
                st.dataframe(pd.DataFrame(ss.importaciones), hide_index=True, use_container_width=True)
            else:
                st.markdown('<div class="pend">Aún no se subió ningún archivo. Se muestran datos de prueba.</div>',
                            unsafe_allow_html=True)
    if "Roles" in tabs:
        with tabs["Roles"]:
            si, no = "Sí", "No"
            st.dataframe(pd.DataFrame([
                dict(Rol="Jurado (visitante)", **{"Paneles": "Todos menos Inicio", "Ver casos": "Limitado",
                     "Guardar decisión": no, "Ver notas": no, "Descargar": no, "Subir archivo": no}),
                dict(Rol="Analista", **{"Paneles": "Todos menos Inicio", "Ver casos": si, "Guardar decisión": si,
                     "Ver notas": si, "Descargar": si, "Subir archivo": no}),
                dict(Rol="Supervisor", **{"Paneles": "Todos", "Ver casos": si, "Guardar decisión": si,
                     "Ver notas": si, "Descargar": si, "Subir archivo": si}),
            ]), hide_index=True, use_container_width=True)
    if "Decisiones" in tabs:
        with tabs["Decisiones"]:
            lg = [e for e in ss.log if e.get("fuente") == ss.fuente_id]
            if lg:
                t = pd.DataFrame(lg)[["ts", "usuario", "rol", "caso", "accion", "detalle", "segundos"]].iloc[::-1].rename(
                    columns={"ts": "Fecha", "usuario": "Responsable", "rol": "Rol", "caso": "Caso", "accion": "Acción",
                             "detalle": "Detalle", "segundos": "Segundos"})
                st.dataframe(t, hide_index=True, use_container_width=True)
                st.download_button("Descargar registro (CSV)", t.to_csv(index=False).encode("utf-8"),
                                   file_name="registro_auditoria.csv", mime="text/csv")
            else:
                st.markdown('<div class="pend">Aún no hay decisiones guardadas. Cada revisión queda registrada con fecha y responsable.</div>', unsafe_allow_html=True)
            if ROL == "Supervisor" and st.button("Limpiar historial de prueba"):
                ss.log = []
                try:
                    os.remove(LOG_PATH)
                except OSError:
                    pass
                st.rerun()
    if "Privacidad" in tabs:
        with tabs["Privacidad"]:
            st.dataframe(pd.DataFrame([
                ("Datos ocultos en pantalla", "Teléfonos, direcciones, IP y correos se muestran enmascarados", "Activo"),
                ("Datos mínimos", "No se muestran nombres, DNI ni cuentas bancarias", "Activo"),
                ("Acceso por rol", "Visitante en solo lectura; personal ingresa con clave", "Activo"),
                ("Registro de cambios", "Cada decisión guarda fecha, responsable y nota", "Activo"),
                ("Control humano", "El sistema nunca bloquea ni rechaza clientes", "Activo"),
                ("Cumplimiento legal (Ley 29733)", "Definir bases legales y plazos con la institución", "Por definir"),
                ("Integración corporativa", "Conectar con el directorio de usuarios interno", "Por definir"),
            ], columns=["Medida", "Qué protege", "Estado"]), hide_index=True, use_container_width=True)
    if "Equidad por zona" in tabs:
        with tabs["Equidad por zona"]:
            st.markdown("Verifica que las alertas no se concentren injustamente en una sola región.")
            niv = DF.set_index("id").prioridad
            P1 = D.drop_duplicates("id_persona")[["id_persona", "zona"]].copy()
            P1["alerta"] = P1.id_persona.map(lambda p: R["persona_caso"].get(p) in niv.index and niv[R["persona_caso"][p]] >= rc.ALERTA)
            g = P1.groupby("zona").agg(Personas=("id_persona", "size"), En_alerta=("alerta", "sum")).reset_index()
            g["% con alerta"] = (100 * g.En_alerta / g.Personas).round(1)
            tot = 100 * g.En_alerta.sum() / max(g.Personas.sum(), 1)
            g["Diferencia vs promedio"] = g["% con alerta"].map(lambda x: f"{x - tot:+.1f} pts")
            st.dataframe(g.rename(columns={"zona": "Región", "En_alerta": "Personas en alerta"}),
                         hide_index=True, use_container_width=True)
            fig = go.Figure(go.Bar(x=g.zona, y=g["% con alerta"], marker_color=C["lila"]))
            fig.add_hline(y=tot, line_dash="dash", line_color=C["amarillo"], annotation_text=f"Promedio {tot:.1f}%")
            fig.update_layout(yaxis_title="% en alerta")
            st.plotly_chart(tema(fig, 280), use_container_width=True)
            st.caption("Compartir domicilio aporta pocos puntos para no penalizar por error a familias que viven juntas.")


{"Inicio": p_inicio, "Casos": p_inv, "Detalle del caso": p_red, "Evolución": p_temporal,
 "Efectividad": p_eval, "Datos y control": p_datos}[ss.panel]()

st.markdown("---")
st.caption("RedShield · Prototipo con datos de prueba · La decisión final siempre es humana.")
