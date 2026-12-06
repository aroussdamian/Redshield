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
import os
import tempfile
import time
import zlib
from datetime import datetime

import pandas as pd
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components
from pyvis.network import Network

import redshield_core as rc
import theme

st.set_page_config(page_title="RedShield", page_icon="🛡️", layout="wide", initial_sidebar_state="collapsed")

# Cargar hoja de estilos externa y paleta centralizada desde theme.py
theme.cargar_css("assets/style.css")

# Fondo animado de partículas moradas financieras en toda la página
components.html(
    """<script>
    (function(){
      try {
        const doc = window.parent.document;
        if (doc.getElementById('rs-global-particles')) return;
        const cv = doc.createElement('canvas');
        cv.id = 'rs-global-particles';
        cv.style.cssText = 'position:fixed;inset:0;width:100vw;height:100vh;pointer-events:none;z-index:0;';
        doc.body.prepend(cv);
        const ctx = cv.getContext('2d');
        const cols = ['#c4a1ff','#8b5cf6','#a855f7','#e9d5ff','#6ee7d8'];
        let W = window.parent.innerWidth || 1280, H = window.parent.innerHeight || 800;
        function res(){ W = window.parent.innerWidth || 1280; H = window.parent.innerHeight || 800; cv.width = W; cv.height = H; }
        res(); window.parent.addEventListener('resize', res);
        const dots = Array.from({length: 95}, (_, i) => ({
          x: Math.random() * W, y: Math.random() * H,
          vx: (Math.random() - 0.5) * 0.36, vy: (Math.random() - 0.5) * 0.36,
          r: 1.0 + Math.random() * 2.0, c: cols[i % cols.length], a: 0.32 + Math.random() * 0.48
        }));
        const red = window.parent.matchMedia('(prefers-reduced-motion:reduce)').matches;
        function tick(){
          ctx.clearRect(0, 0, W, H);
          for (let i = 0; i < dots.length; i++){
            const p = dots[i];
            if (!red){ p.x = (p.x + p.vx + W) % W; p.y = (p.y + p.vy + H) % H; }
            ctx.globalAlpha = p.a; ctx.fillStyle = p.c;
            ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2); ctx.fill();
            for (let j = i + 1; j < dots.length; j++){
              const q = dots[j], d = Math.hypot(p.x - q.x, p.y - q.y);
              if (d < 105){
                ctx.globalAlpha = (1 - d / 105) * 0.18;
                ctx.strokeStyle = '#c4a1ff'; ctx.lineWidth = 0.75;
                ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(q.x, q.y); ctx.stroke();
              }
            }
          }
          ctx.globalAlpha = 1;
          if (!red) window.parent.requestAnimationFrame(tick);
        }
        tick();
      } catch(e) {}
    })();
    </script>""",
    height=0,
)

C = theme.PALETTE
NIVEL_COL = theme.NIVEL_COL
REL_COL = theme.REL_COL
ESCALA = theme.ESCALA
COM_COL = theme.COM_COL

PANELES = ["Inicio", "Casos", "Detalle del caso", "Evolución", "Efectividad", "Datos y control"]
ESTADOS = ["Pendiente", "En investigación", "Requiere escalamiento", "Relación legítima"]
USUARIOS = {"Jurado": "Jurado", "Ana Torres": "Analista", "Luis Paredes": "Supervisor"}
CUENTAS_PERSONAL = ["Ana Torres", "Luis Paredes"]
PANELES_ROL = {
    "Jurado": [p for p in PANELES if p != "Inicio"],
    "Analista": [p for p in PANELES if p != "Inicio"],
    "Supervisor": PANELES,
}
TABS_DATOS = {
    "Jurado": ["Calidad y Equidad", "Privacidad y Roles"],
    "Analista": ["Calidad y Equidad", "Privacidad y Roles", "Decisiones y Auditoría"],
    "Supervisor": ["Subir archivo", "Calidad y Equidad", "Privacidad y Roles", "Decisiones y Auditoría"],
}

_SAL = "redshield-2026|"
_HASH_DEFECTO = {
    "Luis Paredes": "a9d5757b398bc56e7cf59cb7f0103e0dbb80be95cb362829986f98e090db4eca",
    "Ana Torres": "022fab0c0d7c27e8e0d6cacd06a8db6a72116c9e3002d5d1fa09d6c48c737cff",
}


def _h(clave: str) -> str:
    return hashlib.sha256((_SAL + clave).encode("utf-8")).hexdigest()


def hashes_claves() -> dict:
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
ESTILO = {
    "persona": ("#8b9eff", "dot"),
    "negocio": ("#c4a1ff", "hexagon"),
    "dispositivo": ("#a855f7", "square"),
    "telefono": ("#e879f9", "triangle"),
    "direccion": ("#6ee7d8", "diamond"),
    "ip": ("#60a5fa", "triangleDown"),
    "correo": ("#f472b6", "star"),
}

LOG_PATH = os.path.join(tempfile.gettempdir(), "redshield_auditoria.jsonl")
OPC_GRAFO = (
    '{"physics":{"solver":"forceAtlas2Based","forceAtlas2Based":{"gravitationalConstant":-60,'
    '"springLength":110,"avoidOverlap":0.4},"stabilization":{"iterations":160}},'
    '"interaction":{"hover":true,"tooltipDelay":120,"navigationButtons":true},"edges":{"smooth":false}}'
)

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
        pass


for k, v in dict(
    panel="Inicio",
    caso=None,
    zona=None,
    prov=None,
    preview=None,
    foco=None,
    t0={},
    importaciones=[],
    usuario="Jurado",
    aviso=None,
    ult_sel=None,
    fallos=0,
    bloqueo=0.0,
    login_msg=None,
    intro_mostrado=False,
).items():
    ss.setdefault(k, v)
if "log" not in ss:
    ss.log = cargar_log()

# Animación de bienvenida tipo intro de video
if not ss.intro_mostrado:
    st.markdown(
        """
        <div class="rs-splash">
          <div class="rs-splash-badge">
            <div class="rs-splash-icon"></div>
            <div class="rs-splash-title">REDSHIELD</div>
          </div>
          <div class="rs-splash-sub">DETECCIÓN DE REDES DE RIESGO OCULTAS</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    ss.intro_mostrado = True


def registrar(caso, accion, detalle=""):
    ahora = time.time()
    seg = round(ahora - ss.t0.get(caso, ahora)) if accion in ESTADOS else None
    escribir_log(
        dict(
            ts=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            usuario=ss.usuario,
            rol=USUARIOS[ss.usuario],
            caso=caso,
            accion=accion,
            detalle=detalle,
            segundos=seg,
            fuente=ss.fuente_id,
        )
    )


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
except ValueError as e:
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
    st.markdown('<div class="logo-wrap"><span class="logo">RedShield</span></div>', unsafe_allow_html=True)
    ROL = USUARIOS[ss.usuario]
    if ROL == "Jurado":
        st.caption("Modo visitante · Solo lectura")
        with st.expander("Acceso del personal"):
            st.selectbox("Cuenta", CUENTAS_PERSONAL, key="login_user")
            st.text_input("Clave", type="password", key="login_pw")
            st.button("Ingresar", on_click=ingresar, use_container_width=True)
            if ss.login_msg:
                st.error(ss.login_msg)
    else:
        st.caption(f"{ss.usuario} · {ROL}")
        st.button("Cerrar sesión", on_click=salir, use_container_width=True)
    st.divider()
    st.slider(
        "Horas disponibles hoy",
        2,
        40,
        12,
        key="horas",
        help="RedShield selecciona los casos que caben en ese tiempo para cubrir el mayor monto en alerta.",
    )
    st.caption("Calcula qué casos priorizar primero.")
    st.toggle(
        "Aprender de tus revisiones",
        key="calib",
        help="Da menos peso a las alertas que el equipo suele marcar como normales. Requiere al menos 3 revisiones por tipo.",
    )
    st.divider()
    fuente_txt = f"Archivo: {imp['nombre']}" if imp else "Datos de prueba"
    st.caption(f"{fuente_txt} · Decisión siempre humana")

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


def kpi(col, titulo, valor, nota, nota_color="rgba(255,255,255,.52)"):
    col.markdown(
        f'<div class="kpi"><div class="k-t">{titulo}</div><div class="k-v">{valor}</div>'
        f'<div class="k-n" style="color:{nota_color}">{nota}</div></div>',
        unsafe_allow_html=True,
    )


def badge(n):
    col = NIVEL_COL.get(n, C["lila"])
    return f'<span style="color:{col};font-weight:600;font-size:.8rem">Prioridad {n}</span>'


rgba = theme.rgba
tema = theme.aplicar_tema_plotly


def titulo(t, sub=None):
    st.markdown(f"## {t}")
    if sub:
        st.markdown(f'<div class="sub">{sub}</div>', unsafe_allow_html=True)


def sec(t, sub=None):
    st.markdown(f'<div class="sec-h">{t}</div>', unsafe_allow_html=True)
    if sub:
        st.markdown(f'<div class="sec-s">{sub}</div>', unsafe_allow_html=True)


def texto_claro(s):
    if s.get("tipo") == "ia":
        return (
            "Patrón distinto al habitual",
            "Este grupo tiene conexiones diferentes al promedio (señal referencial)",
            "Ser diferente no significa irregularidad; solo sugiere revisarlo",
        )
    return s["titulo"], s["texto"], s["alt"]


def etq(n):
    a = G.nodes[n]
    return f"{rc.ETQ_TIPO[a['tipo']]} · {rc.etiqueta_nodo(a)}"


def seleccion(ev):
    return (ev.get("selection") or {}).get("rows", []) if ev else []


# ------------------------------------------------------------------ navegación
ANCHOS = {
    "Inicio": 0.7,
    "Casos": 0.75,
    "Detalle del caso": 1.15,
    "Evolución": 0.85,
    "Efectividad": 0.95,
    "Datos y control": 1.15,
}
with st.container():
    cols = st.columns([1.35] + [ANCHOS[p] for p in PERMITIDOS] + [1.55])
    cols[0].markdown('<div class="logo-wrap"><span class="logo-dot"></span><span class="logo">RedShield</span></div>', unsafe_allow_html=True)
    for c, p in zip(cols[1:-1], PERMITIDOS):
        c.button(
            p,
            key=f"nav_{p}",
            type="primary" if ss.panel == p else "secondary",
            use_container_width=True,
            on_click=ir,
            args=(p,),
        )
    cols[-1].markdown(
        f'<div style="text-align:right;font-size:.76rem;color:rgba(255,255,255,.58);padding-top:.52rem;white-space:nowrap;">'
        f'{USUARIOS[ss.usuario]} · Datos de prueba</div>',
        unsafe_allow_html=True,
    )
st.markdown('<div class="nav-sep"></div>', unsafe_allow_html=True)
if ss.aviso:
    st.warning(f"No se pudo leer el archivo cargado: {ss.aviso} Se volvió a los datos de prueba.")
    ss.aviso = None


# ================================================================== 1. INICIO
# Mapa neuronal interactivo mejorado: nodos con núcleo oscuro, halo luminoso y etiquetas 100% centradas dentro del círculo
MAPA_HTML = r'''<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@500;700&family=Plus+Jakarta+Sans:wght@700;800&display=swap');
html,body{margin:0;height:100%;background:transparent;font-family:'DM Sans',system-ui,sans-serif;color:#f4f3ff;overflow:hidden}
#w{position:relative;width:100%;height:100%;overflow:hidden;border-radius:16px;border:1px solid rgba(196,161,255,.25);background-color:#080713;background-image:radial-gradient(ellipse at 50% 42%,rgba(168,85,247,.16),rgba(8,7,19,.98) 74%);animation:fade .8s ease backwards}
#bgParticles{position:absolute;inset:0;width:100%;height:100%;pointer-events:none;z-index:0;opacity:.85}
svg{position:relative;z-index:1;width:100%;height:100%;display:block;touch-action:none;cursor:grab;user-select:none;-webkit-user-select:none}
svg.drag{cursor:grabbing}
.n{cursor:pointer}
.n .halo{transition:opacity .25s ease}
.n .c{vector-effect:non-scaling-stroke;stroke-width:2.2px;transition:stroke-width .2s ease,fill .25s ease}
.n:hover .c{stroke-width:3.8px;stroke:#ffffff}
.lbl,.lbl-sub{text-anchor:middle;dominant-baseline:central;pointer-events:none}
.lbl{font-weight:800;fill:#ffffff;font-family:'Plus Jakarta Sans',sans-serif;letter-spacing:-0.015em}
.lbl-sub{font-weight:600;fill:#e3d3ff;font-family:'JetBrains Mono',monospace}
.l0{animation:pop .75s cubic-bezier(.2,.8,.2,1) backwards;animation-delay:calc(var(--i)*75ms);transform-box:fill-box;transform-origin:center}
.sel .c{stroke:#ffffff;stroke-width:4px;animation:pulse 1.7s ease-in-out infinite}
.e line{vector-effect:non-scaling-stroke;stroke-linecap:round;fill:none}
.e .b{stroke-opacity:.42}
.e .f{stroke-opacity:.95;stroke-dasharray:.14 14;stroke-width:3.2px;animation:flow 1.6s linear infinite}
.e.hot .b{stroke:#ffffff!important;stroke-opacity:.9;stroke-width:2.8px}
.e.hot .f{stroke:#ffffff!important}
@keyframes flow{to{stroke-dashoffset:-14.14}}
@keyframes pop{from{opacity:0;transform:scale(.35)}to{opacity:1;transform:scale(1)}}
@keyframes pulse{50%{stroke-opacity:.45}}
@keyframes fade{from{opacity:0}to{opacity:1}}
.bar{position:absolute;top:10px;left:12px;right:12px;display:flex;gap:8px;align-items:center;pointer-events:none}
.bar>*{pointer-events:auto}
#crumb{font-size:12px;color:rgba(255,255,255,.88);background:rgba(10,8,30,.82);padding:6px 12px;border-radius:10px;border:1px solid rgba(255,255,255,.15);backdrop-filter:blur(8px);margin-right:auto;pointer-events:none;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;text-shadow:0 1px 8px rgba(0,0,0,.9)}
button{font:inherit;color:#fff;background:rgba(10,8,30,.85);border:1px solid rgba(255,255,255,.20);border-radius:8px;min-width:32px;height:32px;padding:0 11px;cursor:pointer;font-size:13px;font-weight:600;backdrop-filter:blur(8px);transition:all .18s ease}
button:hover{background:rgba(196,161,255,.28);border-color:#c4a1ff;transform:translateY(-1px)}
#back{font-size:12.5px;font-weight:600;opacity:0;pointer-events:none;transition:opacity .25s}
#back.on{opacity:1;pointer-events:auto}
#hint{position:absolute;left:50%;bottom:14px;transform:translateX(-50%);font-size:12px;color:rgba(244,243,255,.88);background:rgba(16,14,34,.85);padding:7px 15px;border-radius:999px;border:1px solid rgba(196,161,255,.25);transition:opacity .6s;white-space:nowrap;max-width:92%;overflow:hidden;text-overflow:ellipsis}
#leg{position:absolute;right:12px;bottom:14px;font-size:11px;color:rgba(244,243,255,.82);text-align:center;text-shadow:0 1px 6px rgba(0,0,0,.95)}
#leg i{display:block;width:120px;height:7px;border-radius:6px;margin-bottom:3px;background:linear-gradient(90deg,#96f0a8,#f5e27a 30%,#ff8a62 60%,#fc4f4f)}
#tip{position:absolute;pointer-events:none;background:rgba(16,14,34,.96);border:1px solid rgba(196,161,255,.35);border-radius:12px;padding:7px 11px;font-size:12px;max-width:260px;opacity:0;transition:opacity .15s;z-index:5;box-shadow:0 8px 24px rgba(0,0,0,.75)}
#det{box-sizing:border-box;position:absolute;left:12px;bottom:48px;max-height:calc(100% - 96px);width:min(268px,44%);display:flex;flex-direction:column;background:rgba(13,11,28,.92);border:1px solid rgba(196,161,255,.28);border-radius:14px;padding:11px 13px;backdrop-filter:blur(12px);z-index:4;box-shadow:0 12px 34px rgba(0,0,0,.78)}
#det[hidden]{display:none}
#det .t{font-weight:800;font-size:14px;margin-bottom:2px;display:flex;align-items:center;justify-content:space-between;gap:6px}
#det .t .lv{font-size:11px;font-weight:600;padding:2px 7px;border-radius:999px;background:rgba(196,161,255,.14);color:#e9d5ff}
#det .loc{font-size:11.5px;color:#c4a1ff;margin-bottom:2px}
#det .s{font-size:11.5px;color:rgba(255,255,255,.72);line-height:1.35;margin-bottom:8px}
#det .h{font-size:10.5px;letter-spacing:.06em;text-transform:uppercase;color:rgba(255,255,255,.55);margin-bottom:5px}
#sig{overflow-y:auto;flex:1;min-height:0;padding-right:3px;margin-bottom:8px}
#sig::-webkit-scrollbar{width:4px}
#sig::-webkit-scrollbar-thumb{background:rgba(196,161,255,.32);border-radius:999px}
#sig::-webkit-scrollbar-track{background:transparent}
.sg{margin:0 0 5px;padding:6px 8px;border-radius:9px;background:rgba(255,255,255,.045);border-left:2.5px solid #c4a1ff;font-size:11.5px;line-height:1.3;color:rgba(244,243,255,.82)}
.sg b{display:flex;justify-content:space-between;align-items:center;gap:6px;font-size:11.5px;color:#fff;margin-bottom:2px}
.sg .p{font-size:10.5px;color:#c4a1ff;font-weight:600;white-space:nowrap}
.sg-more{font-size:11px;color:rgba(196,161,255,.75);padding:3px 2px}
#det .r{display:flex;gap:7px;align-items:center}
#msg{font-size:11px;color:#f5d66f}
#rev{background:linear-gradient(90deg,#c4a1ff,#f4f3ff);color:#080713;border:none;font-size:12.5px;flex:1}
</style></head><body>
<div id="w">
 <canvas id="bgParticles"></canvas>
 <svg id="svg">
   <defs>
     <filter id="nodeShadow" x="-35%" y="-35%" width="170%" height="170%">
       <feDropShadow dx="0" dy="4" stdDeviation="6" flood-color="#04030c" flood-opacity="0.9"/>
     </filter>
   </defs>
   <g id="world"><g id="edges"></g><g id="nodes"></g></g>
 </svg>
 <div class="bar"><div id="crumb">Departamentos</div><button id="back">← Volver</button><button id="zin" title="Acercar">+</button><button id="zout" title="Alejar">−</button><button id="zhome" title="Vista inicial">⌂</button></div>
 <div id="hint">Acerca con la rueda o toca un nodo neuronal: Departamento › Provincia › Distrito › Casos</div>
 <div id="leg"><i></i>prioridad baja → alta</div>
 <div id="tip"></div>
 <div id="det" hidden><div class="t"></div><div class="loc"></div><div class="s"></div><div class="h">Señales clave</div><div id="sig"></div><div class="r"><button id="rev">Revisar →</button><button id="x">✕</button><span id="msg"></span></div></div>
</div>
<script>
const DATA=__DATA__;
const STOPS=[[0,[150,240,168]],[.3,[245,226,122]],[.6,[255,138,98]],[1,[252,79,79]]];
function col(p){p=Math.max(0,Math.min(100,p))/100;for(let i=1;i<STOPS.length;i++){if(p<=STOPS[i][0]){const a=STOPS[i-1],b=STOPS[i],t=(p-a[0])/(b[0]-a[0]);return 'rgb('+a[1].map((v,j)=>Math.round(v+(b[1][j]-v)*t)).join(',')+')';}}return 'rgb(252,79,79)';}
const NS='http://www.w3.org/2000/svg',$=id=>document.getElementById(id);
const svg=$('svg'),world=$('world'),gE=$('edges'),gN=$('nodes'),wrap=$('w'),tip=$('tip'),det=$('det');
let W=600,H=500,k=1,tx=0,ty=0,k0=1,ext=1,raf=0,ready=false,sel=null,focus=null;
const Q=.37,SUF=['%','%',' máx.',' pts'];
const cl=(v,a,b)=>Math.max(a,Math.min(b,v));
const mk=(t,a)=>{const e=document.createElementNS(NS,t);for(const q in a)e.setAttribute(q,a[q]);return e;};

const T=(o,lvl,kids)=>Object.assign({},o,{lvl,kids});
const regs=DATA.regs.map(r=>T(r,0,r.provs.map(p=>T(p,1,p.dists.map(d=>T(d,2,d.cases.map(c=>T(c,3,[]))))))));
regs.sort((a,b)=>b.exp-a.exp);

function lay(n){
  n.kids.sort((a,b)=>b.exp-a.exp||b.pct-a.pct);
  if(!n.kids.length){n.F=n.lvl===3?1.15:1.9;n.rho=0;n.r=Q*n.F;return;}
  n.kids.forEach(lay);
  const m=n.kids.length,Fm=Math.max(...n.kids.map(c=>c.F));
  n.rho=Math.max((2*Q+.28)/(1-Q)*Fm,m>1?(2*Q+.28)*Fm/(2*Math.sin(Math.PI/m)):0);
  n.F=n.rho+Fm;n.r=Q*n.F;
}
function place(n){
  const m=n.kids.length,ph=n.lvl*.55;
  n.kids.forEach((c,i)=>{const a=-Math.PI/2+ph+2*Math.PI*i/m;c.x=n.x+n.rho*Math.cos(a);c.y=n.y+n.rho*Math.sin(a);c.parent=n;place(c);});
}
regs.forEach(lay);
if(regs.length){
  regs[0].x=0;regs[0].y=0;
  const ring=regs.slice(1),m=ring.length;
  if(m){const Fm=Math.max(...ring.map(c=>c.F));
    const rho=Math.max(Q*regs[0].F+Q*Fm+.32*Fm,m>1?(2*Q+.32)*Fm/(2*Math.sin(Math.PI/m)):0);
    ring.forEach((c,i)=>{const a=-Math.PI/2+2*Math.PI*i/m;c.x=rho*Math.cos(a);c.y=rho*Math.sin(a);});}
}
regs.forEach(place);
const lv=[regs];for(let L=1;L<4;L++)lv.push(lv[L-1].flatMap(n=>n.kids));
const all=lv.flat();
ext=Math.max(1,...regs.map(r=>Math.hypot(r.x,r.y)+r.F));

/* ---- nodos estilo neurona con texto centrado perfectamente dentro del círculo ---- */
lv.forEach((arr,L)=>arr.forEach((n,i)=>{
  const g=mk('g',{class:'n'+(L===0?' l0':'')});g.style.setProperty('--i',i);g.__n=n;
  const cCol=col(n.pct);
  n.halo=mk('circle',{class:'halo',cx:n.x,cy:n.y,r:n.r*1.28,fill:cCol,'fill-opacity':'0.16'});
  n.c=mk('circle',{class:'c',cx:n.x,cy:n.y,r:n.r,fill:'#0e0b22',stroke:cCol,filter:'url(#nodeShadow)'});
  n.t=mk('text',{class:'lbl',x:n.x,y:n.y});n.t.textContent=n.n;
  n.t2=mk('text',{class:'lbl-sub',x:n.x,y:n.y});n.t2.textContent=n.pct+SUF[L];
  g.append(n.halo,n.c,n.t,n.t2);n.g=g;gN.appendChild(g);
}));

const edges=[];
function E(a,b,owner,tipo){
  const hi=Math.max(a.pct,b.pct),lo=Math.min(a.pct,b.pct),c=col(hi);
  const g=mk('g',{class:'e'});
  const base=mk('line',{class:'b',x1:a.x,y1:a.y,x2:b.x,y2:b.y,stroke:c,'stroke-width':(1+1.8*lo/100).toFixed(2)});
  g.appendChild(base);
  if(hi>=55){g.appendChild(mk('line',{class:'f',x1:a.x,y1:a.y,x2:b.x,y2:b.y,stroke:'#e9d5ff'}));}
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
if(regs.length>1)conectar(null,regs[0],regs.slice(1));
all.forEach(n=>{if(n.kids.length)conectar(n,n,n.kids);});

function render(){
  world.setAttribute('transform','translate('+tx+','+ty+') scale('+k+')');
  const S=Math.min(W,H),cx=(W/2-tx)/k,cy=(H/2-ty)/k;
  for(const n of all)n.cv=n.kids.length?cl((n.F*k-.34*S)/(.14*S),0,1):0;
  let N=null,nd=1e9;
  for(const n of all){if(n.r*k<10)continue;const d=Math.hypot(cx-n.x,cy-n.y);if(d<nd){nd=d;N=n;}}
  if(sel&&Math.hypot(cx-sel.parent.x,cy-sel.parent.y)<sel.parent.F)N=sel;
  const chain=new Set();for(let m=N;m;m=m.parent)chain.add(m);
  for(const n of all)if(!chain.has(n))n.cv=0;
  for(const n of all){
    const parentReveal=n.parent?cl((n.parent.cv-.36)/.64,0,1)*n.parent.show:1;
    n.show=parentReveal;
    const sib=n.parent?n.parent.kids:regs;
    let sm=0,km=0;for(const s of sib)if(s!==n&&s.cv>sm)sm=s.cv;for(const c of n.kids)if(c.cv>km)km=c.cv;
    n.op=n.show*(1-.92*sm)*(1-.88*km);
    const g=n.g,sr=n.r*k;
    g.style.opacity=n.op.toFixed(3);
    g.style.display=n.op<.03?'none':'';
    g.style.pointerEvents=(n.show<.55||n.cv>.5||n.op<.4)?'none':'auto';
    n.c.setAttribute('fill-opacity',(.98-.52*n.cv).toFixed(3));
    n.halo.setAttribute('fill-opacity',(.14*(1-n.cv)).toFixed(3));
    const maxW=sr*1.44;
    const estChars=Math.max(n.n.length,4.5);
    const fitPx=Math.min(sr*0.26, maxW/(estChars*0.60));
    const fs=Math.max(7.5,fitPx)/k;
    n.t.style.fontSize=fs+'px';
    n.t2.style.fontSize=(fs*0.84)+'px';
    n.t.setAttribute('y',n.y-fs*0.44);
    n.t2.setAttribute('y',n.y+fs*0.72);
    const txtOp=cl((sr-20)/12,0,1)*cl(1-n.cv*2.4,0,1)*(1-km)*(1-sm);
    n.t.style.opacity=txtOp.toFixed(3);
    n.t2.style.opacity=txtOp.toFixed(3);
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

function caseView(n,dur){
  const d=n.parent,kk=clampK(Math.min(W,H)*FIT/d.F),sh=W>560?.2*W/kk:0;
  go(n.x-sh,n.y,kk,dur);
}
function showCase(n){
  sel&&sel.g.classList.remove('sel');edges.forEach(e=>e.g.classList.toggle('hot',e.child===n&&e.d.length===1));
  sel=n;n.g.classList.add('sel');
  det.hidden=false;
  const tEl=det.querySelector('.t');tEl.textContent='';
  const idSpan=document.createElement('span');idSpan.textContent=n.n;
  const lvSpan=document.createElement('span');lvSpan.className='lv';lvSpan.textContent=n.nivel;
  tEl.append(idSpan,lvSpan);
  det.querySelector('.loc').textContent=n.ruta.slice(1).join(' › ');
  det.querySelector('.s').textContent=n.per+' pers. · '+n.ex+' · '+n.est;
  const box=$('sig');box.textContent='';
  if(!n.sig.length){const q=document.createElement('div');q.className='sg';q.textContent='Sin señales relevantes en este caso.';box.appendChild(q);}
  n.sig.slice(0,3).forEach(s=>{
    const q=document.createElement('div');q.className='sg';q.title='Podría ser normal: '+s.a;
    const b=document.createElement('b'),tit=document.createElement('span'),p=document.createElement('span'),t=document.createElement('span');
    tit.textContent=s.t;p.className='p';p.textContent='+'+s.p;b.append(tit,p);
    t.textContent=s.x;
    q.append(b,t);box.appendChild(q);
  });
  if(n.sig.length>3){const m=document.createElement('div');m.className='sg-more';m.textContent='+'+(n.sig.length-3)+' señal(es) más en Detalle';box.appendChild(m);}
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
if(DATA.foco){
  const n=lv[3].find(c=>c.n===DATA.foco);
  if(n){hideHint();setTimeout(()=>{showCase(n);caseView(n,1500);},450);}
}
(function(){
  const cv=$('bgParticles'),cx=cv.getContext('2d');
  if(!cv||!cx)return;
  const cols=['#c4a1ff','#8b5cf6','#a855f7','#e9d5ff','#6ee7d8'];
  let pw=600,ph=500;
  const dots=Array.from({length:95},(_,i)=>({x:Math.random()*800,y:Math.random()*540,vx:(Math.random()-.5)*.32,vy:(Math.random()-.5)*.32,r:.9+Math.random()*1.9,c:cols[i%cols.length],a:.22+Math.random()*.45}));
  function fitCv(){const r=wrap.getBoundingClientRect();pw=r.width||600;ph=r.height||500;cv.width=pw;cv.height=ph;}
  fitCv();new ResizeObserver(fitCv).observe(wrap);
  const red=window.matchMedia('(prefers-reduced-motion:reduce)').matches;
  function step(){
    cx.clearRect(0,0,pw,ph);
    for(let i=0;i<dots.length;i++){
      const p=dots[i];
      if(!red){p.x=(p.x+p.vx+pw)%pw;p.y=(p.y+p.vy+ph)%ph;}
      cx.globalAlpha=p.a;cx.fillStyle=p.c;cx.beginPath();cx.arc(p.x,p.y,p.r,0,Math.PI*2);cx.fill();
      for(let j=i+1;j<dots.length;j++){
        const q=dots[j],d=Math.hypot(p.x-q.x,p.y-q.y);
        if(d<92){cx.globalAlpha=(1-d/92)*.14;cx.strokeStyle='#c4a1ff';cx.lineWidth=.7;cx.beginPath();cx.moveTo(p.x,p.y);cx.lineTo(q.x,q.y);cx.stroke();}
      }
    }
    cx.globalAlpha=1;
    if(!red)requestAnimationFrame(step);
  }
  step();
})();
</script></body></html>
'''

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
                sig = [
                    dict(t=s["titulo"], x=s["texto"], a=s["alt"], p=int(s["pts"]))
                    for s in r.senales
                    if s["tipo"] != "ia" and s["pts"] > 0
                ]
                dis = distrito_de(r)
                por_dist.setdefault(dis, []).append(
                    dict(
                        n=r.id,
                        pct=int(r.prioridad),
                        exp=int(r.exposicion),
                        nivel=r.nivel,
                        per=int(r.personas),
                        ex=money(r.exposicion),
                        est=r.estado,
                        sig=sig,
                        ruta=[z, p, dis],
                        h=f"{r.id} · prioridad {r.nivel} · {r.personas} personas · {money(r.exposicion)}",
                    )
                )
            dists = [
                dict(
                    n=dn,
                    pct=max(c["pct"] for c in cc),
                    exp=sum(c["exp"] for c in cc),
                    h=f"{dn} · {len(cc)} casos · prioridad máxima {max(c['pct'] for c in cc)}",
                    cases=cc,
                )
                for dn, cc in por_dist.items()
            ]
            provs.append(
                dict(
                    n=p,
                    pct=round(100 * alp.solicitudes.sum() / max(len(sdp), 1)),
                    exp=int(alp.exposicion.sum()),
                    h=f"{p} · {len(alp)} casos con alerta · {money(alp.exposicion.sum())} bajo revisión",
                    dists=dists,
                )
            )
        regs.append(
            dict(
                n=z,
                pct=round(100 * al.solicitudes.sum() / max(len(D[D.zona == z]), 1)),
                exp=int(al.exposicion.sum()),
                h=f"{z} · {len(al)} casos con alerta · {money(al.exposicion.sum())} bajo revisión",
                provs=provs,
            )
        )
    return dict(regs=regs, foco=foco)


def html_mapa():
    foco = ss.get("mapa_foco")
    if foco not in set(DF.id):
        foco = None
    datos = datos_mapa(foco)
    return (
        MAPA_HTML.replace("__DATA__", json.dumps(datos, ensure_ascii=False).replace("</", "<\\/"))
        + f"<!--{ss.get('mapa_n', 0)}-->"
    )



HERO_HTML = r"""<!DOCTYPE html><html><head><meta charset="utf-8"><style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600&family=JetBrains+Mono:wght@600&family=Plus+Jakarta+Sans:wght@700;800&display=swap');
html,body{margin:0;height:100%;background:transparent;overflow:hidden;font-family:'DM Sans',system-ui,sans-serif;color:#f4f3ff}
#hero{position:relative;width:100%;height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:12px 24px;box-sizing:border-box}
canvas{position:absolute;inset:0;width:100%;height:100%;pointer-events:auto;z-index:0}
.glow{position:absolute;left:50%;top:18%;width:760px;height:360px;transform:translateX(-50%);border-radius:999px;background:radial-gradient(ellipse at center,rgba(168,85,247,.32) 0%,rgba(124,58,237,.14) 45%,transparent 75%);filter:blur(42px);pointer-events:none;z-index:0}
svg.arcs{position:absolute;inset:0;width:100%;height:100%;pointer-events:none;z-index:1;opacity:.7}
.flow{stroke-dasharray:10 18;animation:flow 5s linear infinite}
@keyframes flow{to{stroke-dashoffset:-56}}
.content{position:relative;z-index:2;max-width:780px;display:flex;flex-direction:column;align-items:center;pointer-events:none}
.badge{position:relative;width:82px;height:82px;border-radius:16px;border:1px solid rgba(196,161,255,.38);background:rgba(16,14,34,.88);box-shadow:0 0 56px rgba(196,161,255,.32);display:flex;flex-direction:column;align-items:center;justify-content:center;gap:4px;margin-bottom:22px}
.badge::before{content:"";position:absolute;inset:-10px;border-radius:22px;border:1px solid rgba(196,161,255,.16)}
.badge span{font-family:'JetBrains Mono',monospace;font-size:9.5px;font-weight:600;letter-spacing:.1em;color:#e9d5ff}
h1{font-family:'Plus Jakarta Sans',sans-serif;font-size:clamp(2.1rem,4.5vw,3.45rem);font-weight:800;line-height:1.06;letter-spacing:-.03em;margin:0;color:#ffffff;text-shadow:0 4px 24px rgba(4,3,12,.92)}
p{margin:14px auto 0;max-width:610px;font-size:1.02rem;line-height:1.55;color:rgba(244,243,255,.78);text-shadow:0 2px 14px rgba(4,3,12,.95)}
p b{color:#ffffff}
</style></head><body><div id="hero">
  <div class="glow"></div>
  <canvas id="c"></canvas>
  <svg class="arcs" viewBox="0 0 1200 420" preserveAspectRatio="xMidYMid slice" fill="none">
    <defs>
      <linearGradient id="pa" x1="0%" y1="50%" x2="100%" y2="50%">
        <stop offset="0%" stop-color="#8b5cf6" stop-opacity="0"/>
        <stop offset="30%" stop-color="#c4a1ff" stop-opacity=".45"/>
        <stop offset="50%" stop-color="#e9d5ff" stop-opacity=".75"/>
        <stop offset="70%" stop-color="#a855f7" stop-opacity=".45"/>
        <stop offset="100%" stop-color="#8b5cf6" stop-opacity="0"/>
      </linearGradient>
    </defs>
    <path d="M-40 390 C 280 210, 920 210, 1240 390" stroke="url(#pa)" stroke-width="1.8"/>
    <path d="M-60 425 C 300 265, 900 265, 1260 425" stroke="url(#pa)" stroke-width="1.1" stroke-opacity=".55"/>
    <path d="M-40 390 C 280 210, 920 210, 1240 390" stroke="#e9d5ff" stroke-width="2.2" stroke-linecap="round" class="flow"/>
  </svg>
  <div class="content">
    <div class="badge">
      <svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="#c4a1ff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
        <rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/>
        <path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/><path d="M12 12V8"/>
      </svg>
      <span>REDSHIELD</span>
    </div>
    <h1>Detecta redes de riesgo ocultas</h1>
    <p>__SUB__</p>
  </div>
</div>
<script>
const cv=document.getElementById('c'),ctx=cv.getContext('2d'),box=document.getElementById('hero');
let W=1000,H=410;const pal=['#c4a1ff','#a855f7','#8b5cf6','#e9d5ff','#6ee7d8'];
function res(){const r=box.getBoundingClientRect();W=r.width||1000;H=r.height||410;cv.width=W;cv.height=H;}
res();new ResizeObserver(res).observe(box);
const R=Math.min(W,H)*.38,pts=[],ga=Math.PI*(3-Math.sqrt(5));
for(let i=0;i<620;i++){const y=1-(i/619)*2,rr=Math.sqrt(Math.max(0,1-y*y)),th=ga*i;pts.push({tx:Math.cos(th)*rr*R,ty:y*R,tz:Math.sin(th)*rr*R,sx:(Math.random()-.5)*W*1.3,sy:(Math.random()-.5)*H*1.3,sz:(Math.random()-.5)*380,sz2:1.2+Math.random()*2.1,c:i%16===0?'#6ee7d8':pal[i%4],a:.38+Math.random()*.52});}
for(let i=0;i<260;i++){const ang=(i/260)*Math.PI*2,band=i%2===0?1.46:1.72,rad=R*(band+(Math.random()-.5)*.12),rx=Math.cos(ang)*rad,rz=Math.sin(ang)*rad,tl=i%2===0?.34:-.24;pts.push({tx:rx,ty:rz*Math.sin(tl),tz:rz*Math.cos(tl),sx:(Math.random()-.5)*W*1.3,sy:(Math.random()-.5)*H*1.3,sz:(Math.random()-.5)*380,sz2:1+Math.random()*1.6,c:i%4===0?'#e9d5ff':'#c4a1ff',a:.3+Math.random()*.45});}
let mx=0,my=0,act=false;box.addEventListener('pointermove',e=>{const r=box.getBoundingClientRect();mx=(e.clientX-r.left-W/2)/(W/2);my=(e.clientY-r.top-H/2)/(H/2);act=true;});box.addEventListener('pointerleave',()=>act=false);
const t0=performance.now();
function loop(now){
  const el=(now-t0)/1000,m=Math.min(1,el/1.8),em=1-Math.pow(1-m,3);
  ctx.clearRect(0,0,W,H);
  const ry=el*.24+(act?mx*.5:0),rx=.18+(act?my*.28:0),cy=Math.cos(ry),sy=Math.sin(ry),cx=Math.cos(rx),sx=Math.sin(rx),pr=[];
  for(const p of pts){
    const ix=p.sx+(p.tx-p.sx)*em,iy=p.sy+(p.ty-p.sy)*em,iz=p.sz+(p.tz-p.sz)*em;
    const x1=ix*cy-iz*sy,z1=iz*cy+ix*sy,y2=iy*cx-z1*sx,z2=z1*cx+iy*sx,sc=520/Math.max(120,520+z2);
    pr.push({x:W/2+x1*sc,y:H/2+y2*sc,z:z2,s:p.sz2*sc,c:p.c,a:p.a*Math.max(.14,Math.min(1,(z2+R*2)/(R*3.4)))});
  }
  pr.sort((a,b)=>b.z-a.z);
  for(const q of pr){ctx.globalAlpha=q.a;ctx.fillStyle=q.c;ctx.beginPath();ctx.arc(q.x,q.y,Math.max(.7,q.s),0,Math.PI*2);ctx.fill();}
  ctx.globalAlpha=1;requestAnimationFrame(loop);
}
requestAnimationFrame(loop);
</script></body></html>"""


def p_inicio():
    pend = DF[(DF.estado == "Pendiente") & (DF.prioridad >= rc.ALERTA)]
    alta = pend[pend.nivel == "Alta"]
    if len(pend):
        t = pend.iloc[0]
        res = (
            f"Convierte solicitudes dispersas en mapas neuronales interactivos. "
            f"Tienes <b>{len(pend)} casos pendientes</b> ({len(alta)} urgentes); "
            f"el principal es <b>{t.id}</b> ({t.personas} personas · {money(t.exposicion)})."
        )
        top_id = t.id
    else:
        res = "Convierte solicitudes dispersas en mapas neuronales interactivos de personas, dispositivos y vínculos sin automatizar acusaciones."
        top_id = DF.id.iloc[0]

    components.html(HERO_HTML.replace("__SUB__", res), height=415)
    cta = st.columns([1.4, 1.05, 1.05, 1.4])
    cta[1].button("Explorar todos los casos →", key="hero_casos", type="primary", use_container_width=True, on_click=ir, args=("Casos",))
    cta[2].button(f"Investigar {top_id}", key="hero_top", use_container_width=True, on_click=abrir, args=(top_id,))
    st.write("")

    activos = DF[(DF.prioridad >= rc.ALERTA) & (DF.estado != "Relación legítima")]
    c = st.columns(4)
    kpi(c[0], "Solicitudes", f"{len(D):,}", f"{D.id_persona.nunique():,} personas analizadas")
    kpi(c[1], "Grupos detectados", R["redes"], f"{len(DF)} con señales por revisar")
    kpi(c[2], "Pendientes", len(pend), f"{len(alta)} de prioridad alta", C["rojo"])
    kpi(c[3], "Monto bajo revisión", money(activos.exposicion.sum()), "No es pérdida confirmada")
    st.write("")

    izq, der = st.columns([1.5, 1.05], gap="large")
    with izq:
        sec("Mapa neuronal de riesgo", "Toca un nodo para acercar: Departamento › Provincia › Distrito › Caso.")
        components.html(html_mapa(), height=540)
        for cid in DF.id:
            st.button(f"abrir_{cid}", key=f"go_{cid}", on_click=abrir, args=(cid,))

    with der:
        cobertura = cand[cand.id.isin(PLAN)].exposicion.sum() / max(cand.exposicion.sum(), 1)
        sec(
            "Prioridades para hoy",
            f"Plan de {ss.horas} h: <b>{len(PLAN)} casos</b> · cubre {round(100 * cobertura)}% del monto en alerta.",
        )
        if cand.empty:
            st.info("No quedan casos por revisar.")
        else:
            with st.container(border=True):
                for r in cand.head(6).itertuples():
                    a, b1, b2 = st.columns([2.05, 1.05, 1.0])
                    hoy = (
                        '<span style="color:rgba(255,255,255,.30)">·</span> '
                        '<span style="color:#6ee7d8;font-size:.78rem">En plan de hoy</span>'
                        if r.hoy
                        else ""
                    )
                    a.markdown(
                        f'<div class="qrow">'
                        f'<div class="qcard-top"><span class="qcard-id">{r.id}</span>'
                        f'<span style="color:rgba(255,255,255,.30)">·</span> {badge(r.nivel)} {hoy}</div>'
                        f'<div class="qcard-meta">{r.personas} personas · {money(r.exposicion)} · {r.provincia} · {r.estado}</div></div>',
                        unsafe_allow_html=True,
                    )
                    b1.button("Ubicar", key=f"cola_{r.id}", on_click=ubicar, args=(r.id,), use_container_width=True)
                    b2.button("Abrir", key=f"open_{r.id}", on_click=abrir, args=(r.id,), use_container_width=True)

    st.write("")
    a, b = st.columns([1, 1.4], gap="large")
    with a:
        with st.container(border=True):
            sec("Casos por prioridad", f"Distribución de los {len(DF)} grupos detectados")
            cnt = DF.nivel.value_counts().reindex(["Alta", "Media", "Baja"], fill_value=0)
            tot_cnt = max(int(cnt.sum()), 1)
            barras = ['<div class="prog-wrap">']
            for lvl in ("Alta", "Media", "Baja"):
                val = int(cnt[lvl])
                pct = round(100 * val / tot_cnt)
                barras.append(
                    f'<div class="prog-row"><div class="prog-hd"><span style="color:rgba(255,255,255,.85);font-weight:500">{lvl}</span>'
                    f'<span class="mono" style="color:rgba(255,255,255,.65)">{val} casos ({pct}%)</span></div>'
                    f'<div class="prog-track"><div class="prog-fill" style="width:{pct}%;background:{NIVEL_COL[lvl]}"></div></div></div>'
                )
            barras.append("</div>")
            st.markdown("".join(barras), unsafe_allow_html=True)
    with b:
        with st.container(border=True):
            sec("Alertas por día", "Solicitudes registradas por fecha")
            fig = go.Figure()
            fig.add_bar(x=S.dia, y=S.solicitudes, name="Solicitudes", marker_color=rgba(C["lila"], 0.75))
            fig.update_layout(yaxis_title="Solicitudes", showlegend=False)
            st.plotly_chart(tema(fig, 210), use_container_width=True)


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
    col = {
        "Orden sugerido": "indice",
        "Mayor monto": "exposicion",
        "Mayor prioridad": "prioridad",
        "Más reciente": "f_fin",
    }[orden]
    v = DF[m].sort_values(col, ascending=False).reset_index(drop=True)

    c = st.columns(4)
    kpi(c[0], "Casos mostrados", len(v), f"de {len(DF)} en total")
    kpi(c[1], "Solicitudes", int(v.solicitudes.sum()), f"{int(v.personas.sum())} personas")
    kpi(c[2], "Monto por revisar", money(v.exposicion.sum()), "No es pérdida confirmada")
    kpi(c[3], "En el plan de hoy", int(v.hoy.sum()), f"según {ss.horas} h disponibles")
    st.write("")
    if v.empty:
        st.info("No hay casos con esos filtros. Prueba ampliando la prioridad o las fechas.")
        return
    t = pd.DataFrame(
        {
            "Caso": v.id,
            "Solicitudes": v.solicitudes,
            "Personas": v.personas,
            "Negocios": v.negocios,
            "Alertas": v.n_senales,
            "Monto": v.exposicion,
            "Prioridad": v.nivel,
            "Nivel (0-100)": v.prioridad,
            "Estado": v.estado,
            "Hoy": v.hoy.map({True: "Sí", False: ""}),
        }
    )
    ev = st.dataframe(
        t,
        hide_index=True,
        use_container_width=True,
        on_select="rerun",
        selection_mode="single-row",
        key="tabla_inv",
        height=min(60 + 35 * len(t), 540),
        column_config={
            "Nivel (0-100)": st.column_config.ProgressColumn("Nivel (0-100)", format="%d", min_value=0, max_value=100),
            "Monto": st.column_config.NumberColumn("Monto", format="S/ %d"),
        },
    )
    fila = seleccion(ev)
    if fila:
        abrir(v.iloc[fila[0]].id)
        st.rerun()
    st.caption("El nivel (0 a 100) solo ordena qué revisar primero; los casos bajos suelen ser familias o negocios normales.")
    if ROL != "Jurado":
        st.download_button(
            "Descargar lista (CSV)",
            t.to_csv(index=False).encode("utf-8"),
            file_name="redshield_casos.csv",
            mime="text/csv",
        )


# ================================================================== 3. DETALLE DEL CASO
def dibujar(r, foco, mostrar_sol, por_comunidad, hojas, casos_rel=True):
    ids = {f"persona:{p}" for p in r.ids}
    sup = R["sup"]
    com = rc.comunidades_caso(G, [n for n in r.nodos if n not in sup]) if por_comunidad else {}

    def k(n):
        return sum(1 for x in G.neighbors(n) if x in ids)

    mostrar = [
        n
        for n in r.nodos
        if G.nodes[n]["tipo"] == "persona" or n in sup or hojas or n == foco or k(n) >= 2 or G.degree(n) >= 2
    ]
    vec = (set(G.neighbors(foco)) | {foco}) if foco else None
    net = Network(height="560px", width="100%", bgcolor="#080713", font_color="#f4f3ff", cdn_resources="in_line")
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
        op = 1 if vec is None or n in vec else 0.2
        kk = k(n)
        bg_col = rgba(col, 0.90 * op) if t == "persona" else rgba("#161130", 0.96 * op)
        bd_col = rgba(C["rojo"] if puente else ("#e9d5ff" if t == "persona" else col), op)
        net.add_node(
            n,
            label=rc.etiqueta_nodo(a),
            shape=forma,
            size=(24 if puente else 15) if t == "persona" else 14 + 5 * min(kk, 8),
            color={
                "background": bg_col,
                "border": bd_col,
                "highlight": {"background": rgba(col, 0.95), "border": "#ffffff"},
                "hover": {"background": rgba(col, 0.95), "border": "#ffffff"},
            },
            borderWidth=3.6 if (puente or n == foco) else (1.8 if t == "persona" else 2.4),
            shapeProperties={"borderDashes": [4, 4] if n in sup else False},
            shadow={"enabled": True, "color": rgba(C["rojo"] if puente else col, 0.42 * op), "size": 14, "x": 0, "y": 0},
            font={"color": "#f4f3ff", "size": 12, "face": "DM Sans", "strokeWidth": 3, "strokeColor": "#080713"},
            title=(
                f"{rc.ETQ_TIPO[t]}: {rc.etiqueta_nodo(a)}"
                + ("" if t == "persona" else f" · {kk} persona(s) aquí")
                + (" · persona que une grupos" if puente else "")
                + (" · punto común excluido" if n in sup else "")
            ),
        )
    shown = set(mostrar)
    for u, v, dd in G.subgraph(shown).edges(data=True):
        enf = vec is None or u == foco or v == foco
        if dd["rel"] == "ref":
            net.add_edge(u, v, color=rgba("#c4a1ff", 0.92 if enf else 0.14), dashes=True, width=2.1)
        elif dd["rel"] == "declara":
            net.add_edge(u, v, color=rgba("#9d7ff5", 0.52 if enf else 0.09), width=1.6)
        else:
            net.add_edge(u, v, color=rgba("#8b7cc8", 0.34 if enf else 0.06), width=1.3, dashes=(u in sup or v in sup))
    if casos_rel:
        info = DF.set_index("id")
        yo = info.loc[r.id]
        net.add_node(
            f"caso:{r.id}",
            label=f"{r.id}\n{int(yo.prioridad)} pts",
            shape="circle",
            size=40,
            borderWidth=3,
            color={"background": "#120e28", "border": rgba(NIVEL_COL[yo.nivel], 1)},
            shadow={"enabled": True, "color": rgba(NIVEL_COL[yo.nivel], 0.5), "size": 18, "x": 0, "y": 0},
            font={"color": "#ffffff", "size": 12, "face": "Plus Jakarta Sans"},
            title=f"Caso {r.id} · prioridad {yo.nivel} · {int(yo.personas)} personas · {money(yo.exposicion)}",
        )
        for n in mostrar:
            if G.nodes[n]["tipo"] == "persona":
                net.add_edge(
                    f"caso:{r.id}",
                    n,
                    color=rgba("#c4a1ff", 0.34 if vec is None or n in vec else 0.06),
                    dashes=True,
                    width=1.2,
                )
        for n in mostrar:
            for cid in sorted(R["nodo_casos"].get(n, set()) - {r.id}):
                if cid not in info.index:
                    continue
                cn, c_ = f"caso:{cid}", info.loc[cid]
                op = 1 if vec is None or n in vec else 0.2
                if cn not in net.node_ids:
                    net.add_node(
                        cn,
                        label=f"{cid}\n{int(c_.prioridad)} pts",
                        shape="circle",
                        size=34,
                        borderWidth=2.4,
                        color={"background": rgba("#120e28", 0.96 * op), "border": rgba("#c4a1ff", op)},
                        shadow={"enabled": True, "color": rgba("#c4a1ff", 0.35 * op), "size": 12, "x": 0, "y": 0},
                        font={"color": "#ffffff", "size": 11, "face": "Plus Jakarta Sans"},
                        title=f"Caso {cid} · prioridad {c_.nivel} · {int(c_.personas)} personas · {money(c_.exposicion)}",
                    )
                net.add_edge(
                    n,
                    cn,
                    color=rgba("#6ee7d8", 0.72 * op),
                    dashes=True,
                    width=1.8,
                    title=f"{etq(n)} también aparece en {cid}",
                )
    if mostrar_sol:
        for s in D[D.id_persona.isin(r.ids)].itertuples():
            sid = f"sol:{s.id_solicitud}"
            net.add_node(
                sid,
                label=str(s.id_solicitud),
                shape="dot",
                size=7,
                color={"background": rgba("#e9d5ff", 0.88), "border": "#c4a1ff"},
                title=f"Solicitud {s.id_solicitud} · {money(s.monto)} · {s.fecha:%d/%m %H:%M}",
                font={"color": "#e9d5ff", "size": 9, "strokeWidth": 2, "strokeColor": "#080713"},
            )
            net.add_edge(f"persona:{s.id_persona}", sid, color=rgba("#c4a1ff", 0.25), width=1)
    html_net = net.generate_html().replace(
        "</head>",
        """<style>
        html,body,.card,.card-body{margin:0!important;padding:0!important;background:#080713!important;background-color:#080713!important;border:none!important;box-shadow:none!important;overflow:hidden!important;}
        #mynetwork{width:100%!important;height:560px!important;border:1px solid rgba(196,161,255,.24)!important;border-radius:16px!important;background:radial-gradient(ellipse at 50% 45%,#171130 0%,#0d0a1f 58%,#080713 100%)!important;box-sizing:border-box!important;}
        .vis-network{outline:none!important;background:transparent!important;}
        .vis-navigation .vis-button{filter:sepia(1) hue-rotate(222deg) saturate(2.1) brightness(1.08) drop-shadow(0 0 6px rgba(196,161,255,.45));opacity:.75;transition:opacity .18s;}
        .vis-navigation .vis-button:hover{opacity:1;}
        </style></head>""",
    )
    components.html(html_net, height=562)


def fila_info(a, b):
    return f'<div class="fila"><span>{a}</span><span>{b}</span></div>'


def p_red():
    if ss.caso not in set(DF.id):
        ss.caso = DF.id.iloc[0]
    ids = list(DF.id)
    top = st.columns([1.15, 3, 1.2])
    top[0].button("← Volver a Casos", key="volver", on_click=ir, args=("Casos",), use_container_width=True)
    sel = top[1].selectbox(
        "Seleccionar caso",
        ids,
        index=ids.index(ss.caso),
        label_visibility="collapsed",
        format_func=lambda c: f"{c} · prioridad {DF.set_index('id').at[c, 'nivel']} · {money(DF.set_index('id').at[c, 'exposicion'])}",
    )
    ss.caso = sel
    r = DF.set_index("id").loc[sel].rename("x")
    r.id = sel
    ss.t0.setdefault(sel, time.time())
    estado = r["estado"]
    st.markdown(
        f'<div class="card" style="padding:10px 4px">'
        f'<span class="mono" style="font-size:1.45rem;font-weight:700;color:#fff">{sel}</span> '
        f'<span style="color:rgba(255,255,255,.30)">·</span> {badge(r["nivel"])} '
        f'<span style="color:rgba(255,255,255,.30)">·</span> <span style="color:#c4a1ff;font-size:.82rem;font-weight:500">{estado}</span>'
        f'<div class="qcard-meta" style="margin-top:5px">{r["personas"]} personas · {r["negocios"]} negocios · '
        f'{r["solicitudes"]} solicitudes · {money(r["exposicion"])} · {r["provincia"]} ({r["zona"]})</div></div>',
        unsafe_allow_html=True,
    )

    h = st.columns(4)
    kpi(h[0], "Personas enlace", len(r["brid"]), "unen grupos distintos" if r["brid"] else "ninguna detectada")
    kpi(h[1], "Subgrupos", r["comunidades"], "grupos dentro del caso")
    kpi(h[2], "Distancia máxima", f"{r['saltos']} pasos", "entre dos personas")
    kpi(h[3], "Puntos comunes excluidos", r["n_ctx"], "ej. cabinas o asesores")
    st.write("")

    izq, der = st.columns([1.65, 1], gap="large")
    caso = types_ns(r, sel)
    with izq:
        sec("1. Mapa de conexiones", "Acércate o elige un elemento para ver con quién se relaciona.")
        o = st.columns([2.05, 1, 1.05, 1.05, 1])
        nodos_sel = ["Ninguna"] + sorted(r["nodos"], key=lambda n: (G.nodes[n]["tipo"] != "persona", etq(n)))
        foco = o[0].selectbox("Enfocar elemento", nodos_sel, format_func=lambda n: n if n == "Ninguna" else etq(n))
        m_sol = o[1].toggle(
            "Solicitudes",
            value=False,
            disabled=ROL == "Jurado",
            help="Solo personal autorizado." if ROL == "Jurado" else "Muestra cada solicitud individual.",
        )
        m_com = o[2].toggle("Subgrupos", value=False, help="Colorea a las personas según el subgrupo al que pertenecen.")
        m_hoj = o[3].toggle("Datos únicos", value=False, help="Muestra también datos que no se comparten.")
        m_cas = o[4].toggle("Otros casos", value=True, help="Muestra otros casos que comparten algún dato con este.")
        dibujar(caso, None if foco == "Ninguna" else foco, m_sol, m_com, m_hoj, m_cas)
        st.markdown(
            '<div class="leyenda">'
            + "".join(f'<span><span style="color:{ESTILO[t][0]}">●</span> {rc.ETQ_TIPO[t]}</span>' for t in ESTILO)
            + f'<span><span style="color:{C["rojo"]}">◎</span> Persona enlace</span>'
            f'<span><span style="color:{C["gris"]}">●</span> Punto común excluido</span>'
            f'<span><span style="color:{C["blanco"]}">⬤</span> Caso</span>'
            "<span>┅ Referencia</span></div>",
            unsafe_allow_html=True,
        )

    sen = sorted([s for s in r["senales"] if s["pts"] > 0], key=lambda s: -s["pts"])
    tipos = {}
    for n in r["nodos"]:
        tipos[G.nodes[n]["tipo"]] = tipos.get(G.nodes[n]["tipo"], 0) + 1
    ent = " · ".join(f"{v} {rc.ETQ_TIPO[k].lower()}{'s' if v > 1 and k != 'ip' else ''}" for k, v in tipos.items())

    with der:
        sec("Resumen del caso", "Contexto rápido antes de tomar una decisión.")
        st.markdown(
            '<div class="card">'
            + fila_info("Conexión principal", r["ruta_txt"] or "—")
            + fila_info("Separación máxima", f"{r['saltos']} pasos")
            + fila_info("Elementos", ent)
            + fila_info("Ventana", f"{r['solicitudes']} sol. · {r['f_ini']:%d/%m} al {r['f_fin']:%d/%m}")
            + "</div>",
            unsafe_allow_html=True,
        )
        sec("En pocas palabras")
        st.markdown(f'<div class="card" style="color:rgba(244,243,255,.86);font-size:.86rem;line-height:1.5">{r["explicacion"]}</div>', unsafe_allow_html=True)

        sec("Tu decisión", "Registra qué verificaste antes de cambiar el estado.")
        with st.container(border=True):
            st.text_area(
                "Nota de revisión (qué verificaste)",
                key=f"nota_{sel}",
                height=86,
                value=""
                if ROL == "Jurado"
                else next(
                    (
                        e["detalle"]
                        for e in reversed(ss.log)
                        if e["caso"] == sel and e["accion"] in ESTADOS and e.get("fuente") == ss.fuente_id
                    ),
                    "",
                ),
                disabled=ROL == "Jurado",
            )
            b = st.columns(3)
            opciones_dec = [
                ("Es normal", "Relación legítima"),
                ("En revisión", "En investigación"),
                ("Escalar", "Requiere escalamiento"),
            ]
            for c_, (etq_btn, acc) in zip(b, opciones_dec):
                c_.button(
                    etq_btn,
                    key=f"dec_{acc}",
                    on_click=decidir,
                    args=(sel, acc),
                    use_container_width=True,
                    disabled=ROL == "Jurado",
                    type="primary" if estado == acc else "secondary",
                )

    st.write("")
    sec("2. ¿Por qué se marcó?", "Cada señal es una pista explicable, no una acusación.")
    if not sen:
        st.caption("No se registraron señales relevantes para este caso.")
    else:
        grid = st.columns(2, gap="large")
        for idx, s in enumerate(sen):
            t_ev, x_ev, a_ev = texto_claro(s)
            grid[idx % 2].markdown(
                f'<div class="ev"><div class="ev-top"><b>{t_ev}</b>'
                f'<span style="color:{REL_COL[s["rel"]]};font-size:.76rem;font-weight:500">{s["rel"]} · +{int(s["pts"])} pts</span></div>'
                f'<div class="ev-desc">{x_ev}</div>'
                f'<div class="ev-alt">Podría ser normal: {a_ev}</div></div>',
                unsafe_allow_html=True,
            )


def types_ns(r, sel):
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
    c[1].metric(
        "Nuevas conexiones",
        int(A.nuevas_conexiones.sum()),
        int(A.nuevas_conexiones.sum() - B.nuevas_conexiones.sum()),
        delta_color="off",
    )
    c[2].metric("Casos nuevos", len(NA), len(NA) - len(NB), delta_color="off")
    c[3].metric(
        "Monto nuevo en alerta",
        money(NA.exposicion.sum()),
        int(NA.exposicion.sum() - NB.exposicion.sum()),
        delta_color="off",
    )

    izq, der = st.columns(2, gap="large")
    with izq:
        with st.container(border=True):
            sec("Solicitudes y conexiones por día")
            fig = go.Figure()
            fig.add_bar(x=S.dia, y=S.solicitudes, name="Solicitudes", marker_color=rgba(C["lila"], 0.75))
            fig.add_scatter(
                x=S.dia,
                y=S.nuevas_conexiones,
                name="Nuevas conexiones",
                mode="lines+markers",
                line=dict(color=C["amarillo"], width=3),
            )
            st.plotly_chart(tema(fig, 310), use_container_width=True)
    with der:
        with st.container(border=True):
            sec("Personas conectadas (acumulado)")
            fig = go.Figure(
                go.Scatter(
                    x=S.dia,
                    y=S.entidades_conectadas,
                    mode="lines",
                    fill="tozeroy",
                    line=dict(color=C["celeste"], width=3),
                    fillcolor=rgba(C["celeste"], 0.22),
                )
            )
            st.plotly_chart(tema(fig, 310), use_container_width=True)


# ================================================================== 5. EFECTIVIDAD
def p_eval():
    titulo(
        "¿Qué tan bien funciona?",
        "Resultados sobre casos simulados para verificar cuántos riesgos reales detecta sin generar falsas alarmas.",
    )
    ev = R["ev"]
    if ev is None:
        st.info("Sube un archivo con columna etiqueta para calcular métricas de precisión y recall.")
        return
    T = ev["tabla"].set_index("Método")
    rs, sql = T.loc["RedShield completo"], T.loc["Consulta SQL (dispositivo o teléfono compartido)"]
    c = st.columns(4)
    kpi(c[0], "Aciertos en alertas", f"{rs['Precisión (%)']}%", f"{rs['Verdaderos positivos']} de {rs['Alertas']} alertas")
    kpi(c[1], "Casos detectados", f"{rs['Recall (%)']}%", f"{rs['Verdaderos positivos']} de {ev['fraudes']} riesgos")
    kpi(c[2], "Falsas alarmas", int(rs["Falsos positivos"]), f"regla básica: {int(sql['Falsos positivos'])}")
    kpi(c[3], "Menos error vs regla simple", f"+{int(rs['Precisión (%)'] - sql['Precisión (%)'])} pts", "más aciertos")


# ================================================================== 6. DATOS Y CONTROL
def p_datos():
    titulo("Datos y control", "Carga de archivos, calidad e imparcialidad territorial, privacidad, roles y bitácora.")
    nombres = TABS_DATOS[ROL]
    tabs = dict(zip(nombres, st.tabs(nombres)))

    if "Subir archivo" in tabs:
        with tabs["Subir archivo"]:
            izq, der = st.columns([1.35, 1], gap="large")
            with izq:
                sec("Cargar nuevo archivo", "Sube un CSV o Excel con solicitudes para analizarlo con RedShield.")
                b_col1, b_col2 = st.columns([1, 1])
                b_col1.download_button(
                    "Descargar plantilla CSV",
                    rc.PLANTILLA.to_csv(index=False).encode("utf-8"),
                    file_name="plantilla_redshield.csv",
                    mime="text/csv",
                    use_container_width=True,
                )
                if imp is not None and b_col2.button("Volver a datos de prueba", use_container_width=True):
                    ss.pop("datos_import", None)
                    ss.foco = ss.caso = None
                    st.rerun()

                f = st.file_uploader("Archivo CSV o Excel", type=["csv", "xlsx"])
                if f is not None:
                    try:
                        raw = pd.read_csv(f, dtype=str) if f.name.lower().endswith(".csv") else pd.read_excel(f, dtype=str)
                    except Exception as ex:
                        st.error(f"No se pudo leer el archivo: {ex}")
                    else:
                        limpio, refs_i, rep = rc.validar(raw)
                        st.dataframe(
                            pd.DataFrame(rep, columns=["Revisión", "Resultado", "Estado"]),
                            hide_index=True,
                            use_container_width=True,
                        )
                        if limpio is not None and ROL == "Supervisor" and st.button("Analizar este archivo", type="primary"):
                            ss.datos_import = dict(sols=limpio, refs=refs_i, nombre=f.name)
                            ss.importaciones.append(
                                {
                                    "Archivo": f.name,
                                    "Solicitudes válidas": len(limpio),
                                    "Cargado por": ss.usuario,
                                    "Fecha": datetime.now().strftime("%d/%m/%Y %H:%M"),
                                }
                            )
                            ss.foco = ss.caso = None
                            st.rerun()
            with der:
                sec("Fuente activa e historial", "Origen de los datos analizados en esta sesión.")
                st.markdown(
                    '<div class="card">'
                    + fila_info("Fuente en uso", imp["nombre"] if imp else "Datos sintéticos de prueba")
                    + fila_info("Solicitudes cargadas", f"{len(D):,}")
                    + fila_info("Redes detectadas", f"{len(DF):,}")
                    + fila_info("Usuario activo", f"{ss.usuario} ({ROL})")
                    + "</div>",
                    unsafe_allow_html=True,
                )
                if ss.importaciones:
                    st.dataframe(pd.DataFrame(ss.importaciones[::-1]), hide_index=True, use_container_width=True)
                else:
                    st.caption("Aún no se han importado archivos externos en esta sesión.")

    if "Calidad y Equidad" in tabs:
        with tabs["Calidad y Equidad"]:
            cols_ = ["id_persona", "id_negocio", "dispositivo", "telefono", "direccion", "ip", "correo", "provincia", "monto"]
            comp_vals = [round(100 * (1 - D[c].isna().mean())) for c in cols_]
            nulos_vals = [int(D[c].isna().sum()) for c in cols_]
            campos_ok = sum(1 for v in comp_vals if v >= 95)

            k_cols = st.columns(4)
            kpi(k_cols[0], "Completitud promedio", f"{round(sum(comp_vals) / len(comp_vals))}%", f"{campos_ok} de {len(cols_)} campos ≥ 95%")
            kpi(k_cols[1], "Registros analizados", f"{len(D):,}", f"{D.id_persona.nunique():,} personas distintas")
            kpi(k_cols[2], "Zonas monitoreadas", f"{D.zona.nunique()}", f"{D.provincia.nunique()} provincias cubiertas")
            excl_tot = int(DF["n_ctx"].sum()) if "n_ctx" in DF.columns else 0
            kpi(k_cols[3], "Puntos comunes excluidos", f"{excl_tot}", "cabinas o asesores filtrados")

            izq, der = st.columns([1, 1.15], gap="large")
            with izq:
                sec("Calidad e integridad de campos", "Verifica datos faltantes o repetidos antes de priorizar.")
                q = pd.DataFrame(
                    {
                        "Campo": cols_,
                        "Completitud (%)": comp_vals,
                        "Valores distintos": [int(D[c].nunique()) for c in cols_],
                        "Faltantes": nulos_vals,
                    }
                )
                st.dataframe(
                    q,
                    hide_index=True,
                    use_container_width=True,
                    column_config={
                        "Completitud (%)": st.column_config.ProgressColumn("Completitud (%)", format="%d%%", min_value=0, max_value=100),
                    },
                )

            with der:
                sec("Equidad territorial por departamento", "Monitorea que ninguna zona reciba alertas desproporcionadas.")
                filas_eq = []
                for z in sorted(D.zona.dropna().unique()):
                    sol_z = int((D.zona == z).sum())
                    cs_z = DF[DF.zona == z]
                    al_z = cs_z[cs_z.prioridad >= rc.ALERTA]
                    tasa_z = round(100 * float(al_z.solicitudes.sum()) / max(sol_z, 1), 1)
                    filas_eq.append(
                        {
                            "Departamento": z,
                            "Solicitudes": sol_z,
                            "Redes en alerta": int(len(al_z)),
                            "Tasa alerta (%)": tasa_z,
                            "Excluidos": int(cs_z["n_ctx"].sum()) if "n_ctx" in cs_z.columns else 0,
                            "Monto en alerta": float(al_z.exposicion.sum()),
                        }
                    )
                eq_df = pd.DataFrame(filas_eq).sort_values("Tasa alerta (%)", ascending=False)
                if not eq_df.empty:
                    prom_tasa = round(float(eq_df["Tasa alerta (%)"].mean()), 1)
                    fig_eq = go.Figure()
                    fig_eq.add_bar(
                        x=eq_df["Departamento"],
                        y=eq_df["Tasa alerta (%)"],
                        name="Tasa de alerta (%)",
                        marker_color=rgba(C["lila"], 0.82),
                        text=eq_df["Tasa alerta (%)"].map(lambda v: f"{v}%"),
                        textposition="outside",
                    )
                    fig_eq.add_hline(
                        y=prom_tasa,
                        line_dash="dot",
                        line_color=C["celeste"],
                        annotation_text=f"Promedio: {prom_tasa}%",
                        annotation_font_color=C["celeste"],
                    )
                    st.plotly_chart(tema(fig_eq, 250), use_container_width=True)
                    st.dataframe(
                        eq_df,
                        hide_index=True,
                        use_container_width=True,
                        column_config={
                            "Monto en alerta": st.column_config.NumberColumn("Monto en alerta", format="S/ %d"),
                            "Tasa alerta (%)": st.column_config.NumberColumn("Tasa alerta (%)", format="%.1f%%"),
                        },
                    )
                st.info(
                    "Al excluir puntos comunes compartidos (como cabinas de internet o asesores frecuentes), "
                    "RedShield evita penalizar zonas donde varias personas legítimas comparten infraestructura."
                )

    if "Privacidad y Roles" in tabs:
        with tabs["Privacidad y Roles"]:
            izq, der = st.columns([1.25, 1], gap="large")
            with izq:
                sec("Protección de datos y privacidad", "Cumplimiento de principios de minimización (Ley N.º 29733) y supervisión humana.")
                pilares = [
                    (
                        "1. Enmascaramiento automático en pantalla",
                        "Oculta datos personales identificables",
                        "Los teléfonos, correos, direcciones e IPs se muestran parcialmente enmascarados en las vistas generales para reducir exposición innecesaria sin perder trazabilidad estructural.",
                    ),
                    (
                        "2. Análisis estructural, sin caja negra",
                        "Sin decisiones automatizadas ni sesgo opaco",
                        "El motor evalúa únicamente relaciones entre solicitudes dentro de la sesión. Cada alerta detalla sus señales y presenta siempre una posible explicación legítima.",
                    ),
                    (
                        "3. Compuerta humana obligatoria",
                        "La decisión final siempre es de una persona",
                        "RedShield nunca rechaza créditos ni acusa automáticamente. Ordena qué expedientes revisar primero según el tiempo disponible y registra la decisión motivada del analista.",
                    ),
                ]
                for tit_p, sub_p, desc_p in pilares:
                    st.markdown(
                        f'<div class="ev"><div class="ev-top"><b>{tit_p}</b>'
                        f'<span style="color:{C["celeste"]};font-size:.76rem;font-weight:500">{sub_p}</span></div>'
                        f'<div class="ev-desc">{desc_p}</div></div>',
                        unsafe_allow_html=True,
                    )

                sec("Ejemplo de enmascaramiento en interfaz", "Así se protegen los atributos sensibles al navegar.")
                st.markdown(
                    '<div class="card">'
                    + fila_info("Teléfono de contacto", "987654321  →  ***-***-321")
                    + fila_info("Correo electrónico", "ana.torres@negocio.pe  →  a***@negocio.pe")
                    + fila_info("Dirección IP", "190.23.45.18  →  190.23.*.*")
                    + fila_info("Documento / ID", "SOL-48102  →  Enlace estructurado (sin DNI visible)")
                    + "</div>",
                    unsafe_allow_html=True,
                )

            with der:
                sec("Roles y permisos de acceso", f"Sesión actual: {ss.usuario} ({ROL}).")
                matriz_roles = pd.DataFrame(
                    [
                        {
                            "Capacidad": "Explorar mapa neuronal y casos",
                            "Jurado": "Sí",
                            "Analista": "Sí",
                            "Supervisor": "Sí",
                        },
                        {
                            "Capacidad": "Ver detalle de solicitudes individuales",
                            "Jurado": "Restringido",
                            "Analista": "Sí",
                            "Supervisor": "Sí",
                        },
                        {
                            "Capacidad": "Registrar decisiones y notas",
                            "Jurado": "No (solo lectura)",
                            "Analista": "Sí",
                            "Supervisor": "Sí",
                        },
                        {
                            "Capacidad": "Descargar listas y bitácora CSV",
                            "Jurado": "No",
                            "Analista": "Sí",
                            "Supervisor": "Sí",
                        },
                        {
                            "Capacidad": "Importar archivos y ver pantalla Inicio",
                            "Jurado": "No",
                            "Analista": "No",
                            "Supervisor": "Sí",
                        },
                    ]
                )
                st.dataframe(matriz_roles, hide_index=True, use_container_width=True)
                st.caption(
                    "Los visitantes en modo Jurado operan en solo lectura y no pueden modificar estados ni exportar información sensible."
                )

    if "Decisiones y Auditoría" in tabs:
        with tabs["Decisiones y Auditoría"]:
            lg = [e for e in ss.log if e.get("fuente") == ss.fuente_id]
            sec("Registro auditable de decisiones", "Cada verificación humana queda guardada con usuario, rol, fecha y justificación.")
            if not lg:
                st.info("Aún no hay decisiones registradas para esta fuente de datos. Entra a 'Detalle del caso' para evaluar una red.")
            else:
                df_lg = pd.DataFrame(lg)
                tiempos = [e["segundos"] for e in lg if e.get("segundos") is not None]
                prom_seg = f"{round(sum(tiempos) / len(tiempos))} s" if tiempos else "—"
                esc_n = sum(1 for e in lg if e.get("accion") == "Requiere escalamiento")
                leg_n = sum(1 for e in lg if e.get("accion") == "Relación legítima")

                ka = st.columns(4)
                kpi(ka[0], "Eventos registrados", f"{len(lg)}", "acciones auditables")
                kpi(ka[1], "Escalados", f"{esc_n}", "requieren revisión profunda")
                kpi(ka[2], "Relación legítima", f"{leg_n}", "descartados con sustento")
                kpi(ka[3], "Tiempo medio", prom_seg, "por decisión registrada")

                acciones_disp = ["Todas"] + sorted(df_lg["accion"].unique().tolist())
                filtro_acc = st.selectbox("Filtrar por acción", acciones_disp, key="filtro_auditoria")
                vista_lg = df_lg if filtro_acc == "Todas" else df_lg[df_lg["accion"] == filtro_acc]
                vista_lg = vista_lg.iloc[::-1].rename(
                    columns={
                        "ts": "Fecha y hora",
                        "usuario": "Usuario",
                        "rol": "Rol",
                        "caso": "Caso",
                        "accion": "Acción",
                        "detalle": "Nota / Evidencia",
                        "segundos": "Duración (s)",
                    }
                )
                cols_ver = [c for c in ["Fecha y hora", "Caso", "Acción", "Usuario", "Rol", "Nota / Evidencia", "Duración (s)"] if c in vista_lg.columns]
                st.dataframe(vista_lg[cols_ver], hide_index=True, use_container_width=True)
                st.download_button(
                    "Descargar bitácora de auditoría (CSV)",
                    vista_lg[cols_ver].to_csv(index=False).encode("utf-8"),
                    file_name="redshield_auditoria.csv",
                    mime="text/csv",
                )


{
    "Inicio": p_inicio,
    "Casos": p_inv,
    "Detalle del caso": p_red,
    "Evolución": p_temporal,
    "Efectividad": p_eval,
    "Datos y control": p_datos,
}[ss.panel]()

st.markdown(
    """
    <div class="rs-horizon-footer">
      <div style="font-family:'Plus Jakarta Sans',sans-serif;font-size:1.35rem;font-weight:700;color:#fff;margin-bottom:6px;">
        Supervisión inteligente con respaldo humano
      </div>
      <div style="font-size:0.86rem;color:rgba(244,243,255,.72);">
        RedShield · Prototipo con datos de prueba · La decisión final siempre es humana.
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)
