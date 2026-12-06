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
        const dots = Array.from({length: 85}, (_, i) => ({
          x: Math.random() * W, y: Math.random() * H,
          vx: (Math.random() - 0.5) * 0.35, vy: (Math.random() - 0.5) * 0.35,
          r: 0.9 + Math.random() * 1.9, c: cols[i % cols.length], a: 0.25 + Math.random() * 0.48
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
              if (d < 98){
                ctx.globalAlpha = (1 - d / 98) * 0.14;
                ctx.strokeStyle = '#c4a1ff'; ctx.lineWidth = 0.7;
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
    "Jurado": ["Calidad", "Roles", "Privacidad", "Equidad por zona"],
    "Analista": ["Calidad", "Roles", "Decisiones", "Privacidad", "Equidad por zona"],
    "Supervisor": ["Subir archivo", "Calidad", "Historial", "Roles", "Decisiones", "Privacidad", "Equidad por zona"],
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
    "persona": (C["azul"], "dot"),
    "negocio": (C["lila"], "hexagon"),
    "dispositivo": (C["naranja"], "square"),
    "telefono": (C["amarillo"], "triangle"),
    "direccion": (C["verde"], "diamond"),
    "ip": (C["celeste"], "triangleDown"),
    "correo": (C["rosa"], "star"),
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
    cols = st.columns([1.4] + [ANCHOS[p] for p in PERMITIDOS] + [1.2])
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
        f'<div style="text-align:right;font-size:.78rem;color:rgba(255,255,255,.58);padding-top:.5rem">'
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
#det{box-sizing:border-box;position:absolute;left:12px;bottom:48px;max-height:calc(100% - 104px);width:min(315px,48%);display:flex;flex-direction:column;background:rgba(16,14,34,.95);border:1px solid rgba(196,161,255,.32);border-radius:16px;padding:13px 15px;backdrop-filter:blur(10px);z-index:4;box-shadow:0 12px 36px rgba(0,0,0,.8)}
#det[hidden]{display:none}
#det .t{font-weight:800;font-size:15px;margin-bottom:2px}
#det .loc{font-size:12px;color:#c4a1ff;margin-bottom:3px}
#det .s{font-size:12.5px;color:rgba(255,255,255,.78);line-height:1.4;margin-bottom:8px}
#det .h{font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:rgba(255,255,255,.65);margin-bottom:5px}
#sig{overflow-y:auto;flex:1;min-height:0;padding-right:4px;margin-bottom:9px}
.sg{margin:0 0 6px;padding:7px 9px;border-radius:10px;background:rgba(255,255,255,.06);border-left:3px solid #f5d66f;font-size:12.5px;line-height:1.35}
.sg b{display:block;font-size:12.5px}
.sg .p{float:right;font-size:11px;color:rgba(255,255,255,.65);margin-left:6px}
.sg .a{display:block;margin-top:3px;font-size:11.5px;color:rgba(255,255,255,.65);font-style:italic}
#det .r{display:flex;gap:8px;align-items:center}
#msg{font-size:11.5px;color:#f5d66f}
#rev{background:linear-gradient(90deg,#c4a1ff,#f4f3ff);color:#080713;border:none;font-size:13px}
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
 <div id="det" hidden><div class="t"></div><div class="loc"></div><div class="s"></div><div class="h">Cuestiones sospechosas</div><div id="sig"></div><div class="r"><button id="rev">Revisar →</button><button id="x">✕</button><span id="msg"></span></div></div>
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



ESFERA_HTML = r"""<!DOCTYPE html><html><head><meta charset="utf-8"><style>
html,body{margin:0;height:100%;background:transparent;overflow:hidden;font-family:'DM Sans',sans-serif}
#box{position:relative;width:100%;height:100%;border-radius:16px;overflow:hidden;border:1px solid rgba(196,161,255,.22);background:radial-gradient(circle at 50% 50%,rgba(139,92,246,.2),rgba(8,7,19,.86) 78%)}
canvas{width:100%;height:100%;display:block}
.cap{position:absolute;left:14px;right:14px;bottom:10px;display:flex;justify-content:space-between;font-size:11px;color:rgba(233,213,255,.78);pointer-events:none}
</style></head><body><div id="box"><canvas id="c"></canvas><div class="cap"><span>Esfera neuronal financiera · RedShield</span><span>Mueve el cursor para rotar</span></div></div>
<script>
const cv=document.getElementById('c'),ctx=cv.getContext('2d'),box=document.getElementById('box');
let W=460,H=300;const pal=['#c4a1ff','#a855f7','#8b5cf6','#e9d5ff','#6ee7d8'];
function res(){const r=box.getBoundingClientRect();W=r.width||460;H=r.height||300;cv.width=W;cv.height=H;}
res();new ResizeObserver(res).observe(box);
const R=Math.min(W,H)*.31,pts=[],ga=Math.PI*(3-Math.sqrt(5));
for(let i=0;i<540;i++){const y=1-(i/539)*2,rr=Math.sqrt(Math.max(0,1-y*y)),th=ga*i;pts.push({tx:Math.cos(th)*rr*R,ty:y*R,tz:Math.sin(th)*rr*R,sx:(Math.random()-.5)*W*1.5,sy:(Math.random()-.5)*H*1.5,sz:(Math.random()-.5)*360,sz2:1.1+Math.random()*1.8,c:i%15===0?'#6ee7d8':pal[i%4],a:.5+Math.random()*.5});}
for(let i=0;i<260;i++){const ang=(i/260)*Math.PI*2,band=i%2===0?1.48:1.72,rad=R*(band+(Math.random()-.5)*.12),rx=Math.cos(ang)*rad,rz=Math.sin(ang)*rad,tl=i%2===0?.35:-.25;pts.push({tx:rx,ty:rz*Math.sin(tl),tz:rz*Math.cos(tl),sx:(Math.random()-.5)*W*1.5,sy:(Math.random()-.5)*H*1.5,sz:(Math.random()-.5)*360,sz2:1+Math.random()*1.5,c:i%4===0?'#e9d5ff':'#c4a1ff',a:.4+Math.random()*.5});}
let mx=0,my=0,act=false;cv.addEventListener('pointermove',e=>{const r=cv.getBoundingClientRect();mx=(e.clientX-r.left-W/2)/(W/2);my=(e.clientY-r.top-H/2)/(H/2);act=true;});cv.addEventListener('pointerleave',()=>act=false);
const t0=performance.now();
function loop(now){
  const el=(now-t0)/1000,m=Math.min(1,el/1.8),em=1-Math.pow(1-m,3);
  ctx.clearRect(0,0,W,H);
  const ry=el*.26+(act?mx*.5:0),rx=.2+(act?my*.3:0),cy=Math.cos(ry),sy=Math.sin(ry),cx=Math.cos(rx),sx=Math.sin(rx),pr=[];
  for(const p of pts){
    const ix=p.sx+(p.tx-p.sx)*em,iy=p.sy+(p.ty-p.sy)*em,iz=p.sz+(p.tz-p.sz)*em;
    const x1=ix*cy-iz*sy,z1=iz*cy+ix*sy,y2=iy*cx-z1*sx,z2=z1*cx+iy*sx,sc=480/Math.max(100,480+z2);
    pr.push({x:W/2+x1*sc,y:H/2+y2*sc,z:z2,s:p.sz2*sc,c:p.c,a:p.a*Math.max(.18,Math.min(1,(z2+R*2)/(R*3.4)))});
  }
  pr.sort((a,b)=>b.z-a.z);
  for(const q of pr){ctx.globalAlpha=q.a;ctx.fillStyle=q.c;ctx.beginPath();ctx.arc(q.x,q.y,Math.max(.7,q.s),0,Math.PI*2);ctx.fill();}
  ctx.globalAlpha=1;requestAnimationFrame(loop);
}
requestAnimationFrame(loop);
</script></body></html>"""

def p_inicio():
    h_izq, h_der = st.columns([1.25, 1], gap="large")
    with h_izq:
        st.markdown(
            '<div class="kicker">● Escudo financiero en red · Datos de prueba · La decisión final siempre es humana</div>',
            unsafe_allow_html=True,
        )
        st.markdown('<div class="hero-t">Supervisión crediticia y redes de riesgo ocultas</div>', unsafe_allow_html=True)
        pend = DF[(DF.estado == "Pendiente") & (DF.prioridad >= rc.ALERTA)]
        alta = pend[pend.nivel == "Alta"]
        if len(pend):
            t = pend.iloc[0]
            res = (
                f"Tienes <b>{len(pend)} casos pendientes</b> ({len(alta)} urgentes). "
                f"El principal es <b>{t.id}</b>: {t.personas} personas y {money(t.exposicion)} por revisar."
            )
        else:
            res = "No quedan casos pendientes de prioridad media o alta."
        st.markdown(f'<div class="sub">{res}</div>', unsafe_allow_html=True)
    with h_der:
        components.html(ESFERA_HTML, height=270)

    activos = DF[(DF.prioridad >= rc.ALERTA) & (DF.estado != "Relación legítima")]
    c = st.columns(4)
    kpi(c[0], "Solicitudes", f"{len(D):,}", f"{D.id_persona.nunique():,} personas analizadas")
    kpi(c[1], "Grupos detectados", R["redes"], f"{len(DF)} con señales por revisar")
    kpi(c[2], "Pendientes", len(pend), f"{len(alta)} de prioridad alta", C["rojo"])
    kpi(c[3], "Monto bajo revisión", money(activos.exposicion.sum()), "No es pérdida confirmada")
    st.write("")

    izq, der = st.columns([1.55, 1], gap="large")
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
                    a, b1, b2 = st.columns([2.55, 0.85, 0.85])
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
        net.add_node(
            n,
            label=rc.etiqueta_nodo(a),
            shape=forma,
            size=(26 if puente else 16) if t == "persona" else 14 + 6 * min(kk, 8),
            color={"background": rgba(col, op), "border": rgba(C["rojo"] if puente else "#ffffff", op)},
            borderWidth=4 if (puente or n == foco) else 1.5,
            shapeProperties={"borderDashes": [4, 4] if n in sup else False},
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
            net.add_edge(u, v, color=rgba(C["lila"], 0.95 if enf else 0.12), dashes=True, width=2.2)
        elif dd["rel"] == "declara":
            net.add_edge(u, v, color=rgba(C["lila"], 0.6 if enf else 0.1), width=1.6)
        else:
            net.add_edge(u, v, color=rgba("#ffffff", 0.34 if enf else 0.06), width=1.4, dashes=(u in sup or v in sup))
    if casos_rel:
        info = DF.set_index("id")
        yo = info.loc[r.id]
        net.add_node(
            f"caso:{r.id}",
            label=f"{r.id}\n{int(yo.prioridad)} pts",
            shape="circle",
            size=42,
            borderWidth=3,
            color={"background": rgba("#100e22", 0.96), "border": rgba(NIVEL_COL[yo.nivel], 1)},
            font={"color": "#ffffff", "size": 12, "face": "Plus Jakarta Sans"},
            title=f"Caso {r.id} · prioridad {yo.nivel} · {int(yo.personas)} personas · {money(yo.exposicion)}",
        )
        for n in mostrar:
            if G.nodes[n]["tipo"] == "persona":
                net.add_edge(
                    f"caso:{r.id}",
                    n,
                    color=rgba(C["blanco"], 0.3 if vec is None or n in vec else 0.06),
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
                        size=36,
                        borderWidth=2.5,
                        color={"background": rgba("#100e22", 0.96 * op), "border": rgba(C["lila"], op)},
                        font={"color": "#ffffff", "size": 11, "face": "Plus Jakarta Sans"},
                        title=f"Caso {cid} · prioridad {c_.nivel} · {int(c_.personas)} personas · {money(c_.exposicion)}",
                    )
                net.add_edge(
                    n,
                    cn,
                    color=rgba(C["blanco"], 0.8 * op),
                    dashes=True,
                    width=2,
                    title=f"{etq(n)} también aparece en {cid}",
                )
    if mostrar_sol:
        for s in D[D.id_persona.isin(r.ids)].itertuples():
            sid = f"sol:{s.id_solicitud}"
            net.add_node(
                sid,
                label=str(s.id_solicitud),
                shape="dot",
                size=8,
                color=rgba("#ffffff", 0.85),
                title=f"Solicitud {s.id_solicitud} · {money(s.monto)} · {s.fecha:%d/%m %H:%M}",
                font={"size": 9},
            )
            net.add_edge(f"persona:{s.id_persona}", sid, color=rgba("#ffffff", 0.22), width=1)
    components.html(net.generate_html(), height=580)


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
        f'<div class="card" style="padding:12px 4px">'
        f'<span class="mono" style="font-size:1.45rem;font-weight:700;color:#fff">{sel}</span> '
        f'<span style="color:rgba(255,255,255,.30)">·</span> {badge(r["nivel"])} '
        f'<span style="color:rgba(255,255,255,.30)">·</span> <span style="color:#c4a1ff;font-size:.82rem;font-weight:500">{estado}</span>'
        f'<div class="qcard-meta" style="margin-top:6px">{r["personas"]} personas · {r["negocios"]} negocios · '
        f'{r["solicitudes"]} solicitudes · {money(r["exposicion"])} · {r["provincia"]} ({r["zona"]})</div></div>',
        unsafe_allow_html=True,
    )

    h = st.columns(4)
    kpi(h[0], "Personas enlace", len(r["brid"]), "unen grupos distintos" if r["brid"] else "ninguna detectada")
    kpi(h[1], "Subgrupos", r["comunidades"], "grupos dentro del caso")
    kpi(h[2], "Distancia máxima", f"{r['saltos']} pasos", "entre dos personas")
    kpi(h[3], "Puntos comunes excluidos", r["n_ctx"], "ej. cabinas o asesores")
    st.write("")

    izq, der = st.columns([1.8, 1], gap="large")
    caso = types_ns(r, sel)
    with izq:
        sec("1. Mapa de conexiones", "Acércate o elige un elemento para ver con quién se relaciona.")
        o = st.columns([2.1, 1, 1.05, 1.05, 1])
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
        st.markdown(
            '<div class="card">'
            + fila_info("Cómo se conectan", r["ruta_txt"] or "—")
            + fila_info("Pasos de separación", r["saltos"])
            + fila_info("Qué incluye", ent)
            + fila_info("Actividad", f"{r['solicitudes']} solicitudes · {r['f_ini']:%d/%m} al {r['f_fin']:%d/%m}")
            + fila_info("Motivo principal", motivo)
            + fila_info("Posible razón normal", " · ".join(alts[:2]) or "—")
            + "</div>",
            unsafe_allow_html=True,
        )

        sec("2. ¿Por qué se marcó?", "Cada señal es una pista, no una acusación.")
        for s in sen:
            t_ev, x_ev, a_ev = texto_claro(s)
            st.markdown(
                f'<div class="ev"><div class="ev-top"><b>{t_ev}</b>'
                f'<span style="color:{REL_COL[s["rel"]]};font-size:.76rem;font-weight:500">{s["rel"]}</span></div>'
                f'<div class="ev-desc">{x_ev}</div>'
                f'<div class="ev-alt">Podría ser normal: {a_ev}</div></div>',
                unsafe_allow_html=True,
            )

        sec("3. En pocas palabras")
        st.markdown(f'<div class="card">{r["explicacion"]}</div>', unsafe_allow_html=True)

        sec("4. Tu decisión")
        with st.container(border=True):
            st.text_area(
                "Nota de revisión (qué verificaste)",
                key=f"nota_{sel}",
                height=80,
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
    titulo("Datos y control", "Carga de archivos, calidad de información, permisos por rol y privacidad.")
    nombres = TABS_DATOS[ROL]
    tabs = dict(zip(nombres, st.tabs(nombres)))
    if "Subir archivo" in tabs:
        with tabs["Subir archivo"]:
            st.markdown("Sube un archivo CSV o Excel para analizarlo con RedShield.")
            st.download_button(
                "Descargar plantilla CSV",
                rc.PLANTILLA.to_csv(index=False).encode("utf-8"),
                file_name="plantilla_redshield.csv",
                mime="text/csv",
            )
            f = st.file_uploader("Archivo CSV o Excel", type=["csv", "xlsx"])
            if f is not None:
                try:
                    raw = pd.read_csv(f, dtype=str) if f.name.lower().endswith(".csv") else pd.read_excel(f, dtype=str)
                except Exception as ex:
                    st.error(f"No se pudo leer el archivo: {ex}")
                else:
                    limpio, refs_i, rep = rc.validar(raw)
                    st.dataframe(pd.DataFrame(rep, columns=["Revisión", "Resultado", "Estado"]), hide_index=True, use_container_width=True)
                    if limpio is not None and ROL == "Supervisor" and st.button("Analizar este archivo", type="primary"):
                        ss.datos_import = dict(sols=limpio, refs=refs_i, nombre=f.name)
                        ss.foco = ss.caso = None
                        st.rerun()
    if "Calidad" in tabs:
        with tabs["Calidad"]:
            cols_ = ["id_persona", "id_negocio", "dispositivo", "telefono", "direccion", "ip", "correo", "provincia", "monto"]
            q = pd.DataFrame(
                {
                    "Dato": cols_,
                    "Completitud (%)": [round(100 * (1 - D[c].isna().mean())) for c in cols_],
                    "Valores distintos": [int(D[c].nunique()) for c in cols_],
                }
            )
            st.dataframe(q, hide_index=True, use_container_width=True)
    if "Roles" in tabs:
        with tabs["Roles"]:
            st.info("Jurado: solo lectura · Analista: gestión de casos · Supervisor: acceso completo e importación.")
    if "Decisiones" in tabs:
        with tabs["Decisiones"]:
            lg = [e for e in ss.log if e.get("fuente") == ss.fuente_id]
            st.dataframe(pd.DataFrame(lg), hide_index=True, use_container_width=True) if lg else st.caption("Sin decisiones registradas.")
    if "Privacidad" in tabs:
        with tabs["Privacidad"]:
            st.success("Datos sensibles enmascarados en pantalla. La decisión final siempre es humana.")
    if "Equidad por zona" in tabs:
        with tabs["Equidad por zona"]:
            st.caption("Monitoreo de distribución territorial de alertas activo.")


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
