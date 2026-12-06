"""
theme.py · Identidad visual y utilidades de tema para RedShield
"""
from pathlib import Path
import streamlit as st

PALETTE = {
    "rojo": "#fc4f4f",
    "naranja": "#ff8a62",
    "amarillo": "#f5d66f",
    "verde": "#96f0a8",
    "lila": "#c4a1ff",
    "azul": "#8ab4ff",
    "celeste": "#6ee7d8",
    "rosa": "#ff9ad5",
    "gris": "#9a97b5",
    "blanco": "#f4f3ff",
    "bg_primary": "#080713",
    "bg_secondary": "#100e22",
    "bg_sidebar": "#0b0a18",
}

NIVEL_COL = {"Alta": PALETTE["rojo"], "Media": PALETTE["amarillo"], "Baja": PALETTE["verde"]}
REL_COL = {"Alta relevancia": PALETTE["rojo"], "Revisar": PALETTE["amarillo"], "Contextualizar": PALETTE["verde"]}
ESCALA = [[0, PALETTE["verde"]], [0.3, "#f5e27a"], [0.6, PALETTE["naranja"]], [1, PALETTE["rojo"]]]
COM_COL = [PALETTE["azul"], PALETTE["rosa"], PALETTE["celeste"], PALETTE["amarillo"], PALETTE["lila"], PALETTE["naranja"]]


def rgba(hex_color: str, alpha: float) -> str:
    h = hex_color.lstrip("#")
    return f"rgba({int(h[:2], 16)},{int(h[2:4], 16)},{int(h[4:], 16)},{alpha})"


def cargar_css(ruta_css: str = "assets/style.css") -> None:
    """Inyecta la hoja de estilos externa de forma segura para Streamlit Cloud."""
    archivo = Path(__file__).resolve().parent / ruta_css
    if archivo.exists():
        css = archivo.read_text(encoding="utf-8")
        st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)


def aplicar_tema_plotly(fig, alto: int = 300):
    fig.update_layout(
        template="plotly_dark",
        height=alto,
        margin=dict(l=8, r=8, t=20, b=8),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color=PALETTE["blanco"], family="DM Sans, sans-serif"),
        legend=dict(orientation="h", y=-0.18),
    )
    fig.update_xaxes(gridcolor="rgba(255,255,255,.06)")
    fig.update_yaxes(gridcolor="rgba(255,255,255,.06)")
    return fig
