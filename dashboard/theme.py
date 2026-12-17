"""Dark navy cybersecurity SOC theme with Smart Airport aviation background & glassmorphism."""

import base64
from pathlib import Path
import streamlit as st


RISK_COLORS = {
    "HIGH": "#EF4444",       # Red
    "CRITICAL": "#EF4444",   # Red
    "MALICIOUS": "#EF4444",
    "MEDIUM": "#F59E0B",     # Orange
    "LOW": "#10B981",        # Green
    "BENIGN": "#10B981",
    "UNCERTAIN": "#8B5CF6",  # Purple
}

BG_IMAGE_PATH = Path(__file__).resolve().parent / "assets" / "airport_bg.jpg"


@st.cache_data(show_spinner=False)
def _load_bg_base64(path_str: str) -> str:
    p = Path(path_str)
    if not p.exists():
        return ""
    return base64.b64encode(p.read_bytes()).decode("ascii")


def apply_soc_theme() -> None:
    """Inject dark navy cybersecurity CSS layered over the airport aviation backdrop."""
    bg_b64 = _load_bg_base64(str(BG_IMAGE_PATH))

    if bg_b64:
        app_bg_css = f"""
            background-image:
                linear-gradient(135deg, rgba(6, 11, 25, 0.80) 0%, rgba(10, 17, 40, 0.78) 55%, rgba(15, 23, 42, 0.86) 100%),
                url("data:image/jpeg;base64,{bg_b64}");
            background-size: cover;
            background-position: center center;
            background-repeat: no-repeat;
            background-attachment: fixed;
        """
    else:
        app_bg_css = "background-color: #0A1128;"

    st.markdown(
        f"""
        <style>
        .stApp {{
            {app_bg_css}
            color: #F8FAFC;
        }}
        [data-testid="stSidebar"] {{
            background: rgba(6, 11, 25, 0.88);
            backdrop-filter: blur(12px);
            -webkit-backdrop-filter: blur(12px);
            border-right: 1px solid rgba(56, 189, 248, 0.22);
        }}
        [data-testid="stHeader"] {{
            background: rgba(6, 11, 25, 0.35);
            backdrop-filter: blur(6px);
        }}
        h1, h2, h3, h4, p, label, .stMarkdown, .stText {{
            color: #F8FAFC !important;
        }}
        .soc-hero {{
            background: linear-gradient(120deg, rgba(15, 23, 42, 0.78), rgba(22, 34, 61, 0.65));
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
            border: 1px solid rgba(56, 189, 248, 0.28);
            border-radius: 14px;
            padding: 20px 24px;
            margin-bottom: 18px;
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
        }}
        .soc-hero-tag {{
            display: inline-block;
            font-size: 0.72rem;
            font-weight: 700;
            letter-spacing: 0.12em;
            text-transform: uppercase;
            color: #38BDF8;
            background: rgba(56, 189, 248, 0.14);
            border: 1px solid rgba(56, 189, 248, 0.35);
            border-radius: 999px;
            padding: 3px 10px;
            margin-bottom: 8px;
        }}
        .soc-card {{
            background: linear-gradient(145deg, rgba(15, 23, 42, 0.84), rgba(22, 34, 61, 0.78));
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
            border: 1px solid rgba(148, 163, 184, 0.22);
            border-radius: 12px;
            padding: 16px;
            margin-bottom: 12px;
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.28);
        }}
        .soc-metric-label {{
            font-size: 0.78rem;
            color: #CBD5E1;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}
        .soc-metric-value {{
            font-size: 1.75rem;
            font-weight: 700;
            color: #F8FAFC;
            margin-top: 4px;
        }}
        [data-testid="stForm"],
        [data-testid="stExpander"] {{
            background: rgba(15, 23, 42, 0.82);
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
            border: 1px solid rgba(56, 189, 248, 0.20);
            border-radius: 12px;
        }}
        [data-testid="stMetric"] {{
            background: rgba(15, 23, 42, 0.78);
            backdrop-filter: blur(8px);
            border: 1px solid rgba(148, 163, 184, 0.20);
            border-radius: 10px;
            padding: 12px 14px;
        }}
        .stTabs [data-baseweb="tab-panel"] {{
            background: rgba(15, 23, 42, 0.72);
            backdrop-filter: blur(8px);
            border-radius: 0 12px 12px 12px;
            padding: 16px;
            border: 1px solid rgba(148, 163, 184, 0.16);
        }}
        .stButton > button {{
            background: linear-gradient(135deg, #1D4ED8, #0284C7);
            color: #F8FAFC;
            border: 1px solid rgba(56, 189, 248, 0.45);
            border-radius: 8px;
            font-weight: 600;
        }}
        .stButton > button:hover {{
            background: linear-gradient(135deg, #2563EB, #0EA5E9);
            border-color: #7DD3FC;
        }}
        .badge-high {{
            background-color: rgba(239, 68, 68, 0.22);
            color: #FCA5A5;
            border: 1px solid #EF4444;
            padding: 2px 8px;
            border-radius: 6px;
            font-weight: 600;
            font-size: 0.8rem;
        }}
        .badge-medium {{
            background-color: rgba(245, 158, 11, 0.22);
            color: #FCD34D;
            border: 1px solid #F59E0B;
            padding: 2px 8px;
            border-radius: 6px;
            font-weight: 600;
            font-size: 0.8rem;
        }}
        .badge-low {{
            background-color: rgba(16, 185, 129, 0.22);
            color: #6EE7B7;
            border: 1px solid #10B981;
            padding: 2px 8px;
            border-radius: 6px;
            font-weight: 600;
            font-size: 0.8rem;
        }}
        .badge-uncertain {{
            background-color: rgba(139, 92, 246, 0.22);
            color: #C4B5FD;
            border: 1px solid #8B5CF6;
            padding: 2px 8px;
            border-radius: 6px;
            font-weight: 600;
            font-size: 0.8rem;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_hero_banner(tag: str, title: str, subtitle: str) -> None:
    st.markdown(
        f"""
        <div class="soc-hero">
            <div class="soc-hero-tag">{tag}</div>
            <h1 style="margin: 0; font-size: 1.85rem;">{title}</h1>
            <p style="margin: 6px 0 0 0; color: #CBD5E1 !important; font-size: 0.96rem;">{subtitle}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_metric_card(label: str, value: str | int, accent_color: str = "#38BDF8") -> None:
    st.markdown(
        f"""
        <div class="soc-card" style="border-left: 4px solid {accent_color};">
            <div class="soc-metric-label">{label}</div>
            <div class="soc-metric-value">{value}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def risk_badge_html(category: str) -> str:
    cat = (category or "UNCERTAIN").upper()
    cls = {
        "HIGH": "badge-high",
        "CRITICAL": "badge-high",
        "MALICIOUS": "badge-high",
        "MEDIUM": "badge-medium",
        "LOW": "badge-low",
        "BENIGN": "badge-low",
    }.get(cat, "badge-uncertain")
    return f'<span class="{cls}">{cat}</span>'


def plotly_dark_layout(fig, title: str = ""):
    fig.update_layout(
        title=title,
        paper_bgcolor="rgba(15, 23, 42, 0.84)",
        plot_bgcolor="rgba(15, 23, 42, 0.65)",
        font=dict(color="#F8FAFC"),
        margin=dict(l=20, r=20, t=45, b=20),
    )
    return fig
