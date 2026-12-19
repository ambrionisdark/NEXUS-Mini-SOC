import html
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import streamlit as st

from alerts.storage import (
    add_alert_note,
    get_alert_evidence,
    get_alert_notes,
    link_alert_evidence,
    update_alert_status,
)

# ==========================================
# PAGE CONFIGURATION
# ==========================================
st.set_page_config(
    page_title="NEXUS | Security Operations Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

DATABASE_PATH = Path(__file__).resolve().parents[1] / "database" / "mini_soc.db"

# ==========================================
# THEME SELECTION — DARK IS THE DEFAULT
# ==========================================
if "nexus_theme" not in st.session_state:
    st.session_state.nexus_theme = "Dark"

THEMES = {
    "Dark": {
        "app_bg": "#080d18",
        "sidebar_bg": "#0d1423",
        "surface": "#101827",
        "surface_alt": "#131f32",
        "text": "#e2e8f0",
        "heading": "#f8fafc",
        "muted": "#94a3b8",
        "subtle": "#64748b",
        "border": "#263750",
        "accent": "#38bdf8",
        "accent_bg": "#102b42",
        "input_bg": "#111c2d",
        "button_bg": "#172c4a",
        "button_text": "#bfdbfe",
        "hero_start": "#101f36",
        "hero_end": "#102b42",
        "table_head": "#17263b",
        "table_alt": "#0d1727",
        "chart_track": "#1e293b",
        "chart_1": "#38bdf8",
        "chart_2": "#a78bfa",
        "chart_3": "#f87171",
    },
    "Light": {
        "app_bg": "#f3f6fb",
        "sidebar_bg": "#ffffff",
        "surface": "#ffffff",
        "surface_alt": "#f8fafc",
        "text": "#243247",
        "heading": "#142238",
        "muted": "#52637a",
        "subtle": "#718096",
        "border": "#d7e0ec",
        "accent": "#0878bd",
        "accent_bg": "#e5f4ff",
        "input_bg": "#ffffff",
        "button_bg": "#e8f3fc",
        "button_text": "#075985",
        "hero_start": "#e7f3ff",
        "hero_end": "#f4f9ff",
        "table_head": "#eaf1f8",
        "table_alt": "#f7faff",
        "chart_track": "#e7edf5",
        "chart_1": "#0878bd",
        "chart_2": "#7c3aed",
        "chart_3": "#dc4545",
    },
}
T = THEMES[st.session_state.nexus_theme]

# ==========================================
# THEME-AWARE CSS
# Keep Streamlit's sidebar toggle, while hiding only the
# unrelated top-right menu and Deploy control.
# ==========================================
st.html(f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

:root {{
  color-scheme: {'dark' if st.session_state.nexus_theme == 'Dark' else 'light'};
}}
html, body, [class*="css"] {{
  font-family: 'Inter', sans-serif;
  font-size: 16px;
  -webkit-font-smoothing: antialiased;
}}
/* Readable typography across the entire dashboard */
[data-testid="stMarkdownContainer"] p,
[data-testid="stWidgetLabel"] p,
[data-testid="stMarkdownContainer"] li {{
  font-size: 16px !important;
  line-height: 1.65 !important;
}}
[data-testid="stMarkdownContainer"] h2 {{ font-size: 25px !important; }}
[data-testid="stMarkdownContainer"] h3 {{ font-size: 21px !important; }}
[data-testid="stMarkdownContainer"] h4 {{ font-size: 18px !important; }}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] h1 {{
  font-size: 27px !important;
  letter-spacing: -0.6px;
}}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] h3 {{
  font-size: 16px !important;
  letter-spacing: 0.8px;
  margin-top: 10px;
}}
[data-testid="stSidebar"] [data-testid="stCaptionContainer"] p {{
  font-size: 13px !important;
  line-height: 1.5 !important;
}}
/* Larger navigation and theme controls */
[data-testid="stSidebar"] [data-testid="stRadio"] label {{
  font-size: 16px !important;
  font-weight: 600 !important;
}}
[data-testid="stSidebar"] [data-testid="stRadio"] [data-testid="stMarkdownContainer"] p {{
  font-size: 16px !important;
}}
[data-testid="stSidebar"] .stButton > button {{
  min-height: 46px;
  font-size: 15px !important;
}}
.nexus-brand {{
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 13px 12px 15px 10px;
  margin: 2px 0 7px 0;
  border-radius: 14px;
  background: linear-gradient(125deg, {T['accent_bg']}, {T['surface']});
  border: 1px solid {T['border']};
  box-shadow: 0 8px 22px rgba(0,0,0,0.10);
}}
.nexus-brand-mark {{
  display: flex;
  align-items: center;
  justify-content: center;
  width: 46px;
  height: 46px;
  flex: 0 0 46px;
  border-radius: 13px;
  color: white;
  font-size: 26px;
  background: linear-gradient(145deg, #38bdf8, #2563eb 58%, #1e40af);
  box-shadow: 0 5px 15px rgba(37,99,235,0.30), inset 0 1px 0 rgba(255,255,255,0.35);
}}
.nexus-hero-heading {{
  display: flex;
  align-items: center;
  gap: 14px;
  color: {T['heading']};
  font-size: 30px;
  font-weight: 850;
  letter-spacing: -0.5px;
  line-height: 1.15;
}}
.nexus-hero-heading .nexus-brand-mark {{
  width: 48px;
  height: 48px;
  flex-basis: 48px;
  font-size: 26px;
}}
.nexus-brand-name {{
  color: {T['heading']};
  font-size: 25px;
  font-weight: 850;
  letter-spacing: 1.1px;
  line-height: 1.05;
}}
.nexus-brand-tag {{
  color: {T['muted']};
  font-size: 10px;
  font-weight: 750;
  letter-spacing: 1.25px;
  margin-top: 5px;
  white-space: nowrap;
}}
.stApp, [data-testid="stAppViewContainer"] {{
  background: {T['app_bg']} !important;
  color: {T['text']} !important;
}}
[data-testid="stHeader"] {{
  background: {T['app_bg']} !important;
}}
/* Preserve Streamlit's native header and sidebar controls.
   The toolbar contains the sidebar expand/collapse button, so it must
   never be hidden. Keep the native control visible in both sidebar states. */
[data-testid="stDecoration"] {{
  display: none !important;
}}
header[data-testid="stHeader"] {{
  display: flex !important;
  visibility: visible !important;
  opacity: 1 !important;
  min-height: 3rem !important;
  background: transparent !important;
  z-index: 1000 !important;
}}
[data-testid="stToolbar"] {{
  display: flex !important;
  visibility: visible !important;
  opacity: 1 !important;
  pointer-events: auto !important;
}}
/* Hide the top-right three-dot menu and Deploy button only.
   Do NOT hide the toolbar itself: it contains the sidebar toggle. */
[data-testid="stMainMenu"],
[data-testid="stDeployButton"],
[data-testid="stAppDeployButton"],
.stAppDeployButton {{
  display: none !important;
  visibility: hidden !important;
  pointer-events: none !important;
}}
/* Theme-aware sidebar collapse arrow */
[data-testid="stSidebarCollapseButton"] button {{
    background: {T['surface']} !important;
    color: {T['text']} !important;
    border: 1px solid {T['border']} !important;
    opacity: 1 !important;
    visibility: visible !important;
}}

[data-testid="stSidebarCollapseButton"] button svg,
[data-testid="stSidebarCollapseButton"] button svg path {{
    color: {T['text']} !important;
    fill: currentColor !important;
    stroke: currentColor !important;
    opacity: 1 !important;
    visibility: visible !important;
}}

[data-testid="stSidebarCollapseButton"] button *,
[data-testid="stSidebarCollapsedControl"] button * {{
    opacity: 1 !important;
    visibility: visible !important;
    color: #ffffff !important;
    fill: #ffffff !important;
    stroke: #ffffff !important;
}}

/* Make the collapsed sidebar control visible */
[data-testid="stSidebarCollapsedControl"] {{
    background: #18344d !important;
    border: 1px solid #38bdf8 !important;
    border-radius: 8px !important;
    opacity: 1 !important;
    visibility: visible !important;
    z-index: 99999 !important;
}}

[data-testid="stSidebarCollapsedControl"] button {{
    background: #18344d !important;
    color: #ffffff !important;
    opacity: 1 !important;
    visibility: visible !important;
}}

[data-testid="stSidebarCollapsedControl"] svg {{
    color: #ffffff !important;
    fill: #ffffff !important;
    stroke: #ffffff !important;
    opacity: 1 !important;
}}

.block-container {{
  padding-top: 1.8rem !important;
  padding-bottom: 2rem !important;
  max-width: 1500px;
}}
[data-testid="stSidebar"] {{
  background: {T['sidebar_bg']} !important;
  border-right: 1px solid {T['border']};
}}
[data-testid="stSidebar"] > div:first-child {{
  background: {T['sidebar_bg']} !important;
}}
[data-testid="stSidebar"] h1 {{
  color: {T['accent']} !important;
  font-weight: 800;
}}
h1, h2, h3, h4, p, label, [data-testid="stCaptionContainer"] {{
  color: {T['text']};
}}
h1, h2, h3, h4 {{
  color: {T['heading']} !important;
  font-weight: 700;
}}
[data-testid="stCaptionContainer"] p, .stCaption {{
  color: {T['muted']} !important;
}}
hr {{
  border-color: {T['border']} !important;
}}
div[data-baseweb="radio"] label,
div[data-baseweb="checkbox"] label {{
  color: {T['text']} !important;
}}
[data-baseweb="select"] > div,
[data-baseweb="input"] > div,
[data-testid="stTextInput"] input,
[data-testid="stMultiSelect"] [data-baseweb="select"] > div {{
  background: {T['input_bg']} !important;
  color: {T['text']} !important;
  border-color: {T['border']} !important;
}}
[data-testid="stTextInput"] input::placeholder {{
  color: {T['subtle']} !important;
}}
.stButton > button, .stDownloadButton > button {{
  background: {T['button_bg']} !important;
  color: {T['button_text']} !important;
  border: 1px solid {T['border']} !important;
  border-radius: 9px !important;
  font-weight: 650;
  transition: all 160ms ease;
}}
.stButton > button:hover, .stDownloadButton > button:hover {{
  border-color: {T['accent']} !important;
  color: {T['accent']} !important;
}}
[data-testid="stMetric"] {{
  background: {T['surface']} !important;
  border: 1px solid {T['border']} !important;
  border-radius: 12px !important;
  padding: 15px !important;
}}
[data-testid="stMetricLabel"], [data-testid="stMetricLabel"] p {{
  color: {T['muted']} !important;
}}
[data-testid="stMetricValue"] {{
  color: {T['heading']} !important;
}}
/* Keep Streamlit metric delta badges readable in both themes.
   In dark mode Streamlit's default pale delta pill can otherwise
   leave light text on a light background. */
[data-testid="stMetricDelta"],
[data-testid="stMetricDelta"] > div,
[data-testid="stMetricDelta"] [data-testid="stMarkdownContainer"],
[data-testid="stMetricDelta"] svg {{
  background: transparent !important;
  color: {T['accent']} !important;
}}
[data-testid="stMetricDelta"] *,
[data-testid="stMetricDelta"] p,
[data-testid="stMetricDelta"] span {{
  color: {T['accent']} !important;
  fill: {T['accent']} !important;
}}
.nexus-hero {{
  background: linear-gradient(110deg, {T['hero_start']}, {T['hero_end']});
  border: 1px solid {T['border']};
  border-radius: 16px;
  padding: 29px 32px;
  margin: 0 0 24px 0;
  box-shadow: 0 10px 30px rgba(0, 0, 0, 0.06);
  animation: nexusFadeUp 550ms ease-out both;
}}
.nexus-hero-title {{
  color: {T['heading']};
  font-size: clamp(23px, 2.5vw, 31px);
  line-height: 1.25;
  font-weight: 800;
  margin-bottom: 8px;
}}
.nexus-hero-subtitle {{
  color: {T['muted']};
  font-size: 13px;
}}
.nexus-live {{
  color: #16a765;
  font-weight: 800;
  font-size: 14px;
  letter-spacing: 0.45px;
  display: inline-flex;
  align-items: center;
  gap: 8px;
}}
.nexus-live-dot {{
  display: inline-block;
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background: #18c77a;
  box-shadow: 0 0 0 0 rgba(24, 199, 122, 0.55);
  animation: nexusPulse 1.8s infinite;
}}
@keyframes nexusPulse {{
  0% {{ box-shadow: 0 0 0 0 rgba(24, 199, 122, 0.55); opacity: 1; }}
  65% {{ box-shadow: 0 0 0 8px rgba(24, 199, 122, 0); opacity: 0.82; }}
  100% {{ box-shadow: 0 0 0 0 rgba(24, 199, 122, 0); opacity: 1; }}
}}
@keyframes nexusFadeUp {{
  from {{ opacity: 0; transform: translateY(7px); }}
  to {{ opacity: 1; transform: translateY(0); }}
}}
.nexus-metric {{
  background: linear-gradient(145deg, {T['surface_alt']}, {T['surface']});
  border: 1px solid {T['border']};
  border-radius: 14px;
  padding: 19px;
  min-height: 125px;
  transition: transform 180ms ease, box-shadow 180ms ease, border-color 180ms ease;
  animation: nexusFadeUp 450ms ease-out both;
}}
.nexus-metric:hover {{
  transform: translateY(-3px);
  border-color: {T['accent']};
  box-shadow: 0 9px 22px rgba(0, 0, 0, 0.08);
}}
.nexus-metric-title {{
  color: {T['muted']};
  font-size: 13px;
  font-weight: 750;
  letter-spacing: 1px;
}}
.nexus-metric-value {{
  font-size: 34px;
  font-weight: 800;
  margin-top: 9px;
  line-height: 1.2;
}}
.nexus-metric-note {{
  color: {T['subtle']};
  font-size: 13px;
  margin-top: 8px;
}}
.nexus-status {{
  display: inline-block;
  background: #dcfce7;
  color: #166534;
  border-radius: 20px;
  padding: 6px 12px;
  font-size: 12px;
  font-weight: 800;
}}
.nexus-panel {{
  background: {T['surface']};
  border: 1px solid {T['border']};
  border-radius: 14px;
  padding: 18px;
  color: {T['text']};
}}
.nexus-panel h3 {{
  margin-top: 0;
  color: {T['heading']} !important;
}}
.nexus-panel p {{
  color: {T['text']};
  margin: 9px 0;
}}
.nexus-chart-row {{
  display: flex;
  align-items: center;
  gap: 12px;
  margin: 12px 0;
  color: {T['text']};
  font-size: 13px;
}}
.nexus-chart-label {{
  width: 125px;
  min-width: 90px;
  overflow-wrap: anywhere;
  color: {T['muted']};
}}
.nexus-chart-track {{
  flex: 1;
  min-width: 30px;
  height: 13px;
  border-radius: 20px;
  background: {T['chart_track']};
  overflow: hidden;
}}
.nexus-chart-fill {{
  height: 100%;
  border-radius: 20px;
}}
.nexus-chart-value {{
  width: 30px;
  text-align: right;
  color: {T['text']};
  font-weight: 700;
}}
.nexus-table-wrap {{
  width: 100%;
  overflow-x: auto;
  border: 1px solid {T['border']};
  border-radius: 10px;
}}
table.nexus-table {{
  width: 100%;
  border-collapse: collapse;
  color: {T['text']};
  font-size: 14px;
  white-space: nowrap;
}}
.nexus-table th {{
  background: {T['table_head']};
  color: {T['heading']};
  text-align: left;
  padding: 11px 12px;
  border-bottom: 1px solid {T['border']};
}}
.nexus-table td {{
  background: {T['surface']};
  color: {T['text']};
  padding: 10px 12px;
  border-bottom: 1px solid {T['border']};
}}
.nexus-table tr:nth-child(even) td {{
  background: {T['table_alt']};
}}
.nexus-table tr:last-child td {{
  border-bottom: none;
}}
.nexus-footer {{
  text-align: center;
  color: {T['subtle']};
  font-size: 13px;
  padding: 25px;
  letter-spacing: 1px;
}}

/* Theme-aware Streamlit info, warning, success and error messages.
   This fixes the unreadable white info box in Dark mode. */
[data-testid="stAlert"] {{
  background: {T['surface_alt']} !important;
  border: 1px solid {T['border']} !important;
  border-radius: 12px !important;
  color: {T['text']} !important;
}}
[data-testid="stAlert"] p,
[data-testid="stAlert"] div,
[data-testid="stAlert"] span,
[data-testid="stAlert"] [data-testid="stMarkdownContainer"] {{
  color: {T['text']} !important;
  font-size: 15px !important;
  font-weight: 550 !important;
  line-height: 1.55 !important;
}}
[data-testid="stAlert"] svg {{
  color: {T['accent']} !important;
}}
/* FIX: Collapsed sidebar expand button */
button[data-testid="stExpandSidebarButton"] {{
    background: #18344d !important;
    border: 1px solid #38bdf8 !important;
    border-radius: 8px !important;
    opacity: 1 !important;
}}

button[data-testid="stExpandSidebarButton"] [data-testid="stIconMaterial"] {{
    color: #38bdf8 !important;
    -webkit-text-fill-color: #38bdf8 !important;
    opacity: 1 !important;
    font-size: 1.6rem !important;
}}

/* =========================================================
   NEXUS ACCESSIBILITY / READABILITY OVERRIDES
   Centralized theme-aware styling for Streamlit components.
   ========================================================= */

/* Base text and labels */
.stApp, .stApp p, .stApp label, .stApp span,
.stApp [data-testid="stMarkdownContainer"],
.stApp [data-testid="stWidgetLabel"] {{
  color: {T['text']} !important;
}}
.stApp [data-testid="stCaptionContainer"],
.stApp [data-testid="stCaptionContainer"] * {{
  color: {T['muted']} !important;
}}
.stApp [data-testid="stWidgetLabel"] *,
.stApp [data-testid="stWidgetLabel"] p {{
  color: {T['text']} !important;
  font-weight: 600 !important;
}}
.stApp input, .stApp textarea {{
  color: {T['text']} !important;
  caret-color: {T['accent']} !important;
  -webkit-text-fill-color: {T['text']} !important;
}}
.stApp input::placeholder, .stApp textarea::placeholder {{
  color: {T['muted']} !important;
  -webkit-text-fill-color: {T['muted']} !important;
  opacity: 1 !important;
}}

/* Info / success / warning / error / exception message cards */
[data-testid="stAlert"], .stAlert,
[data-testid="stAlert"] > div,
[data-testid="stAlert"] [data-testid="stMarkdownContainer"] {{
  background: {T['surface_alt']} !important;
  color: {T['text']} !important;
  border-color: {T['border']} !important;
  opacity: 1 !important;
}}
[data-testid="stAlert"] *,
.stAlert * {{
  color: {T['text']} !important;
  -webkit-text-fill-color: {T['text']} !important;
  opacity: 1 !important;
}}
[data-testid="stAlert"] svg,
.stAlert svg {{
  color: {T['accent']} !important;
  fill: {T['accent']} !important;
}}
[data-testid="stAlert"] a {{
  color: {T['accent']} !important;
  text-decoration: underline !important;
}}

/* Selectboxes, multiselects, dropdown values and selected chips */
[data-baseweb="select"] > div,
[data-testid="stSelectbox"] [data-baseweb="select"] > div,
[data-testid="stMultiSelect"] [data-baseweb="select"] > div {{
  background: {T['input_bg']} !important;
  color: {T['text']} !important;
  border-color: {T['border']} !important;
}}
[data-baseweb="select"] *,
[data-testid="stSelectbox"] *,
[data-testid="stMultiSelect"] * {{
  color: {T['text']} !important;
}}
[data-baseweb="tag"] {{
  background: {T['accent_bg']} !important;
  border: 1px solid {T['accent']} !important;
}}
[data-baseweb="tag"] *,
[data-baseweb="tag"] span {{
  color: {T['text']} !important;
  -webkit-text-fill-color: {T['text']} !important;
}}
[data-baseweb="select"] input {{
  color: {T['text']} !important;
  -webkit-text-fill-color: {T['text']} !important;
}}

/* Dropdown menus can be rendered outside the main app DOM */
[data-baseweb="popover"],
[data-baseweb="popover"] > div,
[data-baseweb="menu"],
[role="listbox"],
[role="dialog"] {{
  background: {T['surface']} !important;
  color: {T['text']} !important;
  border-color: {T['border']} !important;
}}
[role="option"],
[data-baseweb="menu"] li,
[data-baseweb="popover"] li {{
  background: {T['surface']} !important;
  color: {T['text']} !important;
}}
[role="option"]:hover,
[role="option"][aria-selected="true"],
[data-baseweb="menu"] li:hover {{
  background: {T['accent_bg']} !important;
  color: {T['text']} !important;
}}
[data-baseweb="popover"] *,
[role="listbox"] *,
[role="option"] * {{
  color: {T['text']} !important;
  -webkit-text-fill-color: {T['text']} !important;
}}

/* Text inputs, number inputs, date/time inputs and text areas */
[data-testid="stTextInput"] input,
[data-testid="stNumberInput"] input,
[data-testid="stDateInput"] input,
[data-testid="stTimeInput"] input,
[data-testid="stTextArea"] textarea,
[data-baseweb="input"] input {{
  background: {T['input_bg']} !important;
  color: {T['text']} !important;
  border-color: {T['border']} !important;
  -webkit-text-fill-color: {T['text']} !important;
}}
[data-testid="stTextInput"] input:focus,
[data-testid="stNumberInput"] input:focus,
[data-testid="stTextArea"] textarea:focus {{
  border-color: {T['accent']} !important;
  box-shadow: 0 0 0 1px {T['accent']} !important;
}}

/* Buttons, download buttons, segmented controls and toggles */
.stButton > button, .stDownloadButton > button,
[data-testid="stFormSubmitButton"] button {{
  background: {T['button_bg']} !important;
  color: {T['button_text']} !important;
  border: 1px solid {T['border']} !important;
}}
.stButton > button *,
.stDownloadButton > button *,
[data-testid="stFormSubmitButton"] button * {{
  color: {T['button_text']} !important;
  -webkit-text-fill-color: {T['button_text']} !important;
}}
.stButton > button:hover, .stDownloadButton > button:hover,
[data-testid="stFormSubmitButton"] button:hover {{
  border-color: {T['accent']} !important;
  background: {T['accent_bg']} !important;
}}
/* Give the sidebar's manual refresh control its own high-contrast style.
   The unique Streamlit key prevents this rule from changing other buttons. */
[data-testid="stSidebar"] .st-key-nexus_refresh_now_button button,
[data-testid="stSidebar"] .st-key-nexus_refresh_now_button button:enabled {{
  background: #0284c7 !important;
  background-color: #0284c7 !important;
  color: #ffffff !important;
  -webkit-text-fill-color: #ffffff !important;
  border: 1px solid #38bdf8 !important;
  opacity: 1 !important;
  font-weight: 700 !important;
}}
[data-testid="stSidebar"] .st-key-nexus_refresh_now_button button * {{
  color: #ffffff !important;
  -webkit-text-fill-color: #ffffff !important;
  opacity: 1 !important;
}}
[data-testid="stSidebar"] .st-key-nexus_refresh_now_button button:hover {{
  background: #0369a1 !important;
  background-color: #0369a1 !important;
  border-color: #7dd3fc !important;
}}

[data-testid="stToggle"] label,
[data-testid="stCheckbox"] label,
[data-testid="stRadio"] label {{
  color: {T['text']} !important;
}}

/* Native tables, dataframe/table widgets and custom NEXUS tables */
[data-testid="stTable"], [data-testid="stDataFrame"],
[data-testid="stDataFrame"] *,
[data-testid="stTable"] * {{
  color: {T['text']} !important;
}}
[data-testid="stDataFrame"] [role="columnheader"],
[data-testid="stTable"] thead th {{
  background: {T['table_head']} !important;
  color: {T['heading']} !important;
}}
.nexus-table th {{
  color: {T['heading']} !important;
  background: {T['table_head']} !important;
}}
.nexus-table td {{
  color: {T['text']} !important;
}}

/* Metrics and metric delta text */
[data-testid="stMetric"] *,
[data-testid="stMetricLabel"] *,
[data-testid="stMetricValue"] * {{
  opacity: 1 !important;
}}
[data-testid="stMetricLabel"] *,
[data-testid="stMetricLabel"] p {{
  color: {T['muted']} !important;
}}
[data-testid="stMetricValue"] *,
[data-testid="stMetricValue"] div {{
  color: {T['heading']} !important;
}}
[data-testid="stMetricDelta"] *,
[data-testid="stMetricDelta"] p {{
  color: {T['accent']} !important;
}}

/* Expanders, tabs, popovers, tooltips and status text */
[data-testid="stExpander"] details,
[data-testid="stExpander"] summary,
[data-testid="stExpander"] [data-testid="stMarkdownContainer"] {{
  background: {T['surface']} !important;
  color: {T['text']} !important;
  border-color: {T['border']} !important;
}}
[data-testid="stTabs"] button,
[data-testid="stTabs"] button p {{
  color: {T['text']} !important;
}}
[data-testid="stTooltipContent"],
[data-testid="stTooltipContent"] * {{
  background: {T['surface']} !important;
  color: {T['text']} !important;
}}
[data-testid="stStatusWidget"],
[data-testid="stStatusWidget"] * {{
  color: {T['text']} !important;
}}

/* Links and keyboard focus */
.stApp a {{
  color: {T['accent']} !important;
}}
.stApp button:focus-visible,
.stApp input:focus-visible,
.stApp textarea:focus-visible,
.stApp [role="option"]:focus-visible {{
  outline: 2px solid {T['accent']} !important;
  outline-offset: 2px !important;
}}

/* Ensure disabled controls remain legible */
.stApp button:disabled,
.stApp input:disabled,
.stApp [aria-disabled="true"] {{
  opacity: 0.72 !important;
}}


/* =========================================================
   FINAL FIX: BaseWeb selectbox / dropdown contrast
   Covers the visible value field and the popup rendered in
   Streamlit's portal layer (including sidebar widgets).
   ========================================================= */
div[data-testid="stSelectbox"] [data-baseweb="select"] > div,
div[data-testid="stMultiSelect"] [data-baseweb="select"] > div,
div[data-testid="stSelectbox"] [role="combobox"],
div[data-testid="stMultiSelect"] [role="combobox"] {{
  background-color: {T['input_bg']} !important;
  color: {T['text']} !important;
  border-color: {T['border']} !important;
  box-shadow: none !important;
}}
div[data-testid="stSelectbox"] [role="combobox"] *,
div[data-testid="stMultiSelect"] [role="combobox"] *,
div[data-testid="stSelectbox"] [data-baseweb="select"] span,
div[data-testid="stMultiSelect"] [data-baseweb="select"] span {{
  color: {T['text']} !important;
  -webkit-text-fill-color: {T['text']} !important;
  opacity: 1 !important;
}}
div[data-testid="stSelectbox"] [data-baseweb="select"] svg,
div[data-testid="stMultiSelect"] [data-baseweb="select"] svg {{
  fill: {T['muted']} !important;
  color: {T['muted']} !important;
}}
/* The popup is portalled outside the widget, so style its
   listbox and every option independently. */
div[data-baseweb="popover"] [role="listbox"],
div[data-baseweb="popover"] ul,
div[data-baseweb="popover"] [data-baseweb="menu"] {{
  background: {T['surface']} !important;
  color: {T['text']} !important;
  border: 1px solid {T['border']} !important;
}}
div[data-baseweb="popover"] [role="option"],
div[data-baseweb="popover"] li,
[role="listbox"] [role="option"] {{
  background: {T['surface']} !important;
  color: {T['text']} !important;
  -webkit-text-fill-color: {T['text']} !important;
  opacity: 1 !important;
}}
div[data-baseweb="popover"] [role="option"] *,
div[data-baseweb="popover"] li *,
[role="listbox"] [role="option"] * {{
  color: {T['text']} !important;
  -webkit-text-fill-color: {T['text']} !important;
  opacity: 1 !important;
}}
div[data-baseweb="popover"] [role="option"]:hover,
div[data-baseweb="popover"] [role="option"][aria-selected="true"],
div[data-baseweb="popover"] [role="option"][aria-focused="true"],
div[data-baseweb="popover"] li:hover,
[role="listbox"] [role="option"][aria-selected="true"] {{
  background: {T['accent_bg']} !important;
  color: {T['heading']} !important;
  -webkit-text-fill-color: {T['heading']} !important;
}}
/* Sidebar selectbox popovers use the same high-contrast palette. */
[data-testid="stSidebar"] [data-baseweb="popover"],
[data-testid="stSidebar"] [data-baseweb="popover"] * {{
  color: {T['text']} !important;
}}
/* Keep keyboard focus clearly visible. */
div[data-testid="stSelectbox"] [role="combobox"]:focus-within,
div[data-testid="stMultiSelect"] [role="combobox"]:focus-within {{
  outline: 2px solid {T['accent']} !important;
  outline-offset: 1px !important;
}}

/* FINAL OVERRIDE: remove the white trailing arrow segment on BaseWeb selects.
   Streamlit renders the arrow/separator as separate nested elements. */
div[data-testid="stSelectbox"] [data-baseweb="select"] > div,
div[data-testid="stMultiSelect"] [data-baseweb="select"] > div,
div[data-testid="stSelectbox"] [data-baseweb="select"] > div > div,
div[data-testid="stMultiSelect"] [data-baseweb="select"] > div > div,
div[data-testid="stSelectbox"] [data-baseweb="select"] [aria-hidden="true"],
div[data-testid="stMultiSelect"] [data-baseweb="select"] [aria-hidden="true"] {{
  background-color: {T['input_bg']} !important;
  background-image: none !important;
  border-color: {T['border']} !important;
}}
div[data-testid="stSelectbox"] [data-baseweb="select"] svg,
div[data-testid="stMultiSelect"] [data-baseweb="select"] svg {{
  color: {T['muted']} !important;
  fill: {T['muted']} !important;
  opacity: 1 !important;
}}
/* HARD OVERRIDE for the BaseWeb select indicator rail.
   The arrow rail is the final child of the select control in the
   Streamlit/BaseWeb build used by this app; style that child directly. */
div[data-testid="stSelectbox"] [data-baseweb="select"] > div {{
  position: relative !important;
  background: {T['input_bg']} !important;
  background-color: {T['input_bg']} !important;
}}
div[data-testid="stSelectbox"] [data-baseweb="select"] > div > div:last-child,
div[data-testid="stSelectbox"] [data-baseweb="select"] > div > div:last-child > div,
div[data-testid="stSelectbox"] [data-baseweb="select"] > div > div:last-child button,
div[data-testid="stSelectbox"] [data-baseweb="select"] [data-baseweb="select-arrow"],
div[data-testid="stSelectbox"] [data-baseweb="select"] [data-baseweb="select-arrow"] > div {{
  background: {T['input_bg']} !important;
  background-color: {T['input_bg']} !important;
  border-color: {T['border']} !important;
  box-shadow: none !important;
}}
div[data-testid="stSelectbox"] [data-baseweb="select"] > div > div:last-child svg,
div[data-testid="stSelectbox"] [data-baseweb="select"] [data-baseweb="select-arrow"] svg {{
  color: {T['muted']} !important;
  fill: {T['muted']} !important;
  stroke: {T['muted']} !important;
  opacity: 1 !important;
}}
/* Also cover Streamlit's sidebar selectbox and nested indicator wrappers. */
[data-testid="stSidebar"] [data-baseweb="select"] > div > div:last-child,
[data-testid="stSidebar"] [data-baseweb="select"] > div > div:last-child > div,
[data-testid="stSidebar"] [data-baseweb="select"] [data-baseweb="select-arrow"],
[data-testid="stSidebar"] [data-baseweb="select"] [data-baseweb="select-arrow"] > div {{
  background: {T['input_bg']} !important;
  background-color: {T['input_bg']} !important;
  border-color: {T['border']} !important;
}}

/* Theme-aware system status pill and predictable text selection. */
.nexus-status {{
  background: {('#123b2a' if st.session_state.nexus_theme == 'Dark' else '#dcfce7')} !important;
  color: {('#bbf7d0' if st.session_state.nexus_theme == 'Dark' else '#166534')} !important;
  -webkit-text-fill-color: {('#bbf7d0' if st.session_state.nexus_theme == 'Dark' else '#166534')} !important;
  border: 1px solid {('#246747' if st.session_state.nexus_theme == 'Dark' else '#86efac')} !important;
}}
.nexus-status * {{
  color: inherit !important;
  -webkit-text-fill-color: inherit !important;
}}
::selection {{
  background: {T['accent_bg']} !important;
  color: {T['heading']} !important;
  -webkit-text-fill-color: {T['heading']} !important;
}}

/* =========================================================
   DROPDOWN INDICATOR FIX
   Force the select arrow rail, button and SVG to use the
   active theme colours. This targets Streamlit/BaseWeb's
   separate trailing indicator element (the white square).
   ========================================================= */
div[data-testid="stSelectbox"] [data-baseweb="select"] [role="button"],
div[data-testid="stMultiSelect"] [data-baseweb="select"] [role="button"],
div[data-testid="stSelectbox"] [data-baseweb="select"] > div > div:last-child,
div[data-testid="stMultiSelect"] [data-baseweb="select"] > div > div:last-child,
div[data-testid="stSelectbox"] [data-baseweb="select"] > div > div:last-child > div,
div[data-testid="stMultiSelect"] [data-baseweb="select"] > div > div:last-child > div,
div[data-testid="stSelectbox"] [data-baseweb="select"] button,
div[data-testid="stMultiSelect"] [data-baseweb="select"] button {{{{
  background: {{T['input_bg']}} !important;
  background-color: {{T['input_bg']}} !important;
  color: {{T['muted']}} !important;
  border-color: {{T['border']}} !important;
  box-shadow: none !important;
}}}}
div[data-testid="stSelectbox"] [data-baseweb="select"] [role="button"] svg,
div[data-testid="stMultiSelect"] [data-baseweb="select"] [role="button"] svg,
div[data-testid="stSelectbox"] [data-baseweb="select"] button svg,
div[data-testid="stMultiSelect"] [data-baseweb="select"] button svg,
div[data-testid="stSelectbox"] [data-baseweb="select"] svg path,
div[data-testid="stMultiSelect"] [data-baseweb="select"] svg path {{{{
  color: {{T['muted']}} !important;
  fill: {{T['muted']}} !important;
  stroke: {{T['muted']}} !important;
  opacity: 1 !important;
}}}}
[data-testid="stSidebar"] [data-baseweb="select"] [role="button"],
[data-testid="stSidebar"] [data-baseweb="select"] [role="button"] svg,
[data-testid="stSidebar"] [data-baseweb="select"] [role="button"] svg path {{{{
  background: {{T['input_bg']}} !important;
  background-color: {{T['input_bg']}} !important;
  color: {{T['muted']}} !important;
  fill: {{T['muted']}} !important;
  stroke: {{T['muted']}} !important;
}}}}


/* =========================================================
   DOM-INSPECTED FIX: Streamlit's select indicator is a
   separate button with aria-haspopup="listbox" (React Aria).
   The previous selectors only styled BaseWeb wrappers, leaving
   this actual button's default white background untouched.
   ========================================================= */
.stApp div[data-baseweb="select"] button[aria-haspopup="listbox"],
.stApp div[data-testid="stSelectbox"] button[aria-haspopup="listbox"],
.stApp div[data-testid="stMultiSelect"] button[aria-haspopup="listbox"],
[data-testid="stSidebar"] div[data-baseweb="select"] button[aria-haspopup="listbox"] {{
  background: {T['input_bg']} !important;
  background-color: {T['input_bg']} !important;
  color: {T['muted']} !important;
  border: 0 !important;
  border-left: 1px solid {T['border']} !important;
  box-shadow: none !important;
  outline: none !important;
  appearance: none !important;
  -webkit-appearance: none !important;
}}
.stApp div[data-baseweb="select"] button[aria-haspopup="listbox"] svg,
.stApp div[data-testid="stSelectbox"] button[aria-haspopup="listbox"] svg,
.stApp div[data-testid="stMultiSelect"] button[aria-haspopup="listbox"] svg,
[data-testid="stSidebar"] div[data-baseweb="select"] button[aria-haspopup="listbox"] svg {{
  color: {T['muted']} !important;
  fill: {T['muted']} !important;
  stroke: {T['muted']} !important;
  opacity: 1 !important;
}}
.stApp div[data-baseweb="select"] button[aria-haspopup="listbox"]:hover,
.stApp div[data-baseweb="select"] button[aria-haspopup="listbox"]:focus,
.stApp div[data-baseweb="select"] button[aria-haspopup="listbox"][aria-expanded="true"] {{
  background: {T['surface_alt']} !important;
  background-color: {T['surface_alt']} !important;
}}

</style>
""")

# ==========================================
# DATABASE / DISPLAY HELPERS
# ==========================================
def initialize_dashboard_settings():
    """Create persistent dashboard preferences if they do not exist yet."""
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS dashboard_settings (
                setting_key TEXT PRIMARY KEY,
                setting_value TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            INSERT OR IGNORE INTO dashboard_settings (setting_key, setting_value)
            VALUES ('auto_refresh_enabled', '1')
            """
        )
        connection.execute(
            """
            INSERT OR IGNORE INTO dashboard_settings (setting_key, setting_value)
            VALUES ('refresh_interval_seconds', '10')
            """
        )


def get_dashboard_setting(key, default):
    with sqlite3.connect(DATABASE_PATH) as connection:
        row = connection.execute(
            "SELECT setting_value FROM dashboard_settings WHERE setting_key = ?",
            (key,),
        ).fetchone()
    return row[0] if row else default


def save_dashboard_settings(enabled, interval_seconds):
    """Persist the user's refresh preferences in SQLite."""
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.executemany(
            """
            INSERT INTO dashboard_settings (setting_key, setting_value)
            VALUES (?, ?)
            ON CONFLICT(setting_key) DO UPDATE SET
                setting_value = excluded.setting_value
            """,
            [
                ("auto_refresh_enabled", "1" if enabled else "0"),
                ("refresh_interval_seconds", str(int(interval_seconds))),
            ],
        )


initialize_dashboard_settings()


def load_alerts():
    with sqlite3.connect(DATABASE_PATH) as connection:
        return pd.read_sql_query(
            "SELECT * FROM alerts ORDER BY id DESC", connection
        )


def load_security_events(limit=200):
    """Read real, persisted Windows Security events for the live event explorer."""
    try:
        with sqlite3.connect(DATABASE_PATH, timeout=5) as connection:
            return pd.read_sql_query(
                """SELECT record_id, event_id, event_time, computer, username,
                          source_ip, logon_type, process_name
                   FROM security_events ORDER BY record_id DESC LIMIT ?""",
                connection, params=(int(limit),)
            )
    except (sqlite3.Error, pd.errors.DatabaseError):
        return pd.DataFrame(columns=[
            "record_id", "event_id", "event_time", "computer", "username",
            "source_ip", "logon_type", "process_name"
        ])


def load_monitor_health():
    try:
        with sqlite3.connect(DATABASE_PATH, timeout=5) as connection:
            row = connection.execute(
                """SELECT last_record_id, last_checked_at, status,
                          last_error, last_batch_count
                   FROM monitor_state WHERE id=1"""
            ).fetchone()
        return row
    except sqlite3.Error:
        return None


def load_monitor_state():
    try:
        with sqlite3.connect(DATABASE_PATH) as connection:
            result = connection.execute(
                "SELECT last_record_id FROM monitor_state WHERE id = 1"
            ).fetchone()
        return result[0] if result else 0
    except sqlite3.Error:
        return 0


def render_table(dataframe):
    """Render a theme-aware HTML table rather than Streamlit's fixed-theme grid."""
    if dataframe.empty:
        st.info("No records to display.")
        return

    columns = list(dataframe.columns)
    header = "".join(f"<th>{html.escape(str(col))}</th>" for col in columns)
    rows = []
    for _, row in dataframe.iterrows():
        cells = "".join(
            f"<td>{html.escape('' if pd.isna(value) else str(value))}</td>"
            for value in row
        )
        rows.append(f"<tr>{cells}</tr>")

    table_html = (
        '<div class="nexus-table-wrap"><table class="nexus-table">'
        f"<thead><tr>{header}</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
    )
    st.html(table_html)


def render_bar_chart(series, color, empty_message="No data available."):
    """Render a compact chart whose background and labels follow the NEXUS theme."""
    values = series.dropna()
    if values.empty:
        st.info(empty_message)
        return

    maximum = max(float(values.max()), 1.0)
    chart_rows = []
    for label, value in values.items():
        width = max(0.0, min(100.0, float(value) / maximum * 100))
        safe_label = html.escape(str(label))
        chart_rows.append(
            '<div class="nexus-chart-row">'
            f'<div class="nexus-chart-label" title="{safe_label}">{safe_label}</div>'
            '<div class="nexus-chart-track">'
            f'<div class="nexus-chart-fill" style="width:{width:.1f}%;background:{color};"></div>'
            '</div>'
            f'<div class="nexus-chart-value">{html.escape(str(value))}</div>'
            '</div>'
        )
    st.html("".join(chart_rows))


# ==========================================
# SIDEBAR
# ==========================================
with st.sidebar:
    st.html("""
        <div class="nexus-brand">
          <div class="nexus-brand-mark">🛡</div>
          <div>
            <div class="nexus-brand-name">NEXUS</div>
            <div class="nexus-brand-tag">SECURITY OPERATIONS</div>
          </div>
        </div>
    """)
    st.divider()

    st.markdown("### APPEARANCE")
    st.radio(
        "Choose dashboard theme",
        ["Dark", "Light"],
        horizontal=True,
        key="nexus_theme",
        label_visibility="collapsed",
    )

    st.divider()
    st.markdown("### LIVE UPDATE SETTINGS")

    # Load saved preferences once per session; widget changes are persisted below.
    if "nexus_auto_refresh" not in st.session_state:
        st.session_state.nexus_auto_refresh = (
            get_dashboard_setting("auto_refresh_enabled", "1") == "1"
        )
    if "nexus_refresh_interval" not in st.session_state:
        saved_interval = int(get_dashboard_setting("refresh_interval_seconds", "10"))
        st.session_state.nexus_refresh_interval = (
            saved_interval if saved_interval in [5, 10, 30, 60] else 10
        )

    auto_refresh_enabled = st.toggle(
        "Enable automatic refresh",
        key="nexus_auto_refresh",
        help="Automatically reload alert and monitoring data from the SQLite database.",
    )
    # Use radio buttons instead of Streamlit's native selectbox here.
    # This avoids the persistent white BaseWeb arrow/indicator segment
    # that remained visible despite theme CSS overrides.
    refresh_interval = st.radio(
        "Refresh frequency",
        [5, 10, 30, 60],
        format_func=lambda seconds: f"Every {seconds} seconds",
        key="nexus_refresh_interval",
        disabled=not auto_refresh_enabled,
        help="Choose how often the dashboard fetches fresh data.",
    )

    save_dashboard_settings(auto_refresh_enabled, refresh_interval)
    if auto_refresh_enabled:
        st.caption(f"● Auto-refresh active · every {refresh_interval}s")
    else:
        st.caption("Ⅱ Auto-refresh paused · use Refresh Now for manual updates")

    st.divider()
    st.markdown("### WORKSPACE")
    page = st.radio(
        "Navigation",
        ["Overview", "Live Event Monitor", "Alert Investigation", "Security Analytics"],
        label_visibility="collapsed",
        key="nexus_page",
    )

    st.divider()
    st.markdown("### SYSTEM STATUS")
    st.markdown(
        '<span class="nexus-status">● DASHBOARD ONLINE</span>',
        unsafe_allow_html=True,
    )
    st.write("")
    st.caption("Monitoring database: SQLite")
    st.caption(
        f"Dashboard refresh: every {refresh_interval}s"
        if auto_refresh_enabled else "Dashboard refresh: paused"
    )
    refresh_now_clicked = st.button(
        "↻ Refresh Now",
        key="nexus_refresh_now_button",
        use_container_width=True,
        help="Immediately reload the dashboard and fetch the newest records from SQLite.",
    )
    if refresh_now_clicked:
        st.session_state["nexus_manual_refresh_requested"] = True
    st.divider()
    st.caption("NEXUS MINI-SOC")
    st.caption("Python • SQLite • Streamlit")
    st.caption("Version 1.2")

# Process the manual refresh outside the sidebar container. This forces a
# complete app rerun; the dashboard then reloads all SQLite-backed sections.
if st.session_state.pop("nexus_manual_refresh_requested", False):
    st.rerun()

# ==========================================
# LIVE DASHBOARD
# ==========================================
@st.fragment(run_every=f"{refresh_interval}s" if auto_refresh_enabled else None)
def live_dashboard():
    try:
        alerts = load_alerts()
        events = load_security_events(250)
        monitor_health = load_monitor_health()
        last_record_id = load_monitor_state()
        dashboard_refreshed_at = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

        st.html(f"""
            <div class="nexus-hero">
              <div class="nexus-hero-heading">
                <div class="nexus-brand-mark">🛡</div>
                <span>NEXUS Security Operations Center</span>
              </div>
              <div class="nexus-hero-subtitle">
                Centralized security monitoring, threat detection and incident investigation.
              </div>
              <br>
              <span class="nexus-live"><span class="nexus-live-dot"></span> LIVE DASHBOARD</span>
              &nbsp;&nbsp;&nbsp;
              <span style="color:{T['subtle']};font-size:12px;">
                {"Auto-refresh enabled • Every " + str(refresh_interval) + " seconds" if auto_refresh_enabled else "Auto-refresh paused • Manual refresh available"}
              </span>
            </div>
        """)

        total_alerts = len(alerts)
        high_alerts = int((alerts["severity"] == "HIGH").sum()) if not alerts.empty else 0
        medium_alerts = int((alerts["severity"] == "MEDIUM").sum()) if not alerts.empty else 0
        unique_ips = int(alerts["source_ip"].nunique()) if not alerts.empty else 0

        metric_items = [
            ("TOTAL ALERTS", total_alerts, "All recorded incidents", T["heading"]),
            ("🔴 HIGH SEVERITY", high_alerts, "High priority incidents", "#ef4444"),
            ("🟡 MEDIUM SEVERITY", medium_alerts, "Medium priority incidents", "#d97706"),
            ("UNIQUE SOURCE IPs", unique_ips, "IPs associated with alerts", T["accent"]),
        ]

        columns = st.columns(4)
        for column, (title, value, note, number_color) in zip(columns, metric_items):
            with column:
                st.html(f"""
                    <div class="nexus-metric">
                      <div class="nexus-metric-title">{html.escape(title)}</div>
                      <div class="nexus-metric-value" style="color:{number_color};">
                        {value}
                      </div>
                      <div class="nexus-metric-note">{html.escape(note)}</div>
                    </div>
                """)

        st.write("")
        st.markdown("### ⚙️ Monitoring Status")
        status1, status2, status3, status4 = st.columns(4)
        status1.metric("Database", "CONNECTED", delta="SQLite")
        status2.metric("Last Processed Event ID", str(last_record_id))
        monitor_status = monitor_health[2] if monitor_health else "NOT STARTED"
        status3.metric("Collection Engine", monitor_status)
        status4.metric(
            "Dashboard Refresh",
            f"{refresh_interval} Seconds" if auto_refresh_enabled else "Paused",
            delta="Automatic" if auto_refresh_enabled else "Manual only",
        )
        st.caption(f"Last Dashboard Refresh: {dashboard_refreshed_at}")
        if monitor_health and monitor_health[1]:
            st.caption(
                f"Last collection check: {monitor_health[1]} UTC · "
                f"New events stored in last cycle: {monitor_health[4] or 0}"
            )
        elif not monitor_health:
            st.warning("Monitoring engine has not reported a heartbeat yet. Start monitoring/monitor.py in an Administrator terminal.")
        if monitor_health and monitor_health[3]:
            st.error(f"Last monitoring error: {monitor_health[3]}")
        st.divider()

        # OVERVIEW
        if page == "Overview":
            st.markdown("### 📊 Security Overview")
            st.markdown("### 🖥️ Recent Windows Security Events")
            st.caption("Actual events collected from the Windows Security log. These are not alerts; detections appear separately below.")
            if events.empty:
                st.info("No Windows events have been stored yet. Keep the monitoring engine running in an Administrator terminal.")
            else:
                event_view = events.head(10).rename(columns={
                    "record_id": "Record ID", "event_id": "Event ID",
                    "event_time": "Timestamp (UTC)", "computer": "Computer",
                    "username": "Account", "source_ip": "Source IP",
                    "logon_type": "Logon Type", "process_name": "Process"
                })
                render_table(event_view)
            if alerts.empty:
                st.html(f"""
                <div style="
                    display:flex;
                    align-items:center;
                    gap:12px;
                    width:100%;
                    box-sizing:border-box;
                    padding:16px 20px;
                    margin:8px 0 18px 0;
                    background:{T['surface_alt']};
                    color:{T['text']};
                    border:1px solid {T['border']};
                    border-left:4px solid {T['accent']};
                    border-radius:12px;
                    font-size:16px;
                    font-weight:600;
                    line-height:1.6;
                    opacity:1;
                ">
                    <span style="font-size:20px;color:{T['accent']};">ⓘ</span>
                    <span style="color:{T['text']};">
                        No security alerts recorded yet. Your monitoring engine is ready.
                    </span>
                </div>
                """)
            else:
                left, right = st.columns(2)
                with left:
                    st.markdown("#### Threat Severity Distribution")
                    severity_data = alerts["severity"].value_counts().reindex(
                        ["HIGH", "MEDIUM", "LOW"], fill_value=0
                    )
                    render_bar_chart(severity_data, T["chart_1"])
                with right:
                    st.markdown("#### Top Source IP Addresses")
                    ip_data = alerts["source_ip"].value_counts().head(5)
                    render_bar_chart(ip_data, T["chart_2"])

                st.divider()
                st.markdown("### 🚨 Recent Security Incidents")
                render_table(alerts.head(5))

        # LIVE EVENT MONITOR
        elif page == "Live Event Monitor":
            st.markdown("### 🖥️ Live Windows Event Explorer")
            st.caption("Persisted Security log events, newest first. Refresh is controlled by the sidebar.")
            if events.empty:
                st.info("No collected events yet. Start the monitoring engine as Administrator.")
            else:
                f1, f2, f3 = st.columns(3)
                event_ids = [4624, 4625, 4634, 4648]
                with f1:
                    selected_event_ids = st.multiselect(
                        "Event ID", event_ids, default=event_ids
                    )
                with f2:
                    account_query = st.text_input("Account contains", placeholder="e.g. username")
                with f3:
                    ip_query = st.text_input("Source IP contains", placeholder="e.g. 192.168.1.10")
                filtered_events = events[
                    events["event_id"].isin(selected_event_ids)
                ].copy()
                if account_query:
                    filtered_events = filtered_events[
                        filtered_events["username"].fillna("").str.contains(
                            account_query, case=False, regex=False
                        )
                    ]
                if ip_query:
                    filtered_events = filtered_events[
                        filtered_events["source_ip"].fillna("").str.contains(
                            ip_query, case=False, regex=False
                        )
                    ]
                st.write(f"Showing {len(filtered_events)} of {len(events)} most recent stored events.")
                render_table(filtered_events.rename(columns={
                    "record_id": "Record ID", "event_id": "Event ID",
                    "event_time": "Timestamp (UTC)", "computer": "Computer",
                    "username": "Account", "source_ip": "Source IP",
                    "logon_type": "Logon Type", "process_name": "Process"
                }))
                st.download_button(
                    "📥 Export Event Search Results",
                    data=filtered_events.to_csv(index=False).encode("utf-8"),
                    file_name="nexus_windows_security_events.csv",
                    mime="text/csv",
                )
                st.markdown("#### Event ID quick reference")
                st.caption("4624: Successful logon · 4625: Failed logon · 4634: Logoff · 4648: Logon using explicit credentials")
                st.html(f"""
                    <div style="
                        display:flex;
                        align-items:flex-start;
                        gap:12px;
                        width:100%;
                        box-sizing:border-box;
                        padding:16px 20px;
                        margin:12px 0 18px 0;
                        background:{T['surface_alt']};
                        color:{T['text']};
                        border:1px solid {T['border']};
                        border-left:4px solid {T['accent']};
                        border-radius:12px;
                        font-size:15px;
                        font-weight:550;
                        line-height:1.6;
                    ">
                        <span style="font-size:20px;color:{T['accent']};">ⓘ</span>
                        <span style="color:{T['text']};">
                            Event fields may be blank or reported as Unknown/— when Windows
                            does not provide that field. Interpret events in context; an event
                            alone does not prove malicious activity.
                        </span>
                    </div>
                """)

        # ALERT INVESTIGATION
        elif page == "Alert Investigation":
            st.markdown("### 🔎 Alert Investigation & Case Management")
            st.caption(
                "Review detections, manage investigation status, record analyst notes, "
                "and attach supporting Windows Security events."
            )

            if alerts.empty:
                st.info("No alerts available for investigation.")
            else:
                # Filters
                filter_col1, filter_col2, filter_col3 = st.columns(3)
                with filter_col1:
                    severity_filter = st.multiselect(
                        "Filter by Severity",
                        ["HIGH", "MEDIUM", "LOW"],
                        default=["HIGH", "MEDIUM", "LOW"],
                        key="investigation_severity_filter",
                    )
                with filter_col2:
                    status_options = ["NEW", "INVESTIGATING", "RESOLVED", "FALSE POSITIVE"]
                    status_filter = st.multiselect(
                        "Filter by Status",
                        status_options,
                        default=status_options,
                        key="investigation_status_filter",
                    )
                with filter_col3:
                    search_query = st.text_input(
                        "Search Username or IP",
                        placeholder="Search security alerts...",
                        key="investigation_search",
                    )

                filtered = alerts[
                    alerts["severity"].fillna("").isin(severity_filter)
                    & alerts["status"].fillna("NEW").isin(status_filter)
                ].copy()

                if search_query:
                    mask = (
                        filtered["username"].fillna("").astype(str).str.contains(
                            search_query, case=False, na=False, regex=False
                        )
                        | filtered["source_ip"].fillna("").astype(str).str.contains(
                            search_query, case=False, na=False, regex=False
                        )
                        | filtered["rule"].fillna("").astype(str).str.contains(
                            search_query, case=False, na=False, regex=False
                        )
                    )
                    filtered = filtered[mask]

                st.write(f"Showing {len(filtered)} of {total_alerts} incidents")
                table_columns = [
                    column for column in [
                        "id", "severity", "status", "rule", "username", "source_ip",
                        "failed_attempts", "created_at", "updated_at"
                    ] if column in filtered.columns
                ]
                render_table(filtered[table_columns].rename(columns={
                    "id": "Alert ID", "severity": "Severity", "status": "Status",
                    "rule": "Detection Rule", "username": "Username",
                    "source_ip": "Source IP", "failed_attempts": "Failed Attempts",
                    "created_at": "Created (UTC)", "updated_at": "Updated (UTC)"
                }))

                st.download_button(
                    "📥 Export Investigation Results",
                    data=filtered.to_csv(index=False).encode("utf-8"),
                    file_name="nexus_security_alerts.csv",
                    mime="text/csv",
                    key="export_investigation_results",
                )

                st.divider()
                st.markdown("### Incident Details & Investigation")
                if filtered.empty:
                    st.info("No incidents match the selected filters. Adjust the filters to see alerts.")
                else:
                    selected_id = st.selectbox(
                        "Select Alert ID",
                        filtered["id"].astype(int).tolist(),
                        format_func=lambda alert_id: (
                            f"Alert #{alert_id} — "
                            f"{filtered.loc[filtered['id'] == alert_id, 'rule'].iloc[0]}"
                        ),
                        key="investigation_selected_alert_id",
                    )
                    selected_alert = filtered[
                        filtered["id"].astype(int) == int(selected_id)
                    ].iloc[0]

                    def display_value(value):
                        return "—" if pd.isna(value) or str(value).strip() == "" else str(value)

                    detail_fields = [
                        ("Detection Rule", selected_alert.get("rule")),
                        ("Severity", selected_alert.get("severity")),
                        ("Current Status", selected_alert.get("status", "NEW")),
                        ("Username", selected_alert.get("username")),
                        ("Source IP", selected_alert.get("source_ip")),
                        ("Failed Attempts", selected_alert.get("failed_attempts")),
                        ("Time Window", selected_alert.get("time_window")),
                        ("First Attempt", selected_alert.get("first_attempt")),
                        ("Last Attempt", selected_alert.get("last_attempt")),
                        ("Successful Login", selected_alert.get("successful_login")),
                        ("Logon Type", selected_alert.get("logon_type")),
                        ("Description", selected_alert.get("description")),
                    ]
                    detail_html = "".join(
                        f"<p><b>{html.escape(str(label))}:</b> "
                        f"{html.escape(display_value(value))}</p>"
                        for label, value in detail_fields
                    )
                    st.html(
                        '<div class="nexus-panel">'
                        f"<h3>Security Incident #{int(selected_id)}</h3>"
                        f"{detail_html}</div>"
                    )

                    # MITRE ATT&CK mapping
                    mitre_tactic = display_value(selected_alert.get("mitre_tactic"))
                    mitre_technique = display_value(selected_alert.get("mitre_technique"))
                    mitre_name = display_value(selected_alert.get("mitre_name"))
                    st.markdown("#### MITRE ATT&CK Mapping")
                    if mitre_tactic == "—" and mitre_technique == "—" and mitre_name == "—":
                        st.info("No MITRE ATT&CK mapping was stored for this alert.")
                    else:
                        m1, m2, m3 = st.columns(3)
                        m1.metric("Tactic", mitre_tactic)
                        m2.metric("Technique ID", mitre_technique)
                        m3.metric("Technique", mitre_name)

                    # Status management
                    st.divider()
                    st.markdown("#### Update Investigation Status")
                    valid_statuses = ["NEW", "INVESTIGATING", "RESOLVED", "FALSE POSITIVE"]
                    current_status = display_value(selected_alert.get("status", "NEW")).upper()
                    if current_status not in valid_statuses:
                        current_status = "NEW"
                    with st.form(key=f"status_form_{int(selected_id)}"):
                        new_status = st.selectbox(
                            "Investigation Status",
                            valid_statuses,
                            index=valid_statuses.index(current_status),
                            key=f"status_choice_{int(selected_id)}",
                        )
                        status_submitted = st.form_submit_button(
                            "Save Status", use_container_width=True
                        )
                    if status_submitted:
                        try:
                            if update_alert_status(int(selected_id), new_status):
                                st.success(f"Alert #{selected_id} status updated to {new_status}.")
                                st.rerun()
                            else:
                                st.error("The selected alert could not be found.")
                        except (ValueError, sqlite3.Error) as error:
                            st.error(f"Unable to update alert status: {error}")

                    # Analyst notes
                    st.divider()
                    st.markdown("#### Analyst Notes")
                    with st.form(key=f"note_form_{int(selected_id)}", clear_on_submit=True):
                        analyst_name = st.text_input(
                            "Analyst Name", value="Analyst",
                            key=f"analyst_name_{int(selected_id)}",
                        )
                        note_text = st.text_area(
                            "Investigation Note",
                            placeholder="Record what you checked, what you found, and the next action...",
                            key=f"analyst_note_{int(selected_id)}",
                        )
                        note_submitted = st.form_submit_button(
                            "Add Investigation Note", use_container_width=True
                        )
                    if note_submitted:
                        try:
                            note_id = add_alert_note(
                                int(selected_id), note_text, analyst_name or "Analyst"
                            )
                            st.success(f"Investigation note #{note_id} saved.")
                            st.rerun()
                        except (ValueError, sqlite3.Error) as error:
                            st.error(f"Unable to save note: {error}")

                    notes = get_alert_notes(int(selected_id))
                    if notes:
                        for note in reversed(notes):
                            note_time = display_value(note.get("created_at"))
                            note_analyst = display_value(note.get("analyst"))
                            st.markdown(
                                f"**{html.escape(note_analyst)}** · {html.escape(note_time)}"
                            )
                            st.info(note.get("note", ""))
                    else:
                        st.caption("No analyst notes have been added to this alert.")

                    # Evidence linking
                    st.divider()
                    st.markdown("#### Supporting Windows Security Evidence")
                    evidence = get_alert_evidence(int(selected_id))
                    if evidence:
                        evidence_df = pd.DataFrame(evidence)
                        evidence_columns = [
                            c for c in ["record_id", "event_id", "event_time", "computer",
                                        "username", "source_ip", "logon_type", "process_name"]
                            if c in evidence_df.columns
                        ]
                        render_table(evidence_df[evidence_columns].rename(columns={
                            "record_id": "Record ID", "event_id": "Event ID",
                            "event_time": "Timestamp (UTC)", "computer": "Computer",
                            "username": "Username", "source_ip": "Source IP",
                            "logon_type": "Logon Type", "process_name": "Process"
                        }))
                        evidence_record_ids = [int(item["record_id"]) for item in evidence]
                        evidence_choice = st.selectbox(
                            "Inspect linked event", evidence_record_ids,
                            key=f"evidence_detail_choice_{int(selected_id)}",
                        )
                        chosen_evidence = next(
                            item for item in evidence
                            if int(item["record_id"]) == int(evidence_choice)
                        )
                        with st.expander(f"View full event data — Record {evidence_choice}"):
                            try:
                                event_data = json.loads(chosen_evidence.get("event_data_json") or "{}")
                            except (TypeError, json.JSONDecodeError):
                                event_data = {"raw": chosen_evidence.get("event_data_json", "")}
                            st.json(event_data)
                    else:
                        st.info("No Windows Security events are linked to this alert yet.")

                    if events.empty:
                        st.caption("No stored Windows events are currently available to link.")
                    else:
                        event_options = events["record_id"].dropna().astype(int).tolist()
                        if event_options:
                            with st.form(key=f"evidence_form_{int(selected_id)}"):
                                record_to_link = st.selectbox(
                                    "Choose a stored Windows event to link",
                                    event_options,
                                    format_func=lambda record_id: (
                                        f"Record {record_id} · Event ID "
                                        f"{int(events.loc[events['record_id'] == record_id, 'event_id'].iloc[0])} · "
                                        f"{events.loc[events['record_id'] == record_id, 'username'].iloc[0]}"
                                    ),
                                    key=f"evidence_record_choice_{int(selected_id)}",
                                )
                                evidence_submitted = st.form_submit_button(
                                    "Link Event as Evidence", use_container_width=True
                                )
                            if evidence_submitted:
                                try:
                                    linked = link_alert_evidence(
                                        int(selected_id), int(record_to_link)
                                    )
                                    if linked:
                                        st.success(
                                            f"Windows event record {record_to_link} linked to alert #{selected_id}."
                                        )
                                    else:
                                        st.info(
                                            "This event is already linked, or the alert/event no longer exists."
                                        )
                                    st.rerun()
                                except (ValueError, sqlite3.Error) as error:
                                    st.error(f"Unable to link evidence: {error}")

        # SECURITY ANALYTICS
        elif page == "Security Analytics":
            st.markdown("### 📈 Security Analytics")
            if alerts.empty:
                st.info("Analytics will appear when security alerts are recorded.")
            else:
                left, right = st.columns(2)
                with left:
                    st.markdown("#### Alerts by Username")
                    user_data = alerts["username"].value_counts().head(10)
                    render_bar_chart(user_data, T["chart_1"])
                with right:
                    st.markdown("#### Alerts by Source IP")
                    ip_data = alerts["source_ip"].value_counts().head(10)
                    render_bar_chart(ip_data, T["chart_2"])

                st.divider()
                st.markdown("#### Severity Breakdown")
                severity_data = alerts["severity"].value_counts().reindex(
                    ["HIGH", "MEDIUM", "LOW"], fill_value=0
                )
                render_bar_chart(severity_data, T["chart_3"])

                st.divider()
                st.markdown("#### Complete Alert Records")
                render_table(alerts)

        st.html("""
            <div class="nexus-footer">
              NEXUS MINI-SOC • SECURITY OPERATIONS CENTER<br>
              BUILT WITH PYTHON, SQLITE AND STREAMLIT
            </div>
        """)

    except Exception as error:
        st.error(f"Dashboard error: {error}")


live_dashboard()
