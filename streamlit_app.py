"""NetPrint host shell.

The actual UI is the original React + Three.js dashboard in static/netprint.
All analysis and live capture APIs are provided by the Windows local agent.
"""
import streamlit as st

st.set_page_config(
    page_title="NetPrint | Home-Lab Network Fingerprinter",
    page_icon="📡",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# The Streamlit page is only the delivery shell. Hide its native chrome so
# the embedded original frontend occupies the full viewport.
st.markdown(
    """
    <style>
      [data-testid="stHeader"], [data-testid="stToolbar"],
      [data-testid="stDecoration"], #MainMenu, footer,
      [data-testid="stSidebar"] { display: none !important; }
      [data-testid="stAppViewContainer"] > .main { padding: 0 !important; }
      .block-container { padding: 0 !important; max-width: 100% !important; }
      iframe { display: block; width: 100% !important; border: 0 !important; }
    </style>
    """,
    unsafe_allow_html=True,
)

# Streamlit serves ./static/netprint/index.html at /app/static/netprint/index.html.
st.iframe("/app/static/netprint/index.html", height=1100, width="stretch")
