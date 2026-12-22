# Streamlit entrypoint

`streamlit_app.py` is a full-screen host for the original React + Three.js dashboard in `static/netprint/`. Static serving is enabled in `.streamlit/config.toml`. The browser UI connects to the authenticated local Windows agent at `127.0.0.1:8765`; see `README.md` for GitHub/Streamlit deployment and Windows installer steps.
