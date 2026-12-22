# NetPrint Cloud Deployment (Quick Start)

Use `DEPLOY_STREAMLIT.md` for the full walkthrough.

- Streamlit Cloud entrypoint: `streamlit_app.py`
- Python dependencies: `requirements.txt`
- Windows agent entrypoint: `agent_entry.py`
- Local capture API: `agent_server.py` (`127.0.0.1:8765`)
- Installer source: `installer/NetPrintAgent.iss`
- Windows build workflow: `.github/workflows/build-windows-agent.yml`

The original React/3D localhost dashboard (`python run.py`) remains in the project. Streamlit Cloud uses the additional Streamlit interface.
