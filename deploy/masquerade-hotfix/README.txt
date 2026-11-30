Masquerade UI hotfix

Files are minimal overlays built from exact VPS baselines captured 2026-11-30.

Install mapping:
app/main.py -> /opt/awg-panel/app/main.py
templates/hysteria.html -> /opt/awg-panel/templates/hysteria.html
agent/source-agent.py -> /opt/awg-panel/host-agent/agent.py
agent/installed-agent.py -> /usr/local/lib/awg-panel/agent.py

The installed and source agent files are separate because their current versions differ.
The archive contains no secrets or Hysteria config. It does not alter TLS SNI, certificates, ports, auth, Traffic Stats, or client links.
Back up all four targets before replacing them. Restart awg-panel-agent and the panel container after installation. Hysteria2 itself is restarted only when a new Masquerade URL is saved through the UI.
