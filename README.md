# mcpdeploy — HTTPS Tunnel MCP Server on GitHub Actions + 21tunnel

Runs the OAuth 2.1 **HTTPS Tunnel MCP server** for **5 hours** (300 minutes) on GitHub Actions and exposes it publicly over HTTPS via **21tunnel** using subdomain `httpmcp` in the `default` project.

## Required Repository Secrets
Go to **Settings → Secrets and variables → Actions → New repository secret** and add:
- **`TUNNEL_KEY`** — Your 21tunnel master key (`mtk_master_...`). The workflow automatically mints a short-lived child token for the `default` project before opening the tunnel.
- **`MCP_BEARER_TOKEN`** — A strong random secret (`python3 -c "import secrets; print(secrets.token_urlsafe(32))"`).

## Run the Workflow
1. Go to **Actions → Deploy HTTPS Tunnel MCP (5h via 21tunnel)**.
2. Click **Run workflow** (defaults: `duration_minutes=300`, `project_slug=default`, `subdomain=httpmcp`).
3. Once running, check the tunnel URL printed in the workflow logs (and `/health`), then connect `https://<tunnel-url>/mcp` in Gemini using your `MCP_BEARER_TOKEN` on the OAuth authorization page.
