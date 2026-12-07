VOIDX - Python hosting panel

Needs a host that keeps processes running (Docker/VPS, Railway, Render, Koyeb, Fly.io). Vercel cannot run it.

Env vars: DATABASE_URL (Postgres, required on Vercel), SECRET_KEY (required on Vercel), ADMIN_USER, ADMIN_PASS,
DATA_DIR (persistent volume path, default ./data), PORT.
Run locally: pip install -r requirements.txt && python app.py
Keep-alive URL for uptime monitors: /health
