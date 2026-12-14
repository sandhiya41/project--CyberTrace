# CyberTrace Deployment Guide

## Recommended Platform

Deploy the React/Vite frontend and Flask backend on **Render**:

- Frontend: Render Static Site
- Backend: Render Web Service
- Database: Managed PostgreSQL provisioned by the Blueprint
- Persistent storage: Render Disk mounted at `/var/data/cybertrace`

Render is suitable because the repository contains separate frontend and backend applications and `render.yaml` defines both services.

## 1. Protect the repository

The existing `.gitignore` excludes `.env`, SQLite databases, uploads, reports, and virtual environments.

Before pushing:

```powershell
cd D:\Downloads\portfolio.sandy\CyberTrace
git init
git add README.md backend frontend datasets reports .gitignore render.yaml DEPLOYMENT.md
git status
```

Do not add `.env` or any secret values.

## 2. Create a GitHub repository

Create a private GitHub repository, then connect it from your approved GitHub account:

```powershell
git remote add origin https://github.com/YOUR_USERNAME/cybertrace.git
git branch -M main
git push -u origin main
```

## 3. Create the PostgreSQL database

In Render:

1. Create a PostgreSQL database.
2. Copy its internal or external SQLAlchemy-compatible database URL.
3. Set the backend `DATABASE_URL` variable to that URL.

Render may provide a `postgres://` URL; the backend automatically normalizes it to `postgresql://`.

## 4. Deploy the backend

Create a Blueprint from `render.yaml`, or create a Web Service manually:

- Root directory: `backend`
- Runtime: Python 3
- Build: `pip install -r requirements.txt`
- Start: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --timeout 120`
- Health check: `/api/health`

Set these backend environment variables:

- `FLASK_ENV=production`
- `SECRET_KEY=<long random secret>`
- `JWT_SECRET_KEY=<different long random secret>`
- `DATABASE_URL=<managed PostgreSQL URL>`
- `CORS_ORIGINS=<your frontend HTTPS origin>`
- `UPLOAD_FOLDER=/var/data/cybertrace/uploads`
- `REPORTS_FOLDER=/var/data/cybertrace/reports`
- `MAX_UPLOAD_MB=10`
- `OPENAI_API_KEY=<optional secret>`

If using persistent files, mount a Render Disk at `/var/data/cybertrace`.

Verify:

`https://YOUR-BACKEND.onrender.com/api/health`

## 5. Deploy the frontend

Create a Render Static Site:

- Root directory: `frontend`
- Build: `npm ci && npm run build`
- Publish directory: `dist`
- SPA rewrite: `/*` to `/index.html` with status 200

Set:

`VITE_API_URL=https://YOUR-BACKEND.onrender.com/api`

Then redeploy the frontend.

## 6. Final CORS and verification

Set backend `CORS_ORIGINS` to the exact frontend origin, for example:

`https://cybertrace-web.onrender.com`

Verify registration, login, demo investigation, upload, analysis, graph, PDF report download, and refresh support on:

- 360px
- 375px
- 390px
- 430px
- 768px
- 1024px
- 1440px

## Local commands

Backend:

```powershell
cd backend
.\venv\Scripts\Activate.ps1
python app.py
```

Frontend:

```powershell
cd frontend
npm.cmd install
npm.cmd run dev
```

Production frontend build:

```powershell
cd frontend
npm.cmd run build
npm.cmd run preview
```
