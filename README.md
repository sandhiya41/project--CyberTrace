# CyberTrace — AI-Assisted Digital Forensics & Cyberattack Reconstruction System

- **Live Website:** https://cybertrace-web.onrender.com
- **Live API Health:** https://cybertrace-api-56v5.onrender.com/api/health

**Tagline:** *Trace the Evidence. Reconstruct the Attack. Reveal the Truth.*

CyberTrace is a full-stack digital forensics and cyberattack reconstruction platform built with **React + Vite + Tailwind CSS** on the frontend and **Python + Flask + SQLAlchemy + Scikit-learn + ReportLab** on the backend.

---

## Key Capabilities

1. **Secure Evidence Ingestion & SHA-256 Chain of Custody**
   - Supports `.log`, `.csv`, `.json`, and `.txt` files (up to 10 MB).
   - Treats all uploaded files strictly as untrusted text data (rejects binary/executable headers, never executes uploaded files, and preserves original files unmodified).
   - Computes SHA-256 hashes on upload and re-verifies integrity before analysis and during custody inspections.
   - Logs every action in an immutable `AuditLogs` trail.

2. **Hybrid AI-Assisted Threat Detection**
   - **Rule-Based Detection:** Brute-force / repeated failed logins, post-failure authentication, off-hours external logins, privilege escalation (`sudo`, `usermod`, role assignments), sensitive file access (`/etc/shadow`, `.kdbx`, `.sql`, payroll), and anti-forensic log tampering.
   - **NLP Log Scoring (TF-IDF):** Scores suspicious command and log tokens.
   - **Machine Learning Anomaly Detection (`Scikit-learn` Isolation Forest):** Flags behavioral outliers across time-of-day, external IP flags, transfer volume, and entity frequency.
   - Explicitly separates *suspicious indicators* from *confirmed incidents*.

3. **Cyberattack Reconstruction Engine & Interactive Graph**
   - Sequences correlated events into an interactive chronological timeline distinguishing **OBSERVED** log-backed events from **INFERRED** correlation or visibility-gap notes.
   - Renders an interactive **React Flow** attack-flow graph (`Source IP -> User Account -> Target System -> Suspicious Activity`) with zoom, pan, drag, and click-to-inspect evidence.

4. **CyberTrace AI Investigation Assistant**
   - Grounded Q&A over the active investigation's real database findings, raw log lines, and timeline.
   - Works out-of-the-box with a deterministic forensic rule engine and supports optional `OPENAI_API_KEY` LLM enhancement.

5. **Forensic PDF Report Generator**
   - Exports downloadable PDF reports (`ReportLab`) containing Case ID, SHA-256 evidence hashes, detected suspicious events, attack reconstruction timeline, limitations/confidence notices, and recommendations.

6. **Synthetic Demonstration Mode**
   - Includes three realistic synthetic datasets under `datasets/` (`demo_ssh_auth.log`, `demo_cloud_audit.csv`, `demo_endpoint_events.json`), clearly labeled as synthetic demonstration data.

---

## Folder Structure

```text
CyberTrace/
├── frontend/                  # React + Vite + Tailwind CSS + Recharts + React Flow
│   ├── src/
│   │   ├── components/        # CyberTraceLogo, SeverityBadge, DashboardLayout
│   │   ├── pages/             # LandingPage, AuthPage
│   │   ├── dashboard/         # Overview, Investigations, Evidence, Threats, Timeline, Graph, AI, Reports
│   │   ├── services/api.js    # REST API client with JWT auth
│   │   └── App.jsx
│   └── package.json
├── backend/                   # Flask REST API + SQLite/SQLAlchemy + ML + ReportLab
│   ├── app.py
│   ├── config.py
│   ├── models.py              # Users, Investigations, Evidence, SecurityEvents, ThreatDetections, AttackTimeline, InvestigationReports, AuditLogs
│   ├── routes/
│   ├── services/
│   ├── detection/
│   ├── reconstruction/
│   ├── reports/
│   ├── tests/
│   ├── uploads/
│   └── requirements.txt
├── datasets/                  # Synthetic demonstration datasets
├── reports/                   # Generated PDF forensic reports
├── .env.example
└── README.md
```

---

## Step-by-Step Windows Setup & Run Guide (Beginner Friendly)

### 1. Environment Configuration
Copy `.env.example` to `.env` inside `CyberTrace/` (optional for development; defaults work out of the box):
```powershell
cd CyberTrace
Copy-Item .env.example .env
```

### 2. Start the Python Backend (Terminal 1)
```powershell
cd CyberTrace\backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```
The Flask backend starts at `http://127.0.0.1:5000`.

> **Note:** If PowerShell blocks `Activate.ps1`, you can run the virtual environment Python directly without activating:
> `.\venv\Scripts\python.exe app.py`

### 3. Start the React Frontend (Terminal 2)
```powershell
cd CyberTrace\frontend
npm.cmd install
npm.cmd run dev
```
> **Windows PowerShell Tip:** Using `npm.cmd` avoids PowerShell execution-policy blocks on `npm.ps1`.

Open your browser to **http://localhost:5173**.

### 4. Try CyberTrace in 60 Seconds
1. Click **Register** and create an investigator account (password min 8 characters).
2. Inside the workspace, click **Demo Investigation** in the top bar (or upload one of the files from `CyberTrace/datasets/`).
3. Explore **Threat Analysis**, **Attack Timeline**, **Attack Flow Graph**, **CyberTrace AI**, and **Reports & Custody**.

---

## Running Automated Tests & Production Build Check

Backend integration & security tests:
```powershell
cd CyberTrace\backend
.\venv\Scripts\python.exe -m pytest -v
```

Frontend production build verification:
```powershell
cd CyberTrace\frontend
npm.cmd run build
```
