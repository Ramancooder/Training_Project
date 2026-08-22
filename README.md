# PhishGuard — URL Security Scanner

**Check a link before you trust it.**

PhishGuard is an educational, rule-based URL security scanner. It inspects the submitted URL as text, identifies configured structural and lexical warning signs, calculates an explainable heuristic risk score, and stores successful scans in SQLite.

This repository packages the Python Flask implementation used in the project together with the enhanced Pro dashboard, automated tests, and deployment configuration.

> **Important:** PhishGuard does not open or visit the submitted website. It does not perform live DNS checks, TLS certificate verification, redirect expansion, webpage inspection, external threat-intelligence lookups, or machine-learning classification. Its score is a heuristic signal, not a probability or a guarantee that a site is safe or malicious.

## Preview

**Desktop dashboard**

![PhishGuard desktop preview](docs/preview-desktop.jpg)

**Mobile layout**

![PhishGuard mobile preview](docs/preview-mobile.jpg)

## Features

### URL inspection

- Adds `http://` when a scheme is omitted.
- Accepts HTTP and HTTPS URLs only.
- Validates hostname syntax and port values before analysis.
- Parses hostname, best-effort registered domain, scheme, and path.
- Does not fetch or open the target URL.

### Rule-based indicators

The current Python engine checks for:

- IP address used as hostname
- HTTP instead of HTTPS
- `@` in the URL authority and embedded user information
- Punycode hostname
- Long URL
- Multiple subdomain levels
- Hyphens and digits in hostnames
- Non-standard ports
- Known URL-shortener domains
- Configured sensitive words in hostname/path/query
- Possible brand-name impersonation against the configured brand-domain list
- Brand-lookalike spelling patterns (for example, common digit substitutions such as `paypa1` and selected Greek/Cyrillic visual equivalents)
- Internationalized domain names and mixed Latin/Greek/Cyrillic hostname scripts

The registered-domain helper is deliberately best-effort and handles a small configured set of two-level suffixes. It is not a complete Public Suffix List implementation.

### Risk score

Points from matching rules are added and capped at 100. The application uses these bands:

| Score | Classification |
|---:|---|
| 0 | No obvious indicators |
| 1–24 | Low |
| 25–49 | Medium |
| 50–100 | High |

An indicator can occur on a legitimate site. For example, HTTPS does not prove that a site operator is trustworthy, and words such as `login` or `account` are common on normal websites.

### Additional Python capabilities (rule version 2.0)

- Unicode hostnames are validated using Python's built-in IDNA codec and exposed in both display and ASCII forms.
- Mixed Latin/Greek/Cyrillic hostname scripts are highlighted as a possible visual-spoofing signal.
- A conservative string-similarity check looks for configured brand-like domain spellings and common digit substitutions.
- URL input is capped at 4,000 characters in addition to Flask's 16 KB request-body limit.
- Browser security headers are added to responses.
- SQLite uses a busy timeout and WAL journaling to improve concurrent read/write behaviour.
- The database file can be relocated with `PHISHGUARD_DATABASE`, which is useful when a host provides a persistent disk.
- Optional API-key protection can be enabled with `PHISHGUARD_API_KEY`; JSON API requests then require the `X-PhishGuard-API-Key` header. The regular browser dashboard is unaffected.

These additions are still static URL-string heuristics. The lookalike check uses a small explicit character map and string similarity; it is not a complete Unicode confusables standard. Unicode names and similar spellings can be legitimate, so they can produce false positives. PhishGuard does not resolve the domain or visit it to confirm its behaviour.

### JSON API (v1)

PhishGuard also exposes a small JSON API for demonstrations and future integrations:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1` | API discovery document and limitations |
| POST | `/api/v1/scan` | Analyze a URL and store a successful result |
| GET | `/api/v1/history?limit=10` | Return up to 50 recent records |
| GET | `/api/v1/stats` | Aggregate statistics across all stored records |
| GET | `/api/v1/rules` | Rule catalogue, risk bands and rule version |

Example request:

```bash
curl -X POST http://127.0.0.1:5000/api/v1/scan \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com/login"}'
```

Invalid API URLs return an HTTP 400 JSON error. Successful scans return HTTP 201 and are added to the same SQLite history used by the dashboard. The API has no CORS permission enabled by default and does not include a built-in rate limiter or per-user accounts. For a public deployment, configure `PHISHGUARD_API_KEY` in the host's environment settings before exposing the JSON API to other clients. Keep the key private; do not commit it to GitHub. When enabled, send the header on API requests, for example `-H "X-PhishGuard-API-Key: YOUR_SECRET"` with curl. For a public, high-traffic integration, put the API behind an API gateway or reverse proxy with rate limiting and monitoring.

### Pro dashboard

- Dark/light theme toggle
- URL input with example values and scan feedback
- Risk-coloured result panel and score visualization
- URL component breakdown
- Severity-filterable findings
- Analyst notes and manual-review checklist (browser-tab session only)
- Dashboard metrics based on the latest records returned by SQLite
- Search, filter, and sort for recent history
- History CSV export
- Assessment JSON/text export, copy actions, and print layout
- Compare two stored scan records
- Responsive desktop and mobile layouts

Some dashboard tools are client-side presentation and review aids. Analyst notes are stored in the browser tab's `sessionStorage`; they are not written to SQLite and do not change the detection result.

### Scan history

Successful scans are stored in `instance/phishguard.db` in the `scan_history` table. Invalid input is not stored. The main dashboard shows the latest 10 records returned by the existing Python `get_history(10)` function.

## Project structure

```text
PhishGuard_Full_Project/
├── app.py                       # Flask app, validation, rule engine, API and SQLite
├── requirements.txt             # Production dependencies
├── requirements-dev.txt         # Test dependencies
├── Procfile                     # Gunicorn process definition
├── render.yaml                  # Render Blueprint deployment configuration
├── .gitignore
├── .env.example                 # Optional database path / API key settings
├── README.md
├── CHANGELOG.md
├── instance/
│   └── .gitkeep                 # SQLite DB is created here at runtime
├── templates/
│   └── index.html               # Enhanced Jinja dashboard
├── static/
│   ├── style.css                # Larger typography, responsive theme and layout
│   ├── script.js                # Browser-side dashboard interactions
│   └── favicon.svg
├── docs/
│   ├── API_REFERENCE.md         # JSON API endpoints and examples
│   ├── preview-desktop.jpg
│   └── preview-mobile.jpg
├── tests/
│   └── test_app.py              # Flask route and analyzer tests
└── .github/
    └── workflows/
        └── tests.yml            # Run tests on pushes and pull requests
```

## Run locally (Windows)

Open PowerShell in the project folder:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python app.py
```

Then open: <http://127.0.0.1:5000>

If PowerShell blocks virtual-environment activation, run the environment's Python directly:

```powershell
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe app.py
```

## Run locally (Linux / macOS)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python app.py
```

The health endpoint is available at <http://127.0.0.1:5000/health> and checks both the Flask process and SQLite connectivity. The JSON API discovery document is available at <http://127.0.0.1:5000/api/v1>. See [docs/API_REFERENCE.md](docs/API_REFERENCE.md) for request/response details. To test the API locally, run:

```bash
curl -X POST http://127.0.0.1:5000/api/v1/scan \
  -H "Content-Type: application/json" \
  -d '{"url":"https://paypa1.com/"}'

curl http://127.0.0.1:5000/api/v1/stats
```

## Run tests

```bash
python -m pytest -q
```

The tests cover the health endpoint, page rendering, successful scans, history persistence, invalid URL rejection, baseline indicators, brand-lookalike and mixed-script checks, API validation, API statistics, rule catalogue and response security headers.

## Publish the source to GitHub

GitHub stores the repository; it does not run a Flask/Python web server through GitHub Pages. To publish this project source:

1. Create a new GitHub repository (or prepare a backup of the existing repository).
2. Extract this project ZIP.
3. Open a terminal in the extracted `PhishGuard_Full_Project` folder.
4. Run:

```bash
git init
git add .
git commit -m "Build PhishGuard Pro URL scanner"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/YOUR_REPOSITORY.git
git push -u origin main
```

Replace the remote URL with your actual repository URL. If the repository already has a remote and branch, do not run `git remote add origin` a second time; use `git remote -v` to inspect it first. Keep your existing project backup until you have verified the new version.

## Deploy the Flask application with Render

This repository includes `render.yaml` for a Render Blueprint deployment.

1. Push the project to GitHub.
2. Sign in to Render and choose **New → Blueprint**.
3. Connect the GitHub repository containing this project.
4. Render reads `render.yaml`, installs `requirements.txt`, and starts the app with Gunicorn.
5. After deployment, open the generated `onrender.com` URL and check `/health`.

The configured health path is `/health`. The configured production start command is:

```bash
gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 30
```

You can also create a Render Web Service manually with:

- Runtime: Python 3
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 30`
- Health check path: `/health`

### SQLite hosting note

The SQLite database is stored under the app's `instance/` directory by default. On a hosting platform, a normal application filesystem may be ephemeral; scan history can be lost when the service is recreated or redeployed. For durable hosted history, attach persistent storage (where supported by the selected hosting plan), then set `PHISHGUARD_DATABASE` to a file path on that mounted disk (for example `/var/data/phishguard.db`), or migrate the database layer to a managed database such as PostgreSQL. Local scan history works without any extra configuration.

## Security and responsible-use notes

- Do not enter credentials, passwords, API tokens, or private URLs into demonstrations.
- Use reserved/example domains and documentation-only IP ranges for screenshots and testing.
- A low or zero score means only that the configured static checks did not find their warning signs.
- Do not treat this tool as the sole basis for security decisions.
- The local Flask development server is for development only. Production deployment uses Gunicorn.

## Technologies

Python 3 · Flask · SQLite · Jinja2 · HTML5 · CSS3 · JavaScript · Gunicorn · GitHub Actions

## Project updates

See [CHANGELOG.md](CHANGELOG.md) for the backend enhancements included in rule engine version 2.0.

## Project scope

This version retains the original explainable rule-based Python detection approach and risk bands. Rule version 2.0 adds Unicode/mixed-script and brand-lookalike heuristics plus a JSON API; it does not add AI/ML, live threat feeds, DNS/TLS analysis, URL dereferencing, or webpage scanning. The scoring remains an uncalibrated heuristic and must not be described as accuracy or a probability.
