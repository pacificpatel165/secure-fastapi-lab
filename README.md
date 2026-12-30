# secure-fastapi-lab

A small notes API (Application Programming Interface) built secure by default, with tests that prove common attacks fail.

```mermaid
flowchart LR
  A[Request] --> B{Host allowed?} --> C{Body 16 KiB or less?} --> D{Fields valid?}
  D --> E{Token valid?} --> F{Is it your note?} --> G[(Data)]
```

| Risk (OWASP API Security Top 10, 2023) | Answer here |
|---|---|
| Broken object level authorization | The owner is part of every query |
| Broken authentication | scrypt, pinned JWT (JSON Web Token) algorithm, rate limit |
| Broken object property level authorization | Unknown fields rejected, fixed response shape |
| Unrestricted resource consumption | Body, field and list limits |
| Security misconfiguration | Security headers, host allow list, no public docs page |

OWASP is the Open Worldwide Application Security Project.

## Run it (WSL or Linux, Python 3.11 or newer)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
export APP_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 --no-server-header
```

In a second terminal:

```bash
curl -s -X POST http://127.0.0.1:8000/register -H 'Content-Type: application/json' \
     -d '{"username":"alice","password":"correct-horse-battery"}'
TOKEN=$(curl -s -X POST http://127.0.0.1:8000/login -H 'Content-Type: application/json' \
     -d '{"username":"alice","password":"correct-horse-battery"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
curl -s -X POST http://127.0.0.1:8000/notes -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' -d '{"title":"first","body":"hello"}'
curl -s http://127.0.0.1:8000/notes -H "Authorization: Bearer $TOKEN"
```

## Test and check

```bash
python -m pytest -q      # attack tests
bandit -r app            # static analysis
pip-audit -r requirements.txt   # known-vulnerable packages
```

## Container

```bash
docker build -t secure-fastapi-lab .
docker run --rm -p 127.0.0.1:8000:8000 --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v notes-data:/data -e APP_SECRET="$APP_SECRET" secure-fastapi-lab
```

Design choices and known gaps: [docs/threat-model.md](docs/threat-model.md). Reporting: [SECURITY.md](SECURITY.md).
