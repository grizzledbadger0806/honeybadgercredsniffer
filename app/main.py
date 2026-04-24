from fastapi import FastAPI, UploadFile, HTTPException, File
from fastapi.responses import FileResponse, RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from typing import List
import os, uuid, json, zipfile, re, shutil

from app.analyzer import run_checks, _extract_edges
from app.correlator import correlate
from app.scoring import score
from app.reporter import generate_report
from app.secrets import analyze_secrets

app = FastAPI(title="Honeybadger Cred Sniffer Portal")

UPLOAD_DIR  = "/tmp/uploads"
RESULTS_DIR = "/tmp/results"
os.makedirs(UPLOAD_DIR,  exist_ok=True)
os.makedirs(RESULTS_DIR, exist_ok=True)

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# ── BloodHound type keywords ────────────────────────────────────────────────
BH_TYPES = [
    "users", "groups", "computers", "domains", "gpos", "ous",
    "containers", "certtemplates", "enterprisecas", "aiacas", "rootcas",
    "edges", "sessions", "localadmins",
]
_TS_RE = re.compile(r"^\d{8}[_T]?\d{6}_?", re.IGNORECASE)


def _normalize_key(fname: str) -> str:
    """Strip timestamps/prefixes from BloodHound filenames → canonical key."""
    base = os.path.basename(fname).lower()
    base = _TS_RE.sub("", base)
    base = re.sub(r"^bloodhound[_\-]?", "", base)
    base = re.sub(r"^\d{4}-\d{2}-\d{2}t[\d\-]+_?", "", base)
    for t in BH_TYPES:
        if t in base:
            return f"{t}.json"
    return base


def _get_items(content) -> list:
    """Handle both {\"data\": [...]} and bare list formats."""
    if isinstance(content, list):
        return content
    if isinstance(content, dict):
        for key in ("data", "nodes", "items", "results"):
            if isinstance(content.get(key), list):
                return content[key]
    return []


def _build_sid_map(data: dict) -> dict:
    """Walk all BloodHound objects and return {SID: friendly_name}."""
    sid_map = {}
    for key, wrapper in data.items():
        for obj in wrapper.get("data", []):
            sid = obj.get("ObjectIdentifier")
            if not sid:
                continue
            name = (
                obj.get("Properties", {}).get("name")
                or obj.get("Properties", {}).get("distinguishedname")
                or obj.get("Name")
            )
            if name:
                sid_map[sid] = name
    return sid_map


def _load_data_from_dir(base_path: str) -> dict:
    """Walk directory, normalize keys, unwrap data."""
    data = {}
    for root, _dirs, files in os.walk(base_path):
        for fname in files:
            if not fname.endswith(".json"):
                continue
            key = _normalize_key(fname)
            if key in data:
                continue
            try:
                with open(os.path.join(root, fname), encoding="utf-8", errors="replace") as f:
                    raw = json.load(f)
                # Store normalised — keep original wrapper so _extract_edges can use .get("data")
                # but also store a resolved "data" key for convenience
                if isinstance(raw, list):
                    data[key] = {"data": raw}
                else:
                    raw.setdefault("data", _get_items(raw))
                    data[key] = raw
            except Exception:
                pass
    return data


async def _run_analysis(data: dict, job_id: str) -> list:
    """Run the full analysis pipeline asynchronously."""
    findings = []
    async for f in run_checks(data):
        findings.append(f)
    correlated = correlate(findings)
    all_findings = findings + correlated

    os.makedirs(RESULTS_DIR, exist_ok=True)
    with open(f"{RESULTS_DIR}/{job_id}.json", "w") as f:
        json.dump(all_findings, f)

    return all_findings


# ── Routes ───────────────────────────────────────────────────────────────────

@app.get("/")
def root():
    return RedirectResponse(url="/static/index.html")


@app.post("/analyze")
async def analyze(files: List[UploadFile] = File(...)):
    """
    Accept either:
      • A single BloodHound ZIP file
      • One or more individual BloodHound JSON files
    Returns findings immediately (no WebSocket required).
    """
    job_id    = str(uuid.uuid4())
    work_dir  = f"{UPLOAD_DIR}/{job_id}"
    os.makedirs(work_dir, exist_ok=True)

    try:
        recognized_types = set()

        for upload in files:
            fname   = upload.filename or "upload"
            content = await upload.read()

            if fname.lower().endswith(".zip"):
                # Extract ZIP into work dir
                zip_path = os.path.join(work_dir, "upload.zip")
                with open(zip_path, "wb") as f:
                    f.write(content)
                try:
                    with zipfile.ZipFile(zip_path) as z:
                        z.extractall(work_dir)
                    os.remove(zip_path)
                except zipfile.BadZipFile:
                    raise HTTPException(status_code=400, detail="Uploaded file is not a valid ZIP")

            elif fname.lower().endswith(".json"):
                # Save JSON file directly
                dest = os.path.join(work_dir, fname)
                with open(dest, "wb") as f:
                    f.write(content)

            else:
                raise HTTPException(
                    status_code=400,
                    detail=f"Unsupported file type: {fname}. Upload a BloodHound ZIP or individual JSON files."
                )

        # Load and normalise all JSON in the work dir
        data = _load_data_from_dir(work_dir)

        if not data:
            raise HTTPException(
                status_code=422,
                detail="No BloodHound JSON files found. Make sure you're uploading a SharpHound ZIP or JSON files."
            )

        for key in data:
            recognized_types.add(key)

        # Build SID → name lookup for the frontend
        sid_map = _build_sid_map(data)

        # Run analysis
        findings = await _run_analysis(data, job_id)

        summary = {
            "critical": sum(1 for f in findings if f.get("severity") == "critical"),
            "high":     sum(1 for f in findings if f.get("severity") == "high"),
            "medium":   sum(1 for f in findings if f.get("severity") == "medium"),
            "total":    len(findings),
        }

        return {
            "job_id":   job_id,
            "files":    sorted(recognized_types),
            "summary":  summary,
            "findings": findings,
            "sid_map":  sid_map,
        }

    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


@app.get("/report/{job_id}")
def report(job_id: str):
    if not os.path.exists(f"{RESULTS_DIR}/{job_id}.json"):
        raise HTTPException(status_code=404, detail="Job not found")
    return FileResponse(
        generate_report(job_id),
        media_type="text/html",
        filename=f"honeybadgercredsniffer-report-{job_id[:8]}.html",
    )


@app.post("/secrets")
async def secrets(secrets_file: UploadFile, potfile: UploadFile):
    result    = await analyze_secrets(secrets_file, potfile)
    secrets_id = str(uuid.uuid4())
    with open(f"{RESULTS_DIR}/secrets-{secrets_id}.json", "w") as f:
        json.dump(result, f)
    result["secrets_id"] = secrets_id
    return result


@app.post("/correlate")
async def cross_correlate(payload: dict):
    job_id     = payload.get("job_id")
    secrets_id = payload.get("secrets_id")

    bh_path  = f"{RESULTS_DIR}/{job_id}.json"
    sec_path = f"{RESULTS_DIR}/secrets-{secrets_id}.json"

    if not os.path.exists(bh_path):
        raise HTTPException(status_code=404, detail="BloodHound job not found")
    if not os.path.exists(sec_path):
        raise HTTPException(status_code=404, detail="Secrets job not found")

    with open(bh_path)  as f: bh_findings  = json.load(f)
    with open(sec_path) as f: secrets_data = json.load(f)

    results = []
    cracked_map = {}
    for c in secrets_data.get("cracked", []):
        sam = c["user"].split("\\")[-1].upper()
        cracked_map[sam] = c

    path_users = {}
    for f in bh_findings:
        path = f.get("path")
        if path:
            sam = path[0][0].split("@")[0].upper()
            path_users[sam] = {"path": path}

    for sam, crack in cracked_map.items():
        if sam in path_users:
            pdata = path_users[sam]
            results.append({
                "severity":  "critical",
                "title":     "🚨 Cracked Credential + Active DA Path",
                "user":      crack["user"],
                "password":  crack["password"],
                "path":      pdata["path"],
                "is_admin":  crack.get("is_admin", False),
                "risk_score": 100,
                "detail": (
                    f"Account '{crack['user']}' has a cracked password AND "
                    f"a {len(pdata['path'])-1}-hop path to Domain Admin."
                ),
            })

    return {"correlations": results, "count": len(results)}
