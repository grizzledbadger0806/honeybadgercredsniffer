import zipfile, json, os, shutil, traceback

from app.analyzer import run_checks
from app.correlator import correlate


def _collect_json(base_path):
    """
    Walk all levels of the extracted directory to find JSON files.
    BloodHound dumps sometimes nest files inside a subdirectory.
    Returns a dict of basename -> parsed content.
    """
    data = {}
    for root, _dirs, files in os.walk(base_path):
        for fname in files:
            if fname.endswith(".json"):
                key = fname.lower()
                # Don't overwrite if we already have the file (prefer shallower)
                if key not in data:
                    fpath = os.path.join(root, fname)
                    try:
                        with open(fpath, encoding="utf-8", errors="replace") as jf:
                            data[key] = json.load(jf)
                    except Exception:
                        pass  # skip malformed JSON
    return data


async def analyze_async(job_id, ws):
    zip_path = f"/tmp/uploads/{job_id}.zip"
    extract_path = f"/tmp/{job_id}"
    results_dir = "/tmp/results"
    os.makedirs(results_dir, exist_ok=True)

    findings = []

    try:
        await ws.send_json({"type": "progress", "percent": 5, "msg": "Extracting ZIP"})

        # Extract
        try:
            with zipfile.ZipFile(zip_path) as z:
                z.extractall(extract_path)
        except zipfile.BadZipFile:
            await ws.send_json({"type": "error", "msg": "Invalid ZIP file"})
            return

        await ws.send_json({"type": "progress", "percent": 10, "msg": "Loading JSON files"})

        data = _collect_json(extract_path)

        if not data:
            await ws.send_json({"type": "error", "msg": "No JSON files found in ZIP"})
            await ws.send_json({"type": "done"})
            return

        # Report which files were found
        await ws.send_json({
            "type": "info",
            "msg": f"Loaded: {', '.join(sorted(data.keys()))}"
        })

        percent = 15

        await ws.send_json({"type": "progress", "percent": percent, "msg": "Running checks"})

        async for f in run_checks(data):
            findings.append(f)
            percent = min(percent + 3, 85)
            await ws.send_json({"type": "finding", "data": f})
            await ws.send_json({"type": "progress", "percent": percent, "msg": "Analyzing"})

        await ws.send_json({"type": "progress", "percent": 90, "msg": "Correlating findings"})

        correlated = correlate(findings)
        for c in correlated:
            findings.append(c)
            await ws.send_json({"type": "finding", "data": c})

        # Persist results
        with open(f"{results_dir}/{job_id}.json", "w") as f:
            json.dump(findings, f)

        await ws.send_json({"type": "progress", "percent": 100, "msg": "Done"})
        await ws.send_json({
            "type": "done",
            "summary": {
                "total": len(findings),
                "critical": sum(1 for f in findings if f.get("severity") == "critical"),
                "high": sum(1 for f in findings if f.get("severity") == "high"),
            }
        })

    except Exception as e:
        await ws.send_json({"type": "error", "msg": f"Analysis failed: {str(e)}"})
        traceback.print_exc()

    finally:
        # Clean up extracted files (not the zip, reporter needs job_id)
        if os.path.exists(extract_path):
            shutil.rmtree(extract_path, ignore_errors=True)
