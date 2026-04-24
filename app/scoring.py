"""
Risk scoring engine.
Base score comes from severity. Modifiers adjust for:
  - Path length (shorter = more dangerous)
  - Finding type (correlated findings are boosted)
  - Specific high-value checks get multipliers
"""


def score(f: dict) -> dict:
    base = {
        "critical": 100,
        "high": 70,
        "medium": 40,
        "low": 15,
        "info": 5,
    }.get(f.get("severity", "info"), 5)

    modifier = 1.0

    ftype = f.get("type", "")
    title = f.get("title", "")

    # Correlated findings (user + path) are maximum risk
    if "Compromised" in title and "Domain Admin" in title:
        modifier = 1.0  # already critical, cap at 100

    # Path risk: shorter path = higher danger
    hop_count = f.get("hop_count")
    if hop_count is not None:
        if hop_count <= 2:
            modifier = 1.0      # direct — keep at full score
        elif hop_count <= 4:
            modifier = 0.85
        else:
            modifier = 0.65

    # ADCS ESC1 and ESC6 are especially critical
    if "ESC1" in title or "ESC6" in title:
        modifier = 1.0

    # Unconstrained delegation is very high risk
    if "Unconstrained" in title:
        modifier = 1.0

    # AS-REP Roasting is slightly less urgent if no path found yet
    if "AS-REP" in title:
        modifier = 0.95

    f["risk_score"] = round(base * modifier)
    return f
