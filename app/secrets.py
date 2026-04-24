import re

# Patterns that indicate high-value / admin accounts
ADMIN_PATTERNS = re.compile(
    r"(admin|administrator|da|domain.admin|svc|service|backup|sql|exchange|"
    r"helpdesk|it|root|system|krbtgt|dc|domaincontroller)",
    re.IGNORECASE,
)


async def analyze_secrets(secrets_file, potfile):

    secrets = (await secrets_file.read()).decode(errors="replace").splitlines()
    pot = (await potfile.read()).decode(errors="replace").splitlines()

    # Build hash -> password map from potfile
    cracked = {}
    for line in pot:
        if ":" in line:
            h, p = line.split(":", 1)
            cracked[h.lower()] = p

    creds = []
    all_users = []

    for line in secrets:
        parts = line.split(":")
        if len(parts) < 4:
            continue

        user = parts[0].strip()
        ntlm = parts[3].strip().lower()
        all_users.append(user)

        if ntlm in cracked:
            creds.append({
                "user": user,
                "ntlm": ntlm,
                "password": cracked[ntlm],
                "is_admin": bool(ADMIN_PATTERNS.search(user)),
            })

    findings = []

    # --- Password reuse clusters ---
    reuse = {}
    for c in creds:
        reuse.setdefault(c["password"], []).append(c["user"])

    for pw, users in reuse.items():
        if len(users) > 1:
            findings.append({
                "title": "Password Reuse Cluster",
                "users": users,
                "password": pw,
                "severity": "critical",
                "risk_score": 100,
            })

    # --- Cracked admin / privileged accounts ---
    for c in creds:
        if c["is_admin"]:
            findings.append({
                "title": "Cracked Privileged Account",
                "user": c["user"],
                "password": c["password"],
                "severity": "critical",
                "risk_score": 100,
            })

    # --- Accounts with empty/blank NTLM ---
    EMPTY_HASH = "31d6cfe0d16ae931b73c59d7e0c089c0"
    for line in secrets:
        parts = line.split(":")
        if len(parts) >= 4 and parts[3].strip().lower() == EMPTY_HASH:
            findings.append({
                "title": "Account With Empty Password",
                "user": parts[0].strip(),
                "severity": "high",
                "risk_score": 70,
            })

    return {
        "cracked": creds,
        "total_accounts": len(all_users),
        "total_cracked": len(creds),
        "findings": findings,
    }
