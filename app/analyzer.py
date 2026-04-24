from app.graph import build_graph, find_all_paths
from app.scoring import score
from app.rules.certs import analyze_adcs


def _extract_edges(data):
    """
    Build a unified edge list from all BloodHound JSON sources.

    BloodHound rarely exports a standalone edges.json. Edges live in:
      - groups.json  → Members array (MemberOf edges)
      - users.json   → Aces array    (ACL edges)
      - computers.json → Aces, Sessions, LocalAdmins arrays
      - groups.json  → Aces array
      - domains.json → Aces array
    """
    edges = []

    # --- Explicit edges.json (legacy SharpHound) ---
    for raw in data.get("edges.json", {}).get("data", []):
        src = raw.get("StartNode") or raw.get("start") or raw.get("source")
        dst = raw.get("EndNode") or raw.get("end") or raw.get("target")
        rel = raw.get("RelationshipType") or raw.get("relationship") or "Unknown"
        if src and dst:
            edges.append({"start": src, "end": dst, "relationship": rel})

    # Helper: extract ACE-based edges from any object list
    def _aces(obj_list):
        for obj in obj_list:
            src_id = obj.get("ObjectIdentifier")
            for ace in obj.get("Aces", []):
                dst_id = ace.get("PrincipalSID") or ace.get("ObjectIdentifier")
                rel = ace.get("RightName") or ace.get("AceType") or "ACE"
                if src_id and dst_id and dst_id != src_id:
                    # Edge goes FROM the privileged object TO the principal that holds the right
                    # (i.e., principal has 'rel' over src_id)
                    edges.append({"start": dst_id, "end": src_id, "relationship": rel})

    # Helper: extract group membership edges
    def _members(group_list):
        for grp in group_list:
            grp_id = grp.get("ObjectIdentifier")
            for m in grp.get("Members", []):
                mem_id = m.get("ObjectIdentifier")
                if mem_id and grp_id:
                    edges.append({"start": mem_id, "end": grp_id, "relationship": "MemberOf"})

    # Helper: local admin / session edges from computers
    def _computer_edges(computer_list):
        for comp in computer_list:
            comp_id = comp.get("ObjectIdentifier")
            for la in comp.get("LocalAdmins", {}).get("Results", []):
                la_id = la.get("ObjectIdentifier")
                if la_id and comp_id:
                    edges.append({"start": la_id, "end": comp_id, "relationship": "AdminTo"})
            for sess in comp.get("Sessions", {}).get("Results", []):
                user_id = sess.get("UserSID") or sess.get("ObjectIdentifier")
                if user_id and comp_id:
                    edges.append({"start": user_id, "end": comp_id, "relationship": "HasSession"})

    for key in data:
        items = data[key].get("data", [])
        if "group" in key:
            _members(items)
            _aces(items)
        elif "user" in key:
            _aces(items)
        elif "computer" in key:
            _aces(items)
            _computer_edges(items)
        elif "domain" in key or "gpo" in key or "ou" in key:
            _aces(items)

    return edges


async def run_checks(data):
    users    = data.get("users.json", {}).get("data", [])
    groups   = data.get("groups.json", {}).get("data", [])
    computers = data.get("computers.json", {}).get("data", [])

    # ---- BUILD GRAPH ----
    edges = _extract_edges(data)
    graph = build_graph(edges)

    # ---- DOMAIN ADMIN TARGET NODES ----
    da_nodes = set()
    for g in groups:
        name = g.get("Properties", {}).get("name", "")
        if "DOMAIN ADMINS" in name.upper() or "ENTERPRISE ADMINS" in name.upper():
            da_nodes.add(g["ObjectIdentifier"])

    # ---- USER CHECKS ----
    for u in users:
        p = u.get("Properties", {})
        name = p.get("name") or u.get("ObjectIdentifier", "unknown")

        if p.get("dontreqpreauth"):
            yield score({
                "type": "user",
                "title": "AS-REP Roastable Account",
                "user": name,
                "severity": "critical",
                "detail": "No Kerberos pre-authentication required — hash can be captured without credentials.",
            })

        if p.get("hasspn"):
            yield score({
                "type": "user",
                "title": "Kerberoastable Account",
                "user": name,
                "severity": "high",
                "detail": "Account has an SPN — TGS ticket can be requested and cracked offline.",
            })

        if p.get("passwordnotreqd"):
            yield score({
                "type": "user",
                "title": "Password Not Required",
                "user": name,
                "severity": "high",
                "detail": "Account flag PASSWD_NOTREQD is set — account may have an empty or blank password.",
            })

        if p.get("unconstraineddelegation") and not p.get("name", "").upper().startswith("DC"):
            yield score({
                "type": "user",
                "title": "Unconstrained Delegation (Non-DC)",
                "user": name,
                "severity": "critical",
                "detail": "Attacker who compromises this account can impersonate any user to any service.",
            })

        if p.get("enabled") is False:
            continue  # skip disabled accounts for path finding

    # ---- COMPUTER CHECKS ----
    for c in computers:
        p = c.get("Properties", {})
        name = p.get("name") or c.get("ObjectIdentifier", "unknown")

        if p.get("unconstraineddelegation") and not p.get("isdc"):
            yield score({
                "type": "computer",
                "title": "Unconstrained Delegation on Non-DC Computer",
                "user": name,
                "severity": "critical",
                "detail": "Compromise of this machine allows Kerberos ticket capture for any user connecting to it.",
            })

    # ---- ADCS CHECKS ----
    async for f in analyze_adcs(data):
        yield score(f)

    # ---- ATTACK PATHS ----
    paths = find_all_paths(graph, da_nodes)
    # Sort by path length (shortest = most dangerous)
    paths.sort(key=lambda p: len(p))

    for p in paths[:15]:
        yield score({
            "type": "path",
            "title": "Attack Path to Domain Admin",
            "path": p,
            "severity": "critical",
            "hop_count": len(p) - 1,
        })
