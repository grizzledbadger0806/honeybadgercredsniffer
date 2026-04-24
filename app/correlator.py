def correlate(findings):
    """
    Cross-correlate user-level findings with attack paths.
    path format: [(node_id, edge_label), ...] where first entry has edge_label=None
    """
    correlated = []

    # Build a map of user identifiers (name + ObjectIdentifier) -> finding
    user_findings = {}
    for f in findings:
        if f.get("user"):
            user_findings[f["user"].upper()] = f

    for f in findings:
        path = f.get("path")
        if not path:
            continue

        # First entry is (start_node_id, None)
        start_node = path[0][0]

        # Try to match start_node against known vulnerable users
        match_key = start_node.upper()
        if match_key in user_findings:
            source_finding = user_findings[match_key]
            correlated.append({
                "severity": "critical",
                "title": "Compromised User Has Path to Domain Admin",
                "user": start_node,
                "vuln_type": source_finding.get("title", "Unknown"),
                "path": path,
                "risk_score": 100,
            })

    return correlated