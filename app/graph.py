from collections import defaultdict, deque


def build_graph(edges):
    g = defaultdict(list)

    for e in edges:
        # Handle BloodHound CE capitalized keys, legacy lowercase, and variations
        src = e.get("StartNode") or e.get("start") or e.get("source")
        dst = e.get("EndNode") or e.get("end") or e.get("target")
        rel = (
            e.get("RelationshipType")
            or e.get("relationship")
            or e.get("label")
            or "Unknown"
        )

        if src and dst:
            g[src].append((dst, rel))

    return g


def find_all_paths(graph, targets, max_depth=6):
    """
    BFS from every node toward DA targets.
    Returns paths as lists of (node_id, edge_label) tuples.
    The first entry is (start_node, None); subsequent entries include
    the edge label used to reach that node.
    """
    results = []

    for start in list(graph.keys()):
        initial_path = [(start, None)]
        queue = deque([(start, initial_path, {start})])

        while queue:
            node, path, visited = queue.popleft()

            if len(path) > max_depth + 1:
                continue

            if node in targets and len(path) > 1:
                results.append(path)
                continue

            for nxt, rel in graph[node]:
                if nxt not in visited:
                    queue.append(
                        (nxt, path + [(nxt, rel)], visited | {nxt})
                    )

    # Deduplicate by node sequence
    seen = set()
    unique = []
    for p in results:
        key = tuple(n for n, _ in p)
        if key not in seen:
            seen.add(key)
            unique.append(p)

    return unique