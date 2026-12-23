"""Neo4j Community Edition graph loader and attack-path queries (FR 1.3.4)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from app.core.config import get_settings

try:
    from neo4j import GraphDatabase
except ImportError:  # pragma: no cover
    GraphDatabase = None  # type: ignore[assignment]

logger = logging.getLogger("cerberus.knowledge.neo4j")

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_ATTACK_JSON = REPO_ROOT / "data/raw/enterprise-attack.json"
DEFAULT_KEV_JSON = REPO_ROOT / "data/raw/cisa_kev.json"
DEFAULT_D3FEND_JSON = REPO_ROOT / "data/raw/d3fend.json"


def extract_attack_techniques(
    attack_path: Path = DEFAULT_ATTACK_JSON,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """Parse MITRE ATT&CK STIX techniques from enterprise-attack.json."""
    if not attack_path.exists():
        return []
    bundle = json.loads(attack_path.read_text(encoding="utf-8"))
    results: list[dict[str, Any]] = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext_id = ""
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                ext_id = str(ref["external_id"])
                break
        if not ext_id:
            continue
        tactics = [
            phase.get("phase_name", "")
            for phase in obj.get("kill_chain_phases", [])
            if phase.get("phase_name")
        ]
        results.append(
            {
                "id": ext_id,
                "name": str(obj.get("name", ext_id)),
                "tactics": tactics,
                "source": "MITRE ATT&CK",
                "reliability": 0.98,
            }
        )
        if len(results) >= limit:
            break
    return results


def extract_kev_cves(
    kev_path: Path = DEFAULT_KEV_JSON,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """Parse actively exploited CVEs from cisa_kev.json."""
    if not kev_path.exists():
        return []
    data = json.loads(kev_path.read_text(encoding="utf-8"))
    results: list[dict[str, Any]] = []
    for vuln in data.get("vulnerabilities", [])[:limit]:
        cve_id = str(vuln.get("cveID", "")).strip()
        if not cve_id:
            continue
        results.append(
            {
                "id": cve_id,
                "vendor": str(vuln.get("vendorProject", "")),
                "product": str(vuln.get("product", "")),
                "name": str(vuln.get("vulnerabilityName", cve_id)),
                "due_date": str(vuln.get("dueDate", "")),
                "cwes": list(vuln.get("cwes", [])),
                "source": "CISA KEV",
                "reliability": 0.99,
            }
        )
    return results


def extract_d3fend_defenses(
    d3fend_path: Path = DEFAULT_D3FEND_JSON,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """Parse defensive countermeasure nodes from d3fend.json."""
    if not d3fend_path.exists():
        return []
    data = json.loads(d3fend_path.read_text(encoding="utf-8"))
    graph_nodes = data.get("@graph", [])
    results: list[dict[str, Any]] = []
    for node in graph_nodes:
        node_id = str(node.get("@id", ""))
        d3f_id = node.get("d3f:d3fend-id")
        label = node.get("rdfs:label")
        if not d3f_id or not label:
            continue
        results.append(
            {
                "id": str(d3f_id),
                "uri": node_id,
                "name": str(label),
                "definition": str(node.get("d3f:definition", "")),
                "source": "MITRE D3FEND",
                "reliability": 0.98,
            }
        )
        if len(results) >= limit:
            break
    return results


class Neo4jKnowledgeStore:
    """Manages Neo4j knowledge graph loading and attack-path correlation."""

    def __init__(self, use_driver: bool = True) -> None:
        self._driver = None
        self._edges: dict[str, list[dict[str, Any]]] = {}
        self._nodes: dict[str, dict[str, Any]] = {}

        if use_driver and GraphDatabase is not None:
            settings = get_settings()
            try:
                driver = GraphDatabase.driver(
                    settings.neo4j_uri,
                    auth=(settings.neo4j_user, settings.neo4j_password),
                )
                driver.verify_connectivity()
                self._driver = driver
            except Exception as exc:  # noqa: BLE001
                logger.info("Neo4j not reachable (%s); using local graph index.", exc)

    def close(self) -> None:
        if self._driver is not None:
            self._driver.close()

    def _add_local_edge(self, src: str, rel: str, dst: str, meta: dict[str, Any] | None = None) -> None:
        self._edges.setdefault(src, []).append({"rel": rel, "target": dst, "meta": meta or {}})
        self._edges.setdefault(dst, []).append({"rel": f"REV_{rel}", "target": src, "meta": meta or {}})

    def load_threat_intel(
        self,
        attack_path: Path = DEFAULT_ATTACK_JSON,
        kev_path: Path = DEFAULT_KEV_JSON,
        d3fend_path: Path = DEFAULT_D3FEND_JSON,
        limit_per_source: int = 100,
    ) -> dict[str, int]:
        """Load ATT&CK Techniques, CISA KEV CVEs, and D3FEND Defenses."""
        techniques = extract_attack_techniques(attack_path, limit=limit_per_source)
        cves = extract_kev_cves(kev_path, limit=limit_per_source)
        defenses = extract_d3fend_defenses(d3fend_path, limit=limit_per_source)

        for t in techniques:
            self._nodes[t["id"]] = {"label": "Technique", **t}
        for c in cves:
            self._nodes[c["id"]] = {"label": "CVE", **c}
        for d in defenses:
            self._nodes[d["id"]] = {"label": "Defense", **d}

        if self._driver is not None:
            with self._driver.session() as session:
                for t in techniques:
                    session.run(
                        "MERGE (n:Technique {id: $id}) SET n.name = $name, n.source = $source",
                        **t,
                    )
                for c in cves:
                    session.run(
                        "MERGE (n:CVE {id: $id}) SET n.name = $name, n.vendor = $vendor, n.source = $source",
                        **c,
                    )
                for d in defenses:
                    session.run(
                        "MERGE (n:Defense {id: $id}) SET n.name = $name, n.source = $source",
                        **d,
                    )

        return {
            "techniques": len(techniques),
            "cves": len(cves),
            "defenses": len(defenses),
        }

    def link_incident_entities(
        self,
        incident_id: str,
        *,
        host: str | None = None,
        ip: str | None = None,
        username: str | None = None,
        process: str | None = None,
        file_path: str | None = None,
        file_hash: str | None = None,
        domain: str | None = None,
        technique_ids: list[str] | None = None,
        cve_ids: list[str] | None = None,
        defense_ids: list[str] | None = None,
    ) -> None:
        """Link Incident, Host, IP, User, Process, File, Hash, Domain, Technique, CVE, and Defense nodes."""
        self._nodes[incident_id] = {"label": "Incident", "id": incident_id}
        if host:
            self._nodes[host] = {"label": "Host", "id": host}
            self._add_local_edge(incident_id, "AFFECTS_HOST", host)
        if ip:
            self._nodes[ip] = {"label": "IP", "id": ip}
            self._add_local_edge(ip, "TARGETS_INCIDENT", incident_id)
            if host:
                self._add_local_edge(ip, "CONNECTS_TO", host)
        if username:
            self._nodes[username] = {"label": "User", "id": username}
            self._add_local_edge(incident_id, "INVOLVES_USER", username)
        if process:
            self._nodes[process] = {"label": "Process", "id": process}
            self._add_local_edge(incident_id, "SPAWNED_PROCESS", process)
        if file_path:
            self._nodes[file_path] = {"label": "File", "id": file_path}
            self._add_local_edge(incident_id, "TOUCHED_FILE", file_path)
        if file_hash:
            self._nodes[file_hash] = {"label": "Hash", "id": file_hash}
            self._add_local_edge(incident_id, "OBSERVED_HASH", file_hash)
        if domain:
            self._nodes[domain] = {"label": "Domain", "id": domain}
            self._add_local_edge(incident_id, "CONTACTED_DOMAIN", domain)
        for tid in technique_ids or []:
            self._add_local_edge(incident_id, "USES_TECHNIQUE", tid)
        for cid in cve_ids or []:
            self._add_local_edge(incident_id, "EXPLOITS_CVE", cid)
        for did in defense_ids or []:
            for tid in technique_ids or []:
                self._add_local_edge(did, "MITIGATES", tid)

        if self._driver is not None:
            with self._driver.session() as session:
                session.run("MERGE (i:Incident {incident_id: $iid})", iid=incident_id)
                if host:
                    session.run(
                        "MERGE (h:Host {name: $host}) MERGE (i:Incident {incident_id: $iid}) "
                        "MERGE (i)-[:AFFECTS_HOST]->(h)",
                        host=host,
                        iid=incident_id,
                    )
                if ip:
                    session.run(
                        "MERGE (ip:IP {address: $ip}) MERGE (i:Incident {incident_id: $iid}) "
                        "MERGE (ip)-[:TARGETS_INCIDENT]->(i)",
                        ip=ip,
                        iid=incident_id,
                    )

    def correlate_attack_paths(self, entity_id: str, max_hops: int = 2) -> list[dict[str, Any]]:
        """Return correlated graph paths starting from entity_id."""
        if self._driver is not None:
            with self._driver.session() as session:
                records = session.run(
                    "MATCH p=(n)-[*1..2]-(m) "
                    "WHERE n.id = $eid OR n.name = $eid OR n.address = $eid OR n.incident_id = $eid "
                    "RETURN [x IN nodes(p) | coalesce(x.id, x.name, x.address, x.incident_id)] AS path_nodes "
                    "LIMIT 20",
                    eid=entity_id,
                )
                neo_paths = [{"path": rec["path_nodes"], "source": "neo4j"} for rec in records]
                if neo_paths:
                    return neo_paths

        if entity_id not in self._edges and entity_id not in self._nodes:
            return []

        paths: list[dict[str, Any]] = []
        visited: set[str] = {entity_id}
        frontier: list[tuple[str, list[str], list[str]]] = [(entity_id, [entity_id], [])]

        for _ in range(max_hops):
            next_frontier: list[tuple[str, list[str], list[str]]] = []
            for current, node_path, rel_path in frontier:
                for edge in self._edges.get(current, []):
                    target = edge["target"]
                    new_nodes = [*node_path, target]
                    new_rels = [*rel_path, edge["rel"]]
                    paths.append(
                        {
                            "path": new_nodes,
                            "relationships": new_rels,
                            "target_node": self._nodes.get(target, {"id": target}),
                            "source": "local_graph",
                        }
                    )
                    if target not in visited:
                        visited.add(target)
                        next_frontier.append((target, new_nodes, new_rels))
            frontier = next_frontier
        return paths


def correlate_attack_paths(entity_id: str) -> list[dict[str, Any]]:
    """Convenience function to correlate attack paths for an entity."""
    store = Neo4jKnowledgeStore()
    try:
        store.load_threat_intel(limit_per_source=50)
        return store.correlate_attack_paths(entity_id)
    finally:
        store.close()
