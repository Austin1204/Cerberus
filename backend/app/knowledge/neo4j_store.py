"""Neo4j Community Edition graph loader and attack-path queries (FR 1.3.4)."""


def correlate_attack_paths(entity_id: str) -> list[dict]:
    """Query Neo4j for entity/event/CVE/MITRE ATT&CK relationships."""
    raise NotImplementedError("Implement Neo4j graph correlation")
