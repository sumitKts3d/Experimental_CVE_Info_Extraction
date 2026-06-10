from __future__ import annotations

import re
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Query
from packaging.version import InvalidVersion, Version

app = FastAPI(title="Local CVE Service", version="1.0.0")

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
BDSA_REGEX = re.compile(r"(BDSA-\d{4}-\d+)", re.IGNORECASE)
VERSION_TOKEN_REGEX = re.compile(r"^\d[0-9A-Za-z._+-]*$")


def parse_maven_component(component: str) -> tuple[str | None, str]:
    """Parse Maven input as either artifactId or groupId:artifactId."""
    if ":" in component:
        group_id, artifact_id = component.split(":", 1)
        group_id = group_id.strip()
        artifact_id = artifact_id.strip()
        if group_id and artifact_id:
            return group_id, artifact_id

    return None, component.strip()


def parse_combined_component_input(raw_input: str) -> tuple[str, str] | None:
    """Parse free-form input like 'Assimp 6.0.2' into (library, version)."""
    cleaned = raw_input.strip()
    if not cleaned:
        return None

    parts = cleaned.split()
    if len(parts) < 2:
        return None

    version = parts[-1].strip()
    library = " ".join(parts[:-1]).strip()
    if not library:
        return None

    if not VERSION_TOKEN_REGEX.match(version):
        return None

    return library, version


def build_maven_relevance_terms(component: str) -> list[str]:
    """Build search terms used to improve Maven CVE relevance checks."""
    group_id, artifact_id = parse_maven_component(component)
    terms: set[str] = set()

    if artifact_id:
        normalized_artifact = artifact_id.lower().strip()
        if normalized_artifact:
            terms.add(normalized_artifact)
            terms.add(normalized_artifact.replace("-", ""))

        for token in re.split(r"[-_.]", normalized_artifact):
            if len(token) >= 3:
                terms.add(token)

    if group_id:
        for token in group_id.lower().split("."):
            if token in {"org", "com", "net", "io", "apache"}:
                continue
            if len(token) >= 4:
                terms.add(token)

    return sorted(t for t in terms if t)


def iter_cpe_matches(cve_block: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten CPE matches across nested configuration nodes."""

    def walk_nodes(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        for node in nodes:
            node_matches = node.get("cpeMatch", [])
            if node_matches:
                collected.extend(node_matches)

            children = node.get("children", [])
            if children:
                collected.extend(walk_nodes(children))

        return collected

    all_matches: list[dict[str, Any]] = []
    configurations = cve_block.get("configurations", [])
    for conf in configurations:
        all_matches.extend(walk_nodes(conf.get("nodes", [])))

    return all_matches


async def fetch_nvd_cves(component: str) -> list[dict[str, Any]]:
    params = {
        "keywordSearch": component,
        "resultsPerPage": 2000,
    }

    timeout = httpx.Timeout(25.0, connect=10.0)
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.get(NVD_BASE_URL, params=params)
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"NVD request failed: {exc}") from exc

    if response.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail=f"NVD request failed with status code {response.status_code}",
        )

    payload = response.json()
    return payload.get("vulnerabilities", [])


async def fetch_latest_component_version(component: str, ecosystem: str | None) -> str | None:
    timeout = httpx.Timeout(10.0, connect=5.0)

    async with httpx.AsyncClient(timeout=timeout) as client:
        if ecosystem in (None, "auto", "pypi"):
            try:
                url = f"https://pypi.org/pypi/{component}/json"
                resp = await client.get(url)
                if resp.status_code == 200:
                    return resp.json().get("info", {}).get("version")
            except httpx.HTTPError:
                pass

        if ecosystem in (None, "auto", "npm"):
            try:
                url = f"https://registry.npmjs.org/{component}"
                resp = await client.get(url)
                if resp.status_code == 200:
                    return resp.json().get("dist-tags", {}).get("latest")
            except httpx.HTTPError:
                pass

        if ecosystem in (None, "auto", "maven"):
            try:
                url = "https://search.maven.org/solrsearch/select"
                group_id, artifact_id = parse_maven_component(component)

                if group_id:
                    query = f'g:"{group_id}" AND a:"{artifact_id}"'
                else:
                    query = f'a:"{artifact_id}"'

                params = {"q": query, "rows": 20, "wt": "json"}
                resp = await client.get(url, params=params)
                if resp.status_code == 200:
                    docs = resp.json().get("response", {}).get("docs", [])
                    if docs:
                        for doc in docs:
                            doc_artifact = doc.get("a")
                            if doc_artifact != artifact_id:
                                continue

                            if group_id and doc.get("g") != group_id:
                                continue

                            latest = doc.get("latestVersion")
                            if latest:
                                return latest

                        for doc in docs:
                            latest = doc.get("latestVersion")
                            if latest:
                                return latest
            except httpx.HTTPError:
                pass

    return None


def extract_cvss3_score(cve_block: dict[str, Any]) -> float | None:
    metrics = cve_block.get("metrics", {})

    for key in ("cvssMetricV31", "cvssMetricV30"):
        values = metrics.get(key)
        if values:
            cvss_data = values[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            if score is not None:
                return score

    return None


def extract_bdsa(cve_block: dict[str, Any]) -> str | None:
    references = cve_block.get("references", [])
    for ref in references:
        url = ref.get("url", "")
        match = BDSA_REGEX.search(url)
        if match:
            return match.group(1).upper()

    source = cve_block.get("sourceIdentifier", "")
    source_match = BDSA_REGEX.search(source)
    if source_match:
        return source_match.group(1).upper()

    return None


def normalize_version(version: str) -> Version | None:
    try:
        return Version(version)
    except InvalidVersion:
        return None


def cve_matches_requested_version(
    cve_block: dict[str, Any], version: str, relevance_terms: list[str] | None = None
) -> bool:
    lowered_version = version.lower()
    terms = [t.lower() for t in (relevance_terms or []) if t]

    version_match = False
    relevance_match = not terms

    # Quick relevance check in description text.
    descriptions = cve_block.get("descriptions", [])
    for item in descriptions:
        value = item.get("value", "")
        lowered_value = value.lower()

        if terms and any(term in lowered_value for term in terms):
            relevance_match = True

        if lowered_version in value.lower():
            version_match = True

    # More structured check in CPE criteria.
    cpe_matches = iter_cpe_matches(cve_block)
    for match in cpe_matches:
        criteria = match.get("criteria", "")
        lowered_criteria = criteria.lower()

        if terms and any(term in lowered_criteria for term in terms):
            relevance_match = True

        if lowered_version in lowered_criteria:
            version_match = True

        # Also check explicit version range if available.
        start_including = match.get("versionStartIncluding")
        end_including = match.get("versionEndIncluding")
        start_excluding = match.get("versionStartExcluding")
        end_excluding = match.get("versionEndExcluding")

        req = normalize_version(version)
        if req is None:
            continue

        in_range = True
        if start_including:
            start = normalize_version(start_including)
            if start and req < start:
                in_range = False
        if end_including:
            end = normalize_version(end_including)
            if end and req > end:
                in_range = False
        if start_excluding:
            start = normalize_version(start_excluding)
            if start and req <= start:
                in_range = False
        if end_excluding:
            end = normalize_version(end_excluding)
            if end and req >= end:
                in_range = False

        if in_range and any((start_including, end_including, start_excluding, end_excluding)):
            version_match = True

    return version_match and relevance_match


@app.get("/cves")
async def get_cves(
    library: str | None = Query(None, description="Library/component name"),
    version: str | None = Query(None, description="Library/component version"),
    input: str | None = Query(
        None,
        description='Combined input in the format "library version" (example: "Assimp 6.0.2")',
    ),
    ecosystem: str | None = Query(
        "auto",
        description="Package ecosystem for latest version lookup: auto|pypi|npm|maven",
    ),
) -> dict[str, Any]:
    if input and (library or version):
        raise HTTPException(
            status_code=422,
            detail="Use either 'input' or 'library'/'version', not both",
        )

    resolved_library = library
    resolved_version = version

    if input:
        parsed = parse_combined_component_input(input)
        if not parsed:
            raise HTTPException(
                status_code=422,
                detail='Invalid input format. Use "library version", for example: "Assimp 6.0.2"',
            )
        resolved_library, resolved_version = parsed
    elif library and not version:
        parsed = parse_combined_component_input(library)
        if parsed:
            resolved_library, resolved_version = parsed

    if not resolved_library or not resolved_version:
        raise HTTPException(
            status_code=422,
            detail="Provide either 'library' and 'version' or a combined 'input' value",
        )

    nvd_component = resolved_library
    relevance_terms: list[str] = []
    if ecosystem in (None, "auto", "maven"):
        _, artifact_id = parse_maven_component(resolved_library)
        if artifact_id:
            nvd_component = artifact_id

        if ":" in resolved_library or ecosystem == "maven":
            relevance_terms = build_maven_relevance_terms(resolved_library)

    vulnerabilities = await fetch_nvd_cves(nvd_component)
    latest_version = await fetch_latest_component_version(resolved_library, ecosystem)

    results: list[dict[str, Any]] = []

    for item in vulnerabilities:
        cve = item.get("cve", {})
        cve_id = cve.get("id")

        if not cve_id:
            continue

        if not cve_matches_requested_version(cve, resolved_version, relevance_terms):
            continue

        results.append(
            {
                "Component": resolved_library,
                "Component Version": resolved_version,
                "Component Latest version": latest_version or "unknown",
                "CVSS3": extract_cvss3_score(cve),
                "CVE": cve_id,
                "BDSA": extract_bdsa(cve),
            }
        )

    return {
        "query": {
            "library": resolved_library,
            "version": resolved_version,
            "ecosystem": ecosystem,
            "input": input,
        },
        "count": len(results),
        "results": results,
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
