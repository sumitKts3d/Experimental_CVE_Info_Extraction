# Local CVE Web Service

This project provides a local GET web service to fetch CVE data for a given component and version.

## What It Returns

Each CVE entry includes:
- `Component`
- `Component Version`
- `Component Latest version`
- `CVSS3`
- `CVE`
- `BDSA`

## Endpoint

- `GET /cves`

Query parameters:
- `library` (optional when `input` is provided): component name
- `version` (optional when `input` is provided): component version
- `input` (optional): combined value in the format `library version` (example: `Assimp 6.0.2`)
- `ecosystem` (optional): `auto` (default), `pypi`, `npm`, `maven`

Maven lookup supports:
- `library=artifactId` (example: `log4j`)
- `library=groupId:artifactId` (example: `org.apache.logging.log4j:log4j-core`)

Health check:
- `GET /health`

## Run Locally (PowerShell)

From the `cve_service` directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

## Example Request

```powershell
Invoke-RestMethod "http://127.0.0.1:8000/cves?library=log4j&version=2.14.1&ecosystem=maven"
```

Combined input example:

```powershell
Invoke-RestMethod "http://127.0.0.1:8000/cves?input=Assimp%206.0.2"
```

## Smoke Test Script

With the service running, execute:

```powershell
python smoke_test.py
```

Optional example using Maven coordinates:

```powershell
python smoke_test.py --library "org.apache.logging.log4j:log4j-core" --version "2.14.1" --ecosystem maven
```

Or in browser:

`http://127.0.0.1:8000/cves?library=log4j&version=2.14.1&ecosystem=maven`

## Notes

- CVEs are pulled from NIST NVD API v2.
- NVD matching uses `keywordSearch` plus version relevance checks in CVE descriptions and CPE criteria.
- Maven requests also apply vendor/product relevance heuristics derived from `groupId:artifactId`, and CPE matching traverses nested configuration nodes.
- `Component Latest version` is a best-effort lookup from package registries.
