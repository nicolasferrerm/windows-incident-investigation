# Windows Incident Investigation

[![CI](https://github.com/nicolasferrerm/windows-incident-investigation/actions/workflows/ci.yml/badge.svg)](https://github.com/nicolasferrerm/windows-incident-investigation/actions/workflows/ci.yml)

A defensible Windows incident-response workflow: collect a bounded triage package, hash the evidence, normalize selected event records to UTC, and build an ATT&CK-enriched timeline.

## Investigation workflow

```mermaid
flowchart LR
    A["Authorized Windows endpoint"] --> B["PowerShell triage collection"]
    B --> C["SHA-256 evidence manifest"]
    C --> D["Deterministic UTC timeline"]
    D --> E["Analyst hypotheses and containment"]
```

The collector gathers running processes, TCP connections, and a bounded set of high-value Windows events. It does not change endpoint configuration or attempt containment.

## Quick start

Run PowerShell as an authorized administrator on the system being investigated:

```powershell
.\collect\Collect-Triage.ps1 -OutputDirectory C:\IR\Case-001 -Hours 24
```

Then analyze the event export on any Python 3.11+ system:

```bash
python -m pip install -e .
windows-ir evidence/windows-events.json --output evidence/timeline.json
python -m pytest -q
```

## Evidence and interpretation

The timeline currently enriches failed/successful logons, process creation, scheduled tasks, service installation, and audit-log clearing. An ATT&CK mapping is analyst context, not proof of malicious activity; conclusions must be supported by corroborating evidence.

## Safety

Use only on systems you own or are authorized to investigate. Collected files may contain usernames, process arguments, and network metadata; store them according to the case handling policy and never commit live evidence.

## Author

Nicolas Ferrer — Information Systems Security student at SAIT, focused on SOC operations, incident response, and security automation.
