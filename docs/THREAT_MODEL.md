# STRIDE Threat Model — Redis RESP-Protocol Deception Honeypot

## Scope & Defensive Posture
Strict in-memory RESP2 parsing with bounded multibulk argument counts (<=16) and zero filesystem/OS side effects.

## STRIDE Analysis

| Category | Threat Scenario | Architectural Mitigation |
|---|---|---|
| **Spoofing** | Forged or untrusted input telemetry / headers | Strict schema validation, explicit type parsing, and localhost-only default listeners |
| **Tampering** | Silent modification of saved rules, baselines, or token registries | SHA-256 finding fingerprints and HMAC-SHA256 integrity verification |
| **Repudiation** | Missing audit trail of security alerts | Deterministic UTC ISO-8601 timestamps, CEF/ECS structured logging, and reproducible CLI JSON |
| **Information Disclosure** | Accidental exposure of real credentials in fixtures or reports | Synthetic RFC 5737 TEST-NET IPs (`198.51.100.0/24`, `203.0.113.0/24`), safe indicator defanging |
| **Denial of Service** | Oversized payloads or catastrophic regex backtracking (ReDoS) | Bounded payload reads, linear-time regexes, and alert deduplication windows |
| **Elevation of Privilege** | Unsafe command execution or host mutation | Zero shell invocation, zero `eval`/`yaml.load`, read-only analysis & isolated decoys |
