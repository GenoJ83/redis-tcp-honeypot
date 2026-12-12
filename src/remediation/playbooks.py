"""Domain-specific incident response playbook lookup and Markdown brief renderer for redis-tcp-honeypot."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PlaybookStep:
    technique_id: str
    title: str
    action: str


PLAYBOOKS: dict[str, PlaybookStep] = {
    'T1105': PlaybookStep('T1105', 'Block Rogue Redis Replication', 'Block attacker IP and audit production Redis instances for protected-mode, ACLs, and disabled SLAVEOF/REPLICAOF.'),
    'T1053.003': PlaybookStep('T1053.003', 'Prevent Redis Cron/SSH-Key Persistence', 'Disable CONFIG SET on production Redis and ensure Redis runs as unprivileged non-root user.'),
    'T1059': PlaybookStep('T1059', 'Restrict Lua / Module Execution', 'Audit Redis ACLs to restrict EVAL/MODULE LOAD commands to trusted internal services.'),
}


def lookup_playbook(technique_id: str) -> PlaybookStep:
    tid = technique_id.upper()
    if tid in PLAYBOOKS:
        return PLAYBOOKS[tid]
    return PlaybookStep(tid, "Standard SOC Triage", "Verify source context, collect logs, and escalate to incident response team.")


def render_markdown_brief(title: str, techniques: list[str]) -> str:
    lines = [f"# Incident Response Brief: {title}", "", "## Recommended Containment & Remediation", ""]
    for tid in sorted(set(techniques)):
        step = lookup_playbook(tid)
        lines.append(f"- **{step.technique_id} — {step.title}**: {step.action}")
    return "\n".join(lines) + "\n"
