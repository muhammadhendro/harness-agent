"""MCP server for one Hermes agent role: claim, act, submit, report coverage.

Read/write on the live project ledger, but no approval path. Bind it to a single
profile with `--role`; the server refuses any task whose packet belongs to a
different role, and every submission is validated by the same Workflow code the
operator CLI uses.
"""
import argparse
from pathlib import Path

from fastmcp import FastMCP

from agent_tools import AGENT_ROLES, AgentSession


def build_workflow(db, role, expected_project=None):
    if not Path(db).is_file():
        raise ValueError(f'project ledger not found: {db}; run scaffold.py or core.py init first')
    session = AgentSession(db, role)
    if expected_project is not None and session.project() != expected_project:
        raise ValueError('ledger belongs to another project')
    server = FastMCP(f'Review workflow ({role}, no approval)')

    @server.tool
    def next_actions(limit: int = 10) -> dict:
        """Ordered work items for this role plus operator gates and coverage gaps."""
        return session.next_actions(limit)

    @server.tool
    def claim_packet() -> dict:
        """Claim the next packet for this role, or return the one already claimed."""
        return session.claim()

    @server.tool
    def heartbeat() -> dict:
        """Extend the lease of the packet this session claimed."""
        return session.heartbeat()

    @server.tool
    def submit_result(result: str, task_id: str = '') -> dict:
        """Submit one JSON result for the claimed packet. Copy role and packet_digest exactly."""
        return session.submit(result, task_id)

    @server.tool
    def record_coverage(review: str, surface: str, risk_area: str, outcome: str,
                        evidence: str = '', reason: str = '') -> dict:
        """Record what was examined for one surface and risk class. no_issue_found needs evidence."""
        return session.record_coverage(review, surface, risk_area, outcome, evidence, reason)

    @server.tool
    def status() -> dict:
        """Project state for this role: runs, this stage's tasks, coverage and budget."""
        return session.status()

    server._harness_session = session
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', required=True)
    parser.add_argument('--role', required=True, choices=AGENT_ROLES)
    parser.add_argument('--project')
    parser.add_argument('--lease', type=int, default=900)
    args = parser.parse_args()
    server = build_workflow(args.db, args.role, args.project)
    try:
        server.run(transport='stdio')
    finally:
        server._harness_session.close()


if __name__ == '__main__':
    main()
