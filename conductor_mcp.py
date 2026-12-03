"""MCP server for the chat conductor: the supervisor profile in orchestration mode.

Tools cover the whole engagement except review judgement: status, start, dispatch,
coverage, publish, report, reclaim, retest. `approve` and `release` exist only
with `--allow-approval`, and then only with the operator's confirmation phrase
from `HARNESS_APPROVAL_PHRASE`.
"""
import argparse
import json
from pathlib import Path

from fastmcp import FastMCP

from conductor import Conductor


def build_conductor(db, project, allow_approval=False, phrase_env='HARNESS_APPROVAL_PHRASE'):
    if not Path(db).is_file():
        raise ValueError(f'project ledger not found: {db}; run scaffold.py or core.py init first')
    conductor = Conductor(db, project, allow_approval=allow_approval, phrase_env=phrase_env)
    meta = conductor.engagement_status(limit=1)
    if meta['project'] != project:
        raise ValueError('ledger belongs to another project')
    label = 'chat approval enabled' if allow_approval else 'operator CLI approval'
    server = FastMCP(f'Engagement conductor ({project}, {label})')

    @server.tool
    def engagement_status(limit: int = 20) -> dict:
        """Project, scope, runs, tasks, next actions, coverage gaps and budget."""
        return conductor.engagement_status(limit)

    @server.tool
    def start_review(finding: str, specialists: str = '') -> dict:
        """Queue a review run for one candidate. Comma-separate specialists (recon,js,authz,...)."""
        names = tuple(name.strip() for name in specialists.split(',') if name.strip())
        return conductor.start_review(finding, names)

    @server.tool
    def dispatch_stages(config_path: str, max_steps: int = 8) -> dict:
        """Run advisory model stages serially from a local model config. Stops at operator gates."""
        config = json.loads(Path(config_path).read_text(encoding='utf-8-sig'))
        return conductor.dispatch(config, max_steps)

    @server.tool
    def run_until_gate(config_path: str, max_steps: int = 20) -> dict:
        """Advance every advisory stage, specialists included, until the operator gate."""
        config = json.loads(Path(config_path).read_text(encoding='utf-8-sig'))
        return conductor.run_until_gate(config, max_steps)

    @server.tool
    def record_coverage(review: str, surface: str, risk_area: str, outcome: str,
                        evidence: str = '', reason: str = '') -> dict:
        """Record what was examined. no_issue_found needs evidence; ruled_out needs a reason."""
        return conductor.record_coverage(review, surface, risk_area, outcome, evidence, reason)

    @server.tool
    def publish_snapshot(path: str) -> dict:
        """Publish the metadata-only snapshot for the review agents."""
        return conductor.publish(path)

    @server.tool
    def write_report(run: str, path: str) -> dict:
        """Write the released report for a run to a Markdown file."""
        return conductor.report(run, path)

    @server.tool
    def reclaim_expired() -> dict:
        """Return tasks whose worker lease expired to pending."""
        return conductor.reclaim()

    @server.tool
    def record_retest(run: str, evidence: str, outcome: str, note: str) -> dict:
        """Record an operator retest outcome: fixed, still_present or cannot_confirm."""
        return conductor.retest(run, evidence, outcome, note)

    if allow_approval:
        @server.tool
        def approve_run(run: str, note: str, confirm: str) -> dict:
            """Operator approval of finding and risk. confirm must be the operator phrase."""
            return conductor.approve(run, note, confirm)

        @server.tool
        def release_run(run: str, note: str, confirm: str) -> dict:
            """Operator release of the exact QA-passed draft. confirm must be the operator phrase."""
            return conductor.release(run, note, confirm)

    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', required=True)
    parser.add_argument('--project', required=True)
    parser.add_argument('--allow-approval', action='store_true')
    parser.add_argument('--phrase-env', default='HARNESS_APPROVAL_PHRASE')
    args = parser.parse_args()
    build_conductor(args.db, args.project, args.allow_approval, args.phrase_env).run(transport='stdio')


if __name__ == '__main__':
    main()
