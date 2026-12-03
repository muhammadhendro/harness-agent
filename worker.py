"""Autonomous worker daemon: every role claims and submits its own packets.

Runs one process for one role, or `--roles all` for every role in the project.
Each pass: claim the next packet for that role, ask the text-only model adapter
for the response the packet's contract names, submit it. The daemon never
approves, releases or publishes; it stops at an operator gate and reports it.

This is the unattended equivalent of opening one Hermes profile per stage. Use
the profiles when you want a human watching each stage; use this when you want
the chain to advance while you do something else.
"""
import argparse
import json
import time
from pathlib import Path

from agent_tools import AGENT_ROLES, AgentSession
from model_review import run_model
from workflow import Workflow


def run_workers(db, config, roles, *, once=False, interval=3.0, max_tasks=100,
                stop_on_error=True, lease_seconds=900, sleep=time.sleep, log=None):
    log = log or (lambda message: None)
    roles = tuple(roles)
    for role in roles:
        if role not in AGENT_ROLES:
            raise ValueError(f'unknown agent role: {role}')
    workflow = Workflow(db)
    handled, stopped = [], None
    try:
        while True:
            progressed = False
            for role in roles:
                if len(handled) >= max_tasks:
                    stopped = 'max tasks reached'
                    break
                packet = AgentSession(db, role, lease_seconds=lease_seconds,
                                      workflow=workflow).claim()
                if 'task_id' not in packet:
                    continue
                progressed = True
                task = packet['task_id']
                try:
                    response = run_model(workflow, task, config)
                    workflow.submit(task, response)
                    handled.append(dict(role=role, stage=packet['stage'], task=task,
                                        decision=response.get('decision')))
                    log(f"{role}: {packet['stage']} submitted ({response.get('decision')})")
                except ValueError as error:
                    log(f'{role}: {packet["stage"]} refused: {error}')
                    if stop_on_error:
                        stopped = f'{packet["stage"]}: {error}'
                        return dict(handled=handled, stopped_reason=stopped,
                                    operator_gates=_gates(workflow),
                                    notice='Task stays claimed; fix the packet or recover it.')
                    workflow.recover(task)
            if stopped:
                break
            if not progressed:
                if once:
                    stopped = 'no pending task'
                    break
                workflow.reclaim_expired()
                sleep(interval)
        return dict(handled=handled, stopped_reason=stopped,
                    operator_gates=_gates(workflow),
                    notice='Serial advisory workers. Approval and release stay operator commands.')
    finally:
        workflow.close()


def _gates(workflow):
    return [row['id'] for row in workflow.l.rows(
        "SELECT id FROM workflow_runs WHERE state='active' AND stage IN ('approval','release')")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', required=True)
    parser.add_argument('--config', required=True, help='model config JSON (local gateway)')
    parser.add_argument('--roles', default='all',
                        help='comma-separated roles, or "all" for every advisory role')
    parser.add_argument('--once', action='store_true', help='single pass, then exit')
    parser.add_argument('--interval', type=float, default=3.0)
    parser.add_argument('--max-tasks', type=int, default=100)
    parser.add_argument('--continue-on-error', action='store_true',
                        help='recover the task and keep going instead of stopping')
    parser.add_argument('--lease', type=int, default=900)
    args = parser.parse_args()
    roles = AGENT_ROLES if args.roles == 'all' else tuple(
        role.strip() for role in args.roles.split(',') if role.strip())
    config = json.loads(Path(args.config).read_text(encoding='utf-8-sig'))
    try:
        summary = run_workers(args.db, config, roles, once=args.once, interval=args.interval,
                              max_tasks=args.max_tasks,
                              stop_on_error=not args.continue_on_error,
                              lease_seconds=args.lease,
                              log=lambda message: print(message, flush=True))
    except (ValueError, KeyError, OSError) as error:
        parser.exit(1, str(error) + '\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
