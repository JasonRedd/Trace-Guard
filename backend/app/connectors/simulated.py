"""The default connector: the simulated executor from Milestone 5.

It touches nothing real. It returns a clear, fixed result per action type so
the approval, execution and report flows work without a real system.
"""

from __future__ import annotations

from .base import (
    STATUS_PLANNED,
    STATUS_SUCCEEDED,
    ActionExecutor,
    ActionResult,
    ExecutorError,
)


class SimulatedExecutor(ActionExecutor):
    name = "simulated"
    kind = "simulated"

    def execute(self, action_type: str, target: str, dry_run: bool) -> ActionResult:
        mode = "dry run" if dry_run else "simulated run"
        handlers = {
            "isolate_host": (
                f"Host {target} isolated from the network ({mode}).",
                [
                    f"disable network interfaces on {target}",
                    f"drop existing sessions on {target}",
                    f"keep an out-of-band management channel on {target}",
                ],
            ),
            "disable_user": (
                f"User {target} disabled and active sessions revoked ({mode}).",
                [
                    f"set account {target} to disabled",
                    f"revoke tokens and sessions for {target}",
                    f"notify the owner of {target}",
                ],
            ),
            "block_destination": (
                f"Outbound traffic to {target} blocked ({mode}).",
                [
                    f"add a deny rule for {target} on the egress firewall",
                    f"keep a log entry for traffic to {target}",
                ],
            ),
            "kill_process": (
                f"Process {target} stopped on the affected host ({mode}).",
                [
                    f"send a stop signal to {target}",
                    f"record the image path of {target}",
                ],
            ),
            "force_password_reset": (
                f"Password reset forced for {target} ({mode}).",
                [
                    f"expire the password of {target}",
                    f"require a new password at next logon for {target}",
                ],
            ),
            "investigate_entity": (
                f"Investigation opened for {target} ({mode}).",
                [
                    f"create a review task for {target}",
                    f"attach the related findings to the task for {target}",
                ],
            ),
        }
        handler = handlers.get(action_type)
        if handler is None:
            raise ExecutorError(
                f"The simulated executor has no handler for action type "
                f"'{action_type}'."
            )

        message, steps = handler
        return ActionResult(
            success=True,
            message=message,
            details={
                "executor": self.name,
                "simulated": True,
                "dry_run": dry_run,
                "action_type": action_type,
                "target": target,
                "steps": steps,
                "changed_real_system": False,
            },
            status=STATUS_PLANNED if dry_run else STATUS_SUCCEEDED,
            target=target,
            done=steps,
        )
