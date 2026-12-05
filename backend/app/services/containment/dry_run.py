"""Default adapter: record the action without touching infrastructure."""

from app.services.containment.base import ActionContext, AdapterResult


class DryRunAdapter:
    name = "dry_run"

    def execute(self, context: ActionContext) -> AdapterResult:
        return AdapterResult(
            ok=True,
            reference=f"DRYRUN-{context.execution_id}",
            detail=f"Dry run: {context.action} on {context.target} was not sent.",
        )
