import pytest

from src.orchestrator.workflow import StepStatus, WorkflowManager, WorkflowStep


class TestWorkflowManager:
    def setup_method(self):
        self.manager = WorkflowManager()

    def test_fan_in_join_preserves_failed_dependency_status(self):
        workflow = self.manager.create_workflow("fan-in")
        called = []

        def ok_handler():
            called.append("ok")
            return "ok"

        def failing_handler():
            called.append("fail")
            raise RuntimeError("upstream failed")

        def fan_in_handler():
            called.append("fan-in")

        ok_step = WorkflowStep("ok", ok_handler)
        failed_step = WorkflowStep("failed", failing_handler)
        workflow.add_step(ok_step)
        workflow.add_step(failed_step)
        join_step = WorkflowStep(
            "join",
            fan_in_handler,
            depends_on=[ok_step.id, failed_step.id],
        )
        workflow.add_step(join_step)

        assert self.manager.execute_workflow(workflow.id) is False

        assert ok_step.status == StepStatus.COMPLETED
        assert failed_step.status == StepStatus.FAILED
        assert failed_step.error == "upstream failed"
        assert join_step.status == StepStatus.SKIPPED
        assert "dependency did not complete" in join_step.error
        assert called == ["ok", "fail"]
        assert workflow.status == StepStatus.FAILED
        assert workflow.audit_log == [
            {
                "event": "workflow_step_skipped",
                "step_id": join_step.id,
                "reason": "dependency_not_completed",
            }
        ]

    def test_rejects_unknown_dependency_at_registration(self):
        workflow = self.manager.create_workflow("invalid")
        step = WorkflowStep("join", lambda: None, depends_on=["missing-step"])

        expected_error = "Unknown workflow step dependency"
        with pytest.raises(ValueError, match=expected_error):
            workflow.add_step(step)

        assert workflow.steps == []
        assert workflow.status == StepStatus.PENDING
