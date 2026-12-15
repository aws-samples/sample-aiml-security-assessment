"""Lambda task results in the assessment state machine stay bounded and caught.

Step Functions fails a task with States.DataLimitExceeded when the function
result exceeds 256 KiB. The handler response tests keep each result small; these
tests keep an oversized result from failing the whole execution.
"""

import json
from pathlib import Path
import re

import pytest

ASL_PATH = (
    Path(__file__).resolve().parents[1]
    / "aiml-security-assessment/statemachine/assessments.asl.json"
)

# Tasks that mark their branch incomplete on any error.
CAUGHT_TASKS = {
    "Bedrock Security Assessment": "Bedrock Assessment Incomplete",
    "Sagemaker Security Assessment": "Sagemaker Assessment Incomplete",
    "AgentCore Security Assessment": "AgentCore Assessment Incomplete",
    "AWS Agent Registry Security Assessment": (
        "AWS Agent Registry Assessment Incomplete"
    ),
    "Responsible AI GRC Security Assessment": (
        "Responsible AI GRC Assessment Incomplete"
    ),
    "OWASP Security Assessment": "OWASP Assessment Incomplete",
}
SELECTED_TASKS = [*CAUGHT_TASKS, "Generate Consolidated Report"]
PAYLOAD_SELECTOR = {"Payload.$": "$.Payload"}


def _all_states(states):
    for name, state in states.items():
        yield name, state
        for branch in state.get("Branches", []):
            yield from _all_states(branch["States"])
        if "ItemProcessor" in state:
            yield from _all_states(state["ItemProcessor"]["States"])


@pytest.fixture(scope="module")
def states():
    # SAM substitutes ${MaxRegionConcurrency} unquoted; the other placeholders
    # sit inside JSON strings already.
    text = re.sub(r"\$\{MaxRegionConcurrency\}", "2", ASL_PATH.read_text())
    return dict(_all_states(json.loads(text)["States"]))


@pytest.fixture(scope="module")
def lambda_tasks(states):
    return {
        name: state
        for name, state in states.items()
        if state["Type"] == "Task"
        and state["Resource"] == "arn:aws:states:::lambda:invoke"
    }


def test_every_task_that_catches_all_errors_is_listed(lambda_tasks):
    catching = {
        name
        for name, task in lambda_tasks.items()
        if any(c["ErrorEquals"] == ["States.ALL"] for c in task.get("Catch", []))
    }
    assert catching == set(CAUGHT_TASKS)


@pytest.mark.parametrize("name", CAUGHT_TASKS)
def test_data_limit_is_caught_explicitly_before_the_wildcard(lambda_tasks, name):
    # The docs say States.ALL cannot catch States.DataLimitExceeded, and
    # States.ALL must be alone in its catcher, so the error needs its own
    # catcher with the same target.
    data_limit, wildcard = lambda_tasks[name]["Catch"]
    assert data_limit["ErrorEquals"] == ["States.DataLimitExceeded"]
    assert wildcard["ErrorEquals"] == ["States.ALL"]
    assert data_limit["Next"] == wildcard["Next"] == CAUGHT_TASKS[name]
    assert data_limit["ResultPath"] == wildcard["ResultPath"]


@pytest.mark.parametrize("name", SELECTED_TASKS)
def test_task_keeps_only_the_lambda_payload(lambda_tasks, name):
    # Every lambda:invoke result has Payload. Selecting fields inside it would
    # fail with States.Runtime, because the handlers do not share a body shape.
    assert lambda_tasks[name]["ResultSelector"] == PAYLOAD_SELECTOR


@pytest.mark.parametrize("name", SELECTED_TASKS)
def test_selected_output_never_replaces_input_a_later_state_reads(lambda_tasks, name):
    # With the default ResultPath, the selected Payload replaces the state
    # input. That is safe only when the task ends its branch, iteration, or
    # execution. A task chained to a later state must write its result under
    # an explicit ResultPath so OriginalInput, Region, and RegionIndex survive.
    task = lambda_tasks[name]
    assert task.get("End") is True or "ResultPath" in task


def test_branch_and_iteration_results_are_discarded(states):
    # The service and OWASP tasks end a branch or iteration, so their output
    # becomes the Parallel or Map result, which these states throw away.
    assert states["Run Security Assessments"]["ResultPath"] is None
    assert states["Scan Regions"]["ResultPath"] is None
