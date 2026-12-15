"""Shared non-fixture helpers for the top-level test suite."""

import json


def extract_csv_data(result):
    """Extract csv_data findings from a check function result."""
    if isinstance(result, list):
        return result
    return result.get("csv_data", [])


def assert_finding_schema(finding):
    """Assert that a single finding dict has all required schema fields."""
    required_keys = {
        "Check_ID",
        "Finding",
        "Finding_Details",
        "Resolution",
        "Reference",
        "Severity",
        "Status",
        "Region",
    }
    assert required_keys.issubset(finding.keys()), (
        f"Missing keys: {required_keys - finding.keys()}"
    )
    assert finding["Severity"] in ("High", "Medium", "Low", "Informational")
    assert finding["Status"] in ("Failed", "Passed", "N/A")
    assert finding["Reference"].startswith("https://")
    assert isinstance(finding["Region"], str)


# Step Functions fails a Lambda task with States.DataLimitExceeded when the
# function result exceeds 256 KiB. The check runs on the raw result, before any
# ResultSelector, so the state machine cannot trim an oversized response. Each
# handler therefore returns a summary and leaves its findings in the S3 CSV.
SUMMARY_RESPONSE_LIMIT_BYTES = 4096


def assert_summary_response(response):
    """Assert a handler response is a small summary; return its decoded body.

    AgentCore and Agent Registry return the body as a JSON string; the other
    handlers return it as an object.
    """
    body = response["body"]
    if isinstance(body, str):
        body = json.loads(body)
    assert isinstance(body, dict)
    fields = {**{k: v for k, v in response.items() if k != "body"}, **body}
    collections = sorted(k for k, v in fields.items() if isinstance(v, (dict, list)))
    assert not collections, f"Response carries collections: {collections}"
    size = len(json.dumps(response))
    assert size < SUMMARY_RESPONSE_LIMIT_BYTES, f"Response is {size} bytes"
    return body
