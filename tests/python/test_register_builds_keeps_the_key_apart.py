"""The pipeline key is in one job of one workflow, in an environment that admits main alone, and that job runs no code
from a wheel (CIRISServer#1091; the Agent's design). Nobody is asked: a release's tag is the owner's yes (#1181).

Run: `python3 -m pytest -q tests/python/test_register_builds_keeps_the_key_apart.py`.
"""

from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github/workflows"
FLOW = yaml.safe_load((WORKFLOWS / "register-builds.yml").read_text(encoding="utf-8"))
JOBS = FLOW["jobs"]
SECRETS = ("CIRIS_PIPELINE_ED25519_SEED", "CIRIS_PIPELINE_MLDSA_SEED")


def text(job):
    return yaml.safe_dump(JOBS[job])


def test_the_key_is_in_one_job_and_its_own_environment():
    assert [name for name in JOBS if "secrets." in text(name)] == ["register"]
    assert JOBS["register"]["environment"] == "build-registry" and "environment" not in JOBS["stage"]


def test_no_other_workflow_names_the_keys_environment_or_its_secrets():
    others = [p for p in WORKFLOWS.glob("*.y*ml") if p.name != "register-builds.yml"]
    assert others, "the other workflows were not found"
    for p in others:
        said = p.read_text(encoding="utf-8")
        assert "build-registry" not in said, p.name
        for s in SECRETS:
            assert s not in said, f"{p.name} names {s}"


def test_that_job_takes_the_blobs_as_data():
    said = text("register")
    assert JOBS["register"]["needs"] == "stage"
    assert "pypi.org" not in said and " stage " not in said and "zipfile" not in said
    checkout = next(s for s in JOBS["register"]["steps"] if "checkout" in s.get("uses", ""))
    assert checkout["with"]["ref"] == "${{ github.sha }}" and "filter=" in said


def test_by_itself_it_runs_only_after_a_releases_own_run_and_once_it_is_switched_on():
    on = FLOW.get("on", FLOW.get(True))  # YAML 1.1 reads a bare `on` as true
    assert sorted(on) == ["workflow_dispatch", "workflow_run"]
    assert on["workflow_run"] == {"workflows": ["publish-pypi"], "types": ["completed"]}
    # Every part of it, joined by `&&`: one that is missing would let a failed run, or a branch, register.
    when = " ".join(JOBS["stage"]["if"].split())
    assert when == (
        "github.repository == 'CIRISAI/CIRISServer' && github.ref == 'refs/heads/main' "
        "&& (github.event_name == 'workflow_dispatch' "
        "|| (vars.CIRIS_REGISTER_BUILDS == 'on' "
        "&& github.event.workflow_run.conclusion == 'success' "
        "&& github.event.workflow_run.event == 'push' "
        "&& startsWith(github.event.workflow_run.head_branch, 'v')))"
    )


def test_by_hand_it_sends_only_when_asked():
    on = FLOW.get("on", FLOW.get(True))
    assert on["workflow_dispatch"]["inputs"]["send"]["default"] is False
    assert FLOW["env"]["SEND"] == "${{ github.event_name == 'workflow_run' || inputs.send }}"


def test_the_list_of_runs_shows_whether_it_sends():
    """GitHub shows no inputs there. The mode is first, so the versions text cannot pass for it."""
    assert FLOW["run-name"].startswith(
        "${{ (github.event_name == 'workflow_run' || inputs.send) && 'SEND' || 'DRY RUN' }}: "
    )
