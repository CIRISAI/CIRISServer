"""The pipeline key is in one job of one workflow, behind the owner's approval, and that job runs no code from a wheel
(CIRISServer#1091; the Agent's design).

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


def test_the_key_is_in_one_job_behind_the_approval():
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


def test_it_starts_by_hand_from_main_and_sends_only_when_asked():
    on = FLOW.get("on", FLOW.get(True))  # YAML 1.1 reads a bare `on` as true
    assert list(on) == ["workflow_dispatch"]
    assert on["workflow_dispatch"]["inputs"]["send"]["default"] is False
    assert "refs/heads/main" in JOBS["stage"]["if"]


def test_the_approver_sees_whether_it_sends():
    """GitHub's approval page shows no inputs. The mode is first, so the versions text cannot pass for it."""
    assert FLOW["run-name"].startswith("${{ inputs.send && 'SEND' || 'DRY RUN' }}")
