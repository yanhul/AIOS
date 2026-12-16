from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_repair_trigger_is_enabled_for_same_repo_main_prs_only():
    workflow = (ROOT / ".github/workflows/ci-autonomous-repair.yml").read_text(encoding="utf-8")
    assert "workflow_run:" in workflow
    assert "      - CI" in workflow
    assert "      - G4A CI" in workflow
    assert "github.event.workflow_run.head_repository.full_name == github.repository" in workflow
    # The workflow_run payload may omit pull_requests entirely. The workflow
    # must resolve association through the Pull Requests API and exact head SHA.
    assert 'gh api -X GET "repos/$REPO/pulls"' in workflow
    assert '-f head="${REPO%%/*}:$head_branch"' in workflow
    assert '-f head="$REPO:$head_branch"' not in workflow
    assert '.head.sha == $sha' in workflow
    assert '.base.ref == "main"' in workflow
    assert '.head.repo.full_name == $repo' in workflow
    assert "pull-requests: read" in workflow
    assert "workflow_run.pull_requests[0]" not in workflow


def test_autonomous_repair_publishes_its_exact_candidate_branch():
    workflow = (ROOT / ".github/workflows/ci-autonomous-repair.yml").read_text(encoding="utf-8")
    publisher = (ROOT / "scripts/ci_repair_publish.py").read_text(encoding="utf-8")
    block = workflow.split("      - name: Push verified candidate branch", 1)[1]
    assert 'handoff="$RUNNER_TEMP/aios-verified-commit.json"' in block
    assert '["target_ref"]' in block and '["commit_oid"]' in block
    assert 'branch="$SOURCE_BRANCH"' not in block
    # F5: the exact current (candidate) branch is pushed by the hardened helper.
    assert 'trusted/scripts/ci_repair_push.py' in block
    pusher = (ROOT / "scripts/ci_repair_push.py").read_text(encoding="utf-8")
    assert '("rev-parse", "--abbrev-ref", "HEAD")' in pusher
    # F5 v6: only the exact verified commit OID is pushed, never whatever HEAD is.
    assert "push_verified_commit(" in pusher and "VerifiedCommitResult.from_handoff(" in pusher
    git_safe_src = (ROOT / "core/git_safe.py").read_text(encoding="utf-8")
    assert 'f"{source_ref}:refs/heads/{branch}"' in git_safe_src
    assert 'f"HEAD:refs/heads/{branch}"' not in git_safe_src
    assert 'PUBLISHED_CANDIDATE_SHA=$candidate_sha' in block
    assert 'branch = f"aios/autorepair/{run_id}"' in publisher
    assert 'branch = source_branch' not in publisher


def test_each_repair_iteration_restarts_ci_and_remains_reviewable():
    workflow = (ROOT / ".github/workflows/ci-autonomous-repair.yml").read_text(encoding="utf-8")
    block = workflow.split("      - name: Push verified candidate branch", 1)[1]
    assert 'gh workflow run CI --repo' in block
    assert 'gh workflow run "G4A CI" --repo' in block
    assert 'gh pr list --repo' in block
    assert 'gh pr create --repo' in block
    assert '--draft' in block
    assert "Human review and merge required." in block
