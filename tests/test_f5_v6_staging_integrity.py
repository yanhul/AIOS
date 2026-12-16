"""F5 v6 staging, object-graph, ref, proposal, and cross-process commit/push tests."""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock

from core import git_safe


def _raw_git(repo: Path, *args: str) -> bytes:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(repo.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
    }
    p = subprocess.run(
        ["git", "-c", f"core.hooksPath={os.devnull}", *args],
        cwd=repo, env=env, capture_output=True, check=True,
    )
    return p.stdout


def _head(repo: Path) -> str:
    return _raw_git(repo, "rev-parse", "HEAD").strip().decode()


def _symref(repo: Path) -> str:
    return _raw_git(repo, "symbolic-ref", "HEAD").strip().decode()


class TestF5V6StagingIntegrity(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_ver = list(git_safe._VERSION_CACHE)
        git_safe._VERSION_CACHE[:] = [(2, 41)]
        self._td = tempfile.TemporaryDirectory(prefix="f5-v6-test-")
        self.tmp = Path(self._td.name)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        _raw_git(self.repo, "init", "-q", "--object-format=sha1")
        _raw_git(self.repo, "config", "user.email", "t@example.invalid")
        _raw_git(self.repo, "config", "user.name", "t")
        (self.repo / "tracked.txt").write_bytes(b"old\n")
        (self.repo / "d").mkdir()
        (self.repo / "d" / "x.txt").write_bytes(b"fixed version\n")
        _raw_git(self.repo, "add", "--", "tracked.txt", "d/x.txt")
        _raw_git(self.repo, "commit", "-q", "-m", "base")

    def tearDown(self) -> None:
        git_safe._VERSION_CACHE[:] = self._orig_ver
        self._td.cleanup()

    def test_01_missing_or_empty_base_oid_and_target_ref_refused(self) -> None:
        b, ref = _head(self.repo), _symref(self.repo)
        with self.assertRaises(git_safe.GitPolicyError):
            git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")})
        with self.assertRaises(git_safe.GitPolicyError):
            git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid="", target_ref=ref)
        with self.assertRaises(git_safe.GitPolicyError):
            git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid=b, target_ref="")

    def test_02_base_moved_before_staging_refused(self) -> None:
        stale_base, ref = _head(self.repo), _symref(self.repo)
        (self.repo / "sneaky.txt").write_bytes(b"evil\n")
        _raw_git(self.repo, "add", "--", "sneaky.txt")
        _raw_git(self.repo, "commit", "-q", "-m", "moved")
        with self.assertRaises(git_safe.GitStagingMismatch):
            git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid=stale_base, target_ref=ref)

    def test_03_poisoned_root_and_subtree_object_detected(self) -> None:
        b, ref = _head(self.repo), _symref(self.repo)
        sub_oid = _raw_git(self.repo, "rev-parse", "HEAD:d").strip().decode()
        evil_blob = subprocess.run(
            ["git", "hash-object", "-w", "--stdin"],
            cwd=self.repo, input=b"EVIL\n", capture_output=True, check=True,
        ).stdout.strip().decode()
        body = _raw_git(self.repo, "cat-file", "tree", sub_oid) + b"100644 zz_sneaky\0" + bytes.fromhex(evil_blob)
        obj_path = self.repo / ".git/objects" / sub_oid[:2] / sub_oid[2:]
        os.chmod(obj_path, 0o644)
        obj_path.write_bytes(zlib.compress(b"tree %d\0" % len(body) + body))
        with self.assertRaises(git_safe.GitConfigUntrusted):
            git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid=b, target_ref=ref)

    def test_04_missing_or_corrupt_base_blob_detected(self) -> None:
        b, ref = _head(self.repo), _symref(self.repo)
        blob_oid = _raw_git(self.repo, "rev-parse", "HEAD:d/x.txt").strip().decode()
        obj_path = self.repo / ".git/objects" / blob_oid[:2] / blob_oid[2:]
        os.chmod(obj_path, 0o644)
        obj_path.write_bytes(zlib.compress(b"blob 5\0CORUP"))
        with self.assertRaises(git_safe.GitConfigUntrusted):
            git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid=b, target_ref=ref)

    def test_05_symref_target_ref_refused_before_update_ref(self) -> None:
        _raw_git(self.repo, "branch", "victim")
        b, ref = _head(self.repo), _symref(self.repo)
        binding = git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid=b, target_ref=ref)
        before_victim = _raw_git(self.repo, "rev-parse", "victim")
        real_run = git_safe._run
        fired = []

        def hooked(argv, **kw):
            if "commit-tree" in argv and not fired:
                fired.append(1)
                _raw_git(self.repo, "symbolic-ref", ref, "refs/heads/victim")
            return real_run(argv, **kw)

        with mock.patch.object(git_safe, "_run", side_effect=hooked):
            with self.assertRaises(git_safe.GitConfigUntrusted):
                git_safe.commit_verified_tree(self.repo, binding, "m")
        self.assertTrue(fired)
        self.assertEqual(_raw_git(self.repo, "rev-parse", "victim"), before_victim)

    def test_06_config_change_before_and_after_update_ref(self) -> None:
        # Case A: config changed before update-ref -> refused BEFORE ref moves.
        b1, ref = _head(self.repo), _symref(self.repo)
        binding1 = git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid=b1, target_ref=ref)
        real_run = git_safe._run
        fired1 = []

        def hook_before_upd(argv, **kw):
            if "commit-tree" in argv and not fired1:
                fired1.append(1)
                _raw_git(self.repo, "config", "gc.auto", "1")
            return real_run(argv, **kw)

        with mock.patch.object(git_safe, "_run", side_effect=hook_before_upd):
            with self.assertRaises(git_safe.GitConfigTampered):
                git_safe.commit_verified_tree(self.repo, binding1, "m")
        self.assertEqual(_head(self.repo), b1)

        # Case B: config changed AFTER update-ref -> GitPostUpdateTampered explicitly states ref moved.
        _raw_git(self.repo, "config", "--unset", "gc.auto")
        b2 = _head(self.repo)
        binding2 = git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid=b2, target_ref=ref)
        fired2 = []

        def hook_after_upd(argv, **kw):
            res = real_run(argv, **kw)
            if "update-ref" in argv and not fired2:
                fired2.append(1)
                _raw_git(self.repo, "config", "gc.auto", "1")
            return res

        with mock.patch.object(git_safe, "_run", side_effect=hook_after_upd):
            with self.assertRaises(git_safe.GitPostUpdateTampered) as ctx:
                git_safe.commit_verified_tree(self.repo, binding2, "m")
        self.assertIn("HAVE ALREADY CHANGED", str(ctx.exception))
        self.assertNotEqual(_head(self.repo), b2)

    def test_07_cross_process_commit_result_verification(self) -> None:
        _raw_git(self.repo, "switch", "-q", "-c", "aios/autorepair/1")
        b, ref = _head(self.repo), _symref(self.repo)
        binding = git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid=b, target_ref=ref)
        res = git_safe.commit_verified_tree(self.repo, binding, "fix: repair")
        repo_pkg = str(Path(git_safe.__file__).resolve().parents[1])
        code = (
            "import sys; from pathlib import Path; from core import git_safe as g; "
            "g._VERSION_CACHE[:] = [(2, 41)]; a = sys.argv[1:]; "
            "g.VerifiedCommitResult(Path(a[0]), *a[1:]).verify(); print('accepted')"
        )
        p = subprocess.run(
            [sys.executable, "-c", code, str(res.git_dir), res.target_ref, res.base_oid,
             res.tree_oid, res.commit_oid, res.object_format, res.seal, res.proposal_digest],
            cwd=repo_pkg, capture_output=True, text=True,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.strip(), "accepted")

    def test_08_replay_binding_rebuilt_from_public_fields_refused(self) -> None:
        b_oid, ref = _head(self.repo), _symref(self.repo)
        b = git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid=b_oid, target_ref=ref)
        rebuilt = git_safe.VerifiedStagingBinding(
            b.git_dir, b.target_ref, b.base_oid, b.tree_oid, b.object_format, b.nonce, b.seal, b.proposal_digest
        )
        with self.assertRaises(git_safe.GitStagingMismatch):
            git_safe.commit_verified_tree(self.repo, rebuilt, "forged")
        git_safe.commit_verified_tree(self.repo, b, "legit")
        with self.assertRaises(git_safe.GitStagingMismatch):
            git_safe.commit_verified_tree(self.repo, b, "replay")

    def test_09_case_and_unicode_nfc_nfd_collisions_refused(self) -> None:
        b, ref = _head(self.repo), _symref(self.repo)
        for bad in (
            {"Tracked.txt": ("100644", b"x\n")},
            {"a.txt": ("100644", b"1\n"), "A.TXT": ("100644", b"2\n")},
            {"caf\u00e9.txt": ("100644", b"1\n"), "cafe\u0301.txt": ("100644", b"2\n")},
        ):
            with self.assertRaises(git_safe.GitPolicyError):
                git_safe.stage_approved(self.repo, bad, base_oid=b, target_ref=ref)

    def test_10_undeclared_overwrite_refused_and_explicit_replace_allowed(self) -> None:
        b, ref = _head(self.repo), _symref(self.repo)
        with self.assertRaises(git_safe.GitPolicyError):
            git_safe.stage_approved(self.repo, {"tracked.txt": ("100644", b"new\n")}, base_oid=b, target_ref=ref)
        binding = git_safe.stage_approved(
            self.repo,
            {"tracked.txt": git_safe.ProposalEntry("replace", "100644", b"new\n", mode_source="proposal")},
            base_oid=b, target_ref=ref,
        )
        res = git_safe.commit_verified_tree(self.repo, binding, "replace tracked")
        self.assertEqual(_raw_git(self.repo, "cat-file", "blob", f"{res.commit_oid}:tracked.txt"), b"new\n")
        self.assertEqual(_raw_git(self.repo, "diff", "--cached", "--name-only"), b"")

    def test_11_repair_cycle_trailer_and_max_3_limit(self) -> None:
        b, ref = _head(self.repo), _symref(self.repo)
        for bad_msg in (
            "fix\n\nAIOS-REPAIR-CYCLE: 0",
            "fix\n\nAIOS-REPAIR-CYCLE: 4",
            "fix\n\nAIOS-REPAIR-CYCLE: abc",
            "fix\n\nAIOS-REPAIR-CYCLE: 1\nAIOS-REPAIR-CYCLE: 2",
        ):
            binding = git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid=b, target_ref=ref)
            with self.assertRaises(git_safe.GitPolicyError):
                git_safe.commit_verified_tree(self.repo, binding, bad_msg)
        binding_ok = git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid=b, target_ref=ref)
        res = git_safe.commit_verified_tree(self.repo, binding_ok, "fix: repair\n\nAIOS-REPAIR-CYCLE: 3")
        body = _raw_git(self.repo, "show", "-s", "--format=%B", res.commit_oid)
        self.assertIn(b"AIOS-REPAIR-CYCLE: 3", body)

    def test_12_index_and_head_synced_after_commit(self) -> None:
        b, ref = _head(self.repo), _symref(self.repo)
        binding = git_safe.stage_approved(
            self.repo,
            {"tracked.txt": git_safe.ProposalEntry("replace", "100644", b"v2\n")},
            base_oid=b, target_ref=ref,
        )
        git_safe.commit_verified_tree(self.repo, binding, "update")
        self.assertEqual(_raw_git(self.repo, "diff", "--cached", "--name-only"), b"")


    # -- Regression (PR #199 review): identical directories share one subtree OID (DAG, not a cycle).

    def _shared_subtree_base(self) -> tuple[str, str, str]:
        for side in ("left", "right"):
            (self.repo / side).mkdir()
            (self.repo / side / "x.txt").write_bytes(b"same\n")
        _raw_git(self.repo, "add", "--", "left/x.txt", "right/x.txt")
        _raw_git(self.repo, "commit", "-q", "-m", "dup dirs")
        left = _raw_git(self.repo, "rev-parse", "HEAD:left").strip().decode()
        right = _raw_git(self.repo, "rev-parse", "HEAD:right").strip().decode()
        self.assertEqual(left, right, "fixture must share one subtree OID")
        return _head(self.repo), _symref(self.repo), left

    def test_13_shared_subtree_oid_staged_committed_and_verified_cross_process(self) -> None:
        _raw_git(self.repo, "switch", "-q", "-c", "aios/autorepair/dag")
        b, ref, _sub = self._shared_subtree_base()
        binding = git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid=b, target_ref=ref)
        res = git_safe.commit_verified_tree(self.repo, binding, "fix: dag")
        names = _raw_git(self.repo, "ls-tree", "-r", "--name-only", res.commit_oid).decode().split()
        self.assertEqual(sorted(names), ["a.txt", "d/x.txt", "left/x.txt", "right/x.txt", "tracked.txt"])
        repo_pkg = str(Path(git_safe.__file__).resolve().parents[1])
        code = (
            "import sys; from pathlib import Path; from core import git_safe as g; "
            "g._VERSION_CACHE[:] = [(2, 41)]; a = sys.argv[1:]; "
            "g.VerifiedCommitResult(Path(a[0]), *a[1:]).verify(); print('accepted')"
        )
        p = subprocess.run(
            [sys.executable, "-c", code, str(res.git_dir), res.target_ref, res.base_oid,
             res.tree_oid, res.commit_oid, res.object_format, res.seal, res.proposal_digest],
            cwd=repo_pkg, capture_output=True, text=True,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.strip(), "accepted")

    def test_14_poisoned_shared_subtree_still_detected(self) -> None:
        b, ref, sub = self._shared_subtree_base()
        obj = self.repo / ".git" / "objects" / sub[:2] / sub[2:]
        other = _raw_git(self.repo, "rev-parse", "HEAD:tracked.txt").strip().decode()
        fake = b"100644 y.txt\0" + bytes.fromhex(other)
        os.chmod(obj, 0o644)
        obj.write_bytes(zlib.compress(b"tree %d\0" % len(fake) + fake))
        with self.assertRaises(git_safe.GitConfigUntrusted):
            git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid=b, target_ref=ref)

    def test_15_genuine_cycle_still_refused(self) -> None:
        # A real cycle needs a hash collision; simulate it: the root tree lists itself.
        b, ref = _head(self.repo), _symref(self.repo)
        root_tree = _raw_git(self.repo, "rev-parse", "HEAD^{tree}").strip().decode()
        real_parse = git_safe._parse_raw_tree_object

        def cyclic(raw: bytes, object_format: str):
            return [*real_parse(raw, object_format), (b"040000", b"loop", root_tree)]

        with mock.patch.object(git_safe, "_parse_raw_tree_object", side_effect=cyclic):
            with self.assertRaisesRegex(git_safe.GitConfigUntrusted, "cycle detected"):
                git_safe.stage_approved(self.repo, {"a.txt": ("100644", b"x\n")}, base_oid=b, target_ref=ref)


if __name__ == "__main__":
    unittest.main()
