"""Independent STOP remains reachable when local bridge state is unavailable."""
import fcntl
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from core.vnext_authority import VERSION, Denied, Principal, canonical, digest
from core.vnext_ipc import IPCError
from core import vnext_task_control as tc


class StopRecovery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name) / "state"
        root.mkdir(mode=0o700)
        key = Ed25519PrivateKey.generate()
        uid = os.getuid()
        public_key = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.cfg = {"store": "a" * 64, "kernel_socket": "/fixture/kernel.sock", "kernel_uid": 20001,
                    "witness": "witness", "witness_socket": "/fixture/witness.sock",
                    "principals": {"owner": {"uid": uid or 1007, "role": "owner", "key": public_key.hex()},
                                   "witness": {"uid": 20004, "role": "witness", "key": "a" * 64}}}
        if uid == 0:
            registry = lambda _: ({"owner": Principal("owner", public_key), "witness": Principal("witness", bytes.fromhex("a" * 64))},
                                  {"owner": 0, "witness": 20004})
            for target in ("core.vnext_task_control.registry", "core.vnext_service.registry"):
                mock = patch(target, registry)
                mock.start()
                self.addCleanup(mock.stop)
        plan = {"store": self.cfg["store"], "tenant": "public", "project": "fixture", "name": "task",
                "nodes": [{"id": "a", "template_sha256": "b" * 64, "deps": []}], "expires": 2 ** 31}
        graph = digest(plan)
        def sign(kind, body):
            payload = {"version": VERSION, "signer": "owner", "kind": kind, "body": body}
            return {"signer": "owner", "kind": kind, "body": body, "signature": key.sign(canonical(payload).encode()).hex()}
        self.binding = {"schema": tc.SCHEMA, "task": "task-1", "graph": graph, "caller_uid": 20002,
                        "envelopes": {op: sign(kind, plan if op == "plan" else {"store": self.cfg["store"], "graph": graph})
                                      for op, kind in tc.OPERATIONS.items()}}
        self.control = tc.TaskControl(self.cfg, self.binding, root)
        self.control.provision()
        self.calls = []
        self.witness_unavailable = False
        def request(path, uid, message):
            self.calls.append((path, uid, message))
            if path == self.cfg["witness_socket"]:
                if self.witness_unavailable:
                    raise IPCError("witness unavailable")
                return {"ok": True, "value": {"graph": graph, "state": "STOPPED_WITNESSED", "proof": digest(message["args"][2]),
                                              "authority": "NONE", "provider_cancel": "NOT_CONFIRMED"}}
            return {"ok": True, "value": {"graph": graph, "state": "STOPPED_LOCAL", "authority": "NONE", "provider_cancel": "NOT_CONFIRMED"}}
        mock = patch.object(tc, "request", request)
        mock.start()
        self.addCleanup(mock.stop)
        self.message = {"schema": tc.SCHEMA, "task": "task-1", "operation": "stop"}

    def assert_only_witness_unknown(self):
        self.assertEqual(self.control.invoke(self.message, 20002), self.control.result("stop", "UNKNOWN"))
        self.assertEqual(self.calls, [(self.cfg["witness_socket"], 20004, {"op": "graph-stop", "args": [self.cfg["store"], self.binding["graph"], self.binding["envelopes"]["stop"]]})])

    def test_missing_local_lock(self):
        self.control.lock.unlink()
        self.assert_only_witness_unknown()
        self.assertFalse(self.control.lock.exists())

    def test_unsafe_local_lock(self):
        self.control.lock.chmod(0o644)
        self.assert_only_witness_unknown()

    def test_invalid_local_state(self):
        self.control.state.write_text("invalid JSON")
        self.assert_only_witness_unknown()

    def test_local_state_write_failure(self):
        with patch.object(self.control, "_save", side_effect=OSError("fixture disk failure")):
            self.assert_only_witness_unknown()

    def test_wrong_caller_still_denied(self):
        self.control.lock.unlink()
        with self.assertRaises(Denied):
            self.control.invoke(self.message, 20003)
        self.assertEqual(self.calls, [])

    def test_unavailable_witness_and_missing_lock(self):
        self.witness_unavailable = True
        self.control.lock.unlink()
        self.assert_only_witness_unknown()

    def test_busy_lock_still_reaches_witness(self):
        fd = self.control._open_lock()
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assert_only_witness_unknown()
        finally:
            os.close(fd)

    def test_unavailable_witness_preserves_local_plan_fence(self):
        self.witness_unavailable = True
        self.assert_only_witness_unknown()
        self.assertTrue(self.control._load()["stop_requested"])
        self.assertEqual(self.control.invoke({**self.message, "operation": "plan"}, 20002)["status"], "DENIED")
        self.assertEqual(len(self.calls), 1)

    def test_plan_with_missing_lock_still_refuses(self):
        self.control.lock.unlink()
        with self.assertRaises(OSError):
            self.control.invoke({**self.message, "operation": "plan"}, 20002)
        self.assertEqual(self.calls, [])

    def test_healthy_stop_still_confirms_local(self):
        reply = self.control.invoke(self.message, 20002)
        self.assertEqual(reply["value"], {"state": "STOPPED_LOCAL", "local_fence": "CONFIRMED", "provider_cancel": "NOT_CONFIRMED"})
        self.assertEqual([x[0] for x in self.calls], [self.cfg["witness_socket"], self.cfg["kernel_socket"]])
        self.assertTrue(self.control._load()["stop_requested"])
