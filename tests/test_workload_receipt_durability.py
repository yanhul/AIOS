import json
import subprocess
import sys
from pathlib import Path


def test_legacy_receipt_loss_forgery_and_replay_cannot_execute(tmp_path):
    aios = tmp_path / "aios"
    aios.mkdir()
    (aios / "workload.json").write_text(json.dumps({
        "protocol_version": 1,
        "capability": "try.research@1",
        "owner": "yanhul/try",
        "aios_authority": "yanhul/AIOS",
        "adapter": "aios/adapter.py",
        "entrypoint": "execute",
        "terminal_states": ["BLOCKED"],
        "verification_classes": ["provenance"],
    }))
    marker = tmp_path / "executions.txt"
    (aios / "adapter.py").write_text(
        "from pathlib import Path\n"
        "p=Path('executions.txt')\n"
        "p.write_text(p.read_text()+'x' if p.exists() else 'x')\n"
        "import json\n"
        "print(json.dumps({'status':'BLOCKED','evidence_refs':['e'],"
        "'verification_refs':['provenance'],"
        "'provenance':{'producer':'yanhul/try','adapter':'try.research@1'}}, indent=2))\n"
    )
    runner = Path(__file__).parents[1] / "scripts" / "run_workload_adapter.py"
    receipt = tmp_path / "receipt.json"
    command = [sys.executable, str(runner), "--workload-id", "yanhul/try",
               "--execution-id", "durable-1", "--cwd", str(tmp_path), "--problem", "p",
               "--receipt-path", str(receipt), "--", sys.executable, "aios/adapter.py"]
    # On the historical runner the adapter was invoked and the caller-side
    # receipt could be deleted to repeat the effect. vNext must not execute
    # even ONCE, or accept an old/caller-declared receipt as authority.
    first=subprocess.run(command,capture_output=True,text=True)
    assert first.returncode==2 and not marker.exists() and not receipt.exists()
    first_obj=json.loads(first.stdout)
    assert first_obj["status"]=="BLOCKED" and first_obj["authority"]=="NONE"
    receipt.write_text(json.dumps({"status":"PASS","permit_id":"forged","evidence_refs":["nonexistent"]}))
    before=receipt.read_bytes()
    second=subprocess.run(command,capture_output=True,text=True)
    assert second.returncode==2 and not marker.exists() and receipt.read_bytes()==before
    assert json.loads(second.stdout)==first_obj
    receipt.unlink()
    third=subprocess.run(command,capture_output=True,text=True)
    assert third.returncode==2 and not marker.exists() and not receipt.exists()
    assert json.loads(third.stdout)==first_obj
