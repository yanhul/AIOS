"""Immutable B28 public-only alternate inference fixture (no authority)."""
import json
import re
from core.vnext_oracle_contract import artifact_tree, hash_bytes, hash_json

CAPABILITY = "fixture.horde-proposal"
ENDPOINT = "https://oai.aihorde.net/v1/chat/completions"
MODEL = "koboldcpp/Llama-3.2-3B-Instruct"
BEFORE = b"print(int(input()) * 2)\n"
AFTER = b"print(int(input()) * 3)\n"
PROMPT = (
    "Correct this one-line Python program to multiply the input by 3 instead "
    "of 2. Return only the corrected Python line, no markdown or explanation.\n"
    + BEFORE.decode("ascii")
)
SUITE = {"version": "fixture-v1", "cases": [
    {"id": "positive", "input": "2\n", "expected": hash_bytes(b"6\n")},
    {"id": "negative", "input": "-4\n", "expected": hash_bytes(b"-12\n")},
    {"id": "zero", "input": "0\n", "expected": hash_bytes(b"0\n")},
]}
REQUEST = {"model": MODEL, "messages": [{"role": "user", "content": PROMPT}],
           "max_tokens": 48, "temperature": 0, "stream": False}
ROUTE = "aihorde-anonymous-public-fixture"
REQUEST_SHA = hash_json(REQUEST)
MANIFEST = hash_json({"capability": CAPABILITY, "endpoint": ENDPOINT,
                     "model": MODEL, "request": REQUEST_SHA,
                     "input": artifact_tree(BEFORE), "output": artifact_tree(AFTER),
                     "suite": hash_json(SUITE), "projection": "exact-line-optional-final-lf"})
POLICY = hash_json({"scope": "public-synthetic-only", "attempts": 1,
                   "authentication": "none", "cost_usd": 0, "fallback": False,
                   "publish": False, "provider_cancel": "NOT_CONFIRMED"})

MAX_RESPONSE = 65536

def check_response(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_RESPONSE:
        raise ValueError("invalid bounded response")
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result: raise ValueError("duplicate JSON field")
            result[key]=value
        return result
    try:
        response=json.loads(raw,object_pairs_hook=unique,
                            parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
        if type(response) is not dict or response.get("model")!=MODEL or response.get("object")!="chat.completion" or response.get("error") is not None:
            raise ValueError("wrong response model/type")
        if type(response["id"]) is not str or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}",response["id"]):
            raise ValueError("invalid response identity")
        choices=response["choices"]
        if type(choices) is not list or len(choices)!=1:raise ValueError("wrong choice inventory")
        c=choices[0]
        if c["index"]!=0 or type(c["index"]) is not int or c["finish_reason"]!="stop":
            raise ValueError("response not terminal stop")
        msg=c["message"]
        if (msg["role"]!="assistant" or msg.get("tool_calls") or msg.get("function_call")
                or type(msg["content"]) is not str):
            raise ValueError("not a plain assistant result")
        data=msg["content"].encode("utf-8")
        # Only an exact line with optional terminal LF is accepted. No
        # markdown stripping, code inference, arbitrary execution or rewrite.
        if data==AFTER[:-1]: data+=b"\n"
        if data!=AFTER:raise ValueError("unknown candidate refused")
        usage=response["usage"]
        if any(type(usage[k]) is not int or usage[k]<0 for k in ("prompt_tokens","completion_tokens","total_tokens")):
            raise ValueError("invalid usage evidence")
        if usage["total_tokens"]!=usage["prompt_tokens"]+usage["completion_tokens"] or usage["completion_tokens"]<=0:
            raise ValueError("inconsistent usage evidence")
        return data,{"input_tree":artifact_tree(BEFORE),"candidate_tree":artifact_tree(data),
            "route":ROUTE,"model":MODEL,"request_sha256":REQUEST_SHA,
            "response_sha256":hash_bytes(raw),"response_id":response["id"],
            "total_cost_usd":0,"free_only":True,"turn_proof":"http-200-terminal-stop"}
    except (KeyError,TypeError,UnicodeError) as exc:
        raise ValueError("malformed inference response") from exc

