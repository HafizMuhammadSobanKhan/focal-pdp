#!/usr/bin/env python3
import json
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

APP = FastAPI(title="T2.4 Device Agent", version="0.1.0")
STATE_PATH = Path(__file__).parent / "agent_state.json"


def run_cmd(cmd: List[str]) -> str:
    p = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\n{p.stderr.strip()}")
    return p.stdout.strip()


def load_state() -> Dict:
    if STATE_PATH.exists():
        return json.loads(STATE_PATH.read_text(encoding="utf-8"))
    return {
        "programs": {},
        "attachments": [],
        "chains": {},
        "requests_seen": {},
    }


def save_state(state: Dict) -> None:
    STATE_PATH.write_text(json.dumps(state, indent=2), encoding="utf-8")


class ProgramSpec(BaseModel):
    name: str
    objPath: str
    section: str


class ProgramLoadRequest(BaseModel):
    requestId: str
    programs: List[ProgramSpec]


class AttachmentSpec(BaseModel):
    name: str
    interface: str
    hook: str = Field(pattern="^(xdp|tc_ingress)$")
    section: str


class AttachRequest(BaseModel):
    requestId: str
    attachments: List[AttachmentSpec]


class MapEntry(BaseModel):
    keyHex: str
    valueHex: str


class MapUpdateRequest(BaseModel):
    requestId: str
    entries: List[MapEntry]


class ChainRequest(BaseModel):
    requestId: str
    chainId: str
    rollbackTo: Optional[str] = None


@APP.get("/v1/capabilities")
def get_capabilities() -> Dict:
    kernel = run_cmd(["uname", "-r"])
    links = run_cmd(["ip", "-br", "link"])
    return {
        "nodeId": "edge-node-001",
        "kernel": kernel,
        "xdp": True,
        "tc": True,
        "btf": Path("/sys/kernel/btf/vmlinux").exists(),
        "interfaces": links,
    }


@APP.post("/v1/programs")
def post_programs(req: ProgramLoadRequest) -> Dict:
    state = load_state()
    if req.requestId in state["requests_seen"]:
        return {"status": "idempotent_replay", "requestId": req.requestId}

    for p in req.programs:
        if not Path(p.objPath).exists():
            raise HTTPException(status_code=400, detail=f"Object not found: {p.objPath}")
        state["programs"][p.name] = {
            "objPath": p.objPath,
            "section": p.section,
            "loadedAt": time.time(),
        }

    state["requests_seen"][req.requestId] = {"type": "programs", "ts": time.time()}
    save_state(state)
    return {"status": "ok", "programCount": len(req.programs)}


@APP.post("/v1/attachments")
def post_attachments(req: AttachRequest) -> Dict:
    state = load_state()
    if req.requestId in state["requests_seen"]:
        return {"status": "idempotent_replay", "requestId": req.requestId}

    applied = []
    try:
        for a in req.attachments:
            if a.hook == "xdp":
                run_cmd(["ip", "link", "set", "dev", a.interface, "xdp", "off"])
                run_cmd(["ip", "link", "set", "dev", a.interface, "xdp", "obj", state["programs"][a.name]["objPath"], "sec", a.section])
            elif a.hook == "tc_ingress":
                run_cmd(["tc", "qdisc", "add", "dev", a.interface, "clsact"])
                run_cmd(["tc", "filter", "add", "dev", a.interface, "ingress", "bpf", "da", "obj", state["programs"][a.name]["objPath"], "sec", a.section])
            applied.append(a.model_dump())

        state["attachments"].extend(applied)
        state["requests_seen"][req.requestId] = {"type": "attachments", "ts": time.time()}
        save_state(state)
        return {"status": "ok", "applied": len(applied)}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"attach_failed: {exc}")


@APP.put("/v1/maps/{map_name}/entries")
def put_map_entries(map_name: str, req: MapUpdateRequest) -> Dict:
    state = load_state()
    if req.requestId in state["requests_seen"]:
        return {"status": "idempotent_replay", "requestId": req.requestId}

    map_id = None
    maps = run_cmd(["bpftool", "map", "show"]).splitlines()
    for line in maps:
        if f"name {map_name} " in line:
            map_id = line.split(":")[0]
            break

    if not map_id:
        raise HTTPException(status_code=404, detail=f"map_not_found: {map_name}")

    for entry in req.entries:
        key_parts = entry.keyHex.split()
        value_parts = entry.valueHex.split()
        run_cmd(["bpftool", "map", "update", "id", map_id, "key", "hex", *key_parts, "value", "hex", *value_parts])

    state["requests_seen"][req.requestId] = {"type": "map_update", "ts": time.time()}
    save_state(state)
    return {"status": "ok", "updated": len(req.entries)}


@APP.post("/v1/chains")
def post_chains(req: ChainRequest) -> Dict:
    state = load_state()
    if req.requestId in state["requests_seen"]:
        return {"status": "idempotent_replay", "requestId": req.requestId}

    # Minimal transactional marker for PoC.
    previous = state["chains"].get("active")
    state["chains"]["active"] = req.chainId
    state["chains"]["previous"] = previous
    state["requests_seen"][req.requestId] = {"type": "chain_activate", "ts": time.time()}
    save_state(state)

    return {
        "status": "ok",
        "active": req.chainId,
        "rollbackTo": req.rollbackTo or previous,
    }


@APP.get("/v1/metrics")
def get_metrics() -> Dict:
    state = load_state()
    progs = run_cmd(["bpftool", "prog", "show"])
    maps = run_cmd(["bpftool", "map", "show"])
    return {
        "activeChain": state["chains"].get("active"),
        "programSummary": progs,
        "mapSummary": maps,
        "timestamp": int(time.time()),
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("device_agent:APP", host="0.0.0.0", port=18080, reload=False)
