#!/usr/bin/env python3
"""從 MITRE ATT&CK（官方 STIX 資料，GitHub mitre/cti）建立威脅組織資料 data/actors.json。"""
import json, re, sys, urllib.request
from collections import defaultdict
from pathlib import Path

URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
OUT = Path(__file__).resolve().parent.parent / "data" / "actors.json"


def clean(s):
    s = re.sub(r"\(Citation:[^)]*\)", "", s or "")
    s = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", s)
    return re.sub(r"\s+", " ", s).strip()


def main(path=None):
    raw = open(path, "rb").read() if path else urllib.request.urlopen(
        urllib.request.Request(URL, headers={"User-Agent": "cyberintel-site-updater"}), timeout=120).read()
    objs = json.loads(raw)["objects"]
    live = lambda o: not o.get("revoked") and not o.get("x_mitre_deprecated")
    by_id = {o["id"]: o for o in objs}
    ext = lambda o: next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), {})
    uses = defaultdict(list)
    for o in objs:
        if o["type"] == "relationship" and o.get("relationship_type") == "uses" and live(o):
            uses[o["source_ref"]].append(o["target_ref"])
    out = []
    for g in objs:
        if g["type"] != "intrusion-set" or not live(g):
            continue
        tech, soft = [], []
        for t in uses[g["id"]]:
            x = by_id.get(t)
            if not x or not live(x):
                continue
            if x["type"] == "attack-pattern":
                tech.append({"id": ext(x).get("external_id", ""), "name": x["name"],
                             "tactics": [p["phase_name"] for p in x.get("kill_chain_phases", [])]})
            elif x["type"] in ("malware", "tool"):
                soft.append(x["name"])
        e = ext(g)
        out.append({"id": e.get("external_id", ""), "name": g["name"], "aliases": [a for a in g.get("aliases", []) if a != g["name"]],
                    "desc": clean(g.get("description", ""))[:1600], "url": e.get("url", ""),
                    "created": g.get("created", "")[:10], "modified": g.get("modified", "")[:10],
                    "techniques": sorted(tech, key=lambda t: t["id"]), "software": sorted(set(soft))})
    out.sort(key=lambda a: a["modified"], reverse=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")), "utf-8")
    print(f"actors: {len(out)}", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
