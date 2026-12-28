#!/usr/bin/env python3
"""Turn the logs of scripts/rack.sh into results/rack.json.

usage: rack_report.py <folder with the logs> <results file>
"""

import json
import re
import statistics
import sys
from datetime import datetime
from pathlib import Path

rack, out = Path(sys.argv[1]), Path(sys.argv[2])
IP = {"192.168.50.11": 1, "192.168.50.12": 2, "192.168.50.13": 3}
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def lines(name):
    return (rack / "logs" / name).read_text(errors="replace").splitlines()


# (time, node, stage), from three logs with their own formats.
events = []
for line in lines("dnsmasq.log"):
    stamp, _, text = line.partition(" ")
    if match := re.search(r"DHCPACK\(\S+\) (\S+)", text):
        events.append((float(stamp), IP.get(match[1]), "dhcp"))
    elif match := re.search(r"sent \S+/(\S+\.efi) to (\S+)", text):
        if "shim" not in match[1]:
            events.append((float(stamp), IP.get(match[2]), "ipxe_loaded"))
for line in lines("http.log"):
    stamp, ip, status, uri = line.split(" ", 3)
    stage = (
        "ipxe_script" if uri.startswith("/ipxe/")
        else "kernel_and_initrd" if uri.startswith("/images/")
        else "cloud_init" if uri.endswith("/user-data")
        else "token" if uri.startswith("/tokens/")
        else None
    )
    if stage and status == "200":
        events.append((float(stamp), IP.get(ip), stage))
for line in lines("fleetd.log"):
    line = ANSI.sub("", line)
    match = re.search(r"node_id=rack-a-node-(\d)", line)
    if match and ("node enrolled" in line or "node quarantined" in line):
        stamp = datetime.fromisoformat(line.split()[0].replace("Z", "+00:00")).timestamp()
        events.append((stamp, int(match[1]), "enrolled" if "enrolled" in line else "quarantined"))
events.sort(key=lambda e: e[0])

audit = [json.loads(line) for line in (rack / "audit.jsonl").read_text().splitlines()]
starts = [line.split() for line in lines("boots.log")]
boots = []
for i, (stamp, label, name) in enumerate(starts):
    node, start = int(name[-1]), float(stamp)
    end = min([float(s[0]) for s in starts[i + 1:] if s[2] == name], default=float("inf"))
    stages = {}
    for when, who, stage in events:
        if who == node and start <= when < end:
            # The kernel and initrd are two files: count the last one.
            if stage == "kernel_and_initrd" or stage not in stages:
                stages[stage] = round(when - start, 1)
    outcome = next((s for s in ("enrolled", "quarantined") if s in stages), "no answer")
    boot = {"test": label, "node": name, "outcome": outcome, "seconds_after_start": stages}
    if outcome == "quarantined":
        record = min(
            (r for r in audit if r["action"] == "policy_failure" and r["subject"] == name),
            key=lambda r: abs(r["ts"] - start - stages["quarantined"]),
        )
        boot["reasons"] = [reason.strip() for reason in record["detail"].split(";")]
    boots.append(boot)


def times(label):
    values = [b["seconds_after_start"]["enrolled"] for b in boots if b["test"] == label and b["outcome"] == "enrolled"]
    return {"boots": len(values), "median": statistics.median(values), "min": min(values), "max": max(values)}


def simulator(folder):
    nodes = json.loads((rack / folder / "e2e.json").read_text())["per_node"]
    return {"nodes": len(nodes), "median_seconds": statistics.median(n["total_millis"] for n in nodes) / 1000}


evidence = json.loads((rack / "logs/evidence-node-1.json").read_text())
report = {
    "power_on_to_enrolled_seconds": {"one_node": times("alone"), "three_nodes_at_once": times("together")},
    "simulator_same_machine": [simulator("sim-1"), simulator("sim-3")],
    "measured": {
        "firmware": evidence["firmware"],
        "pcrs": evidence["quote"]["pcr_values"],
        "event_log_entries": len(evidence["event_log"]),
        "dbx_entries": len(evidence["secure_boot"]["dbx"]),
    },
    "audit_verify": (rack / "logs/audit-verify.txt").read_text().strip().splitlines(),
    "audit_records": len(audit),
    "boots": boots,
}
out.write_text(json.dumps(report, indent=2) + "\n")
for b in boots:
    print(f"{b['test']:<16} {b['node']} {b['outcome']:<12} {b['seconds_after_start']} {b.get('reasons', '')}")
print(json.dumps({k: v for k, v in report.items() if k != "boots"}, indent=1))
