import json
import os

import pytest

from clientprobeaudit import _wifi as wifi
from clientprobeaudit import _wificap as cap
from clientprobeaudit import cli

DATA = os.path.join(os.path.dirname(__file__), "data")
LAB = os.path.join(DATA, "wifi_lab.pcap")


def frames(name="wifi_lab.pcap"):
    return [f for f in (cap.decode(*p) for p in cap.read_file(os.path.join(DATA, name))) if f]


def run(tmp_path, *argv):
    out = tmp_path / "r.json"
    assert cli.main(["--pcap", LAB, "-q", "-o", str(out), "--format", "json"] + list(argv)) == 0
    return json.loads(out.read_text(encoding="utf-8"))


def checks(report):
    return sorted({f["check"] for f in report["findings"]})


def test_lab_clients(tmp_path):
    r = run(tmp_path)
    assert checks(r) == ["client-pnl-disclosure", "client-probes-open-network", "client-reveals-hidden-ssid"]
    prober = next(x for x in r["results"] if x["probe_list"])
    assert prober["probes"] == "HI******PS, Ho********21, St**********Fi" and "CORP-WIFI" in prober["connected"]


def test_corporate_device_raises_severity(tmp_path):
    r = run(tmp_path, "--ssid", "CORP-WIFI", "--show-secrets")
    f = next(f for f in r["findings"] if f["check"] == "client-probes-open-network")
    assert f["severity"] == "high" and f["evidence"]["corporate"] and f["evidence"]["open_probes"] == ["Starbucks WiFi"]


def test_static_mac_and_open_connection():
    from clientprobeaudit import _dot11 as d11
    sta, ap = "00:1b:63:00:00:01", "00:11:22:33:44:55"
    import struct
    beacon = d11.Frame(0, 8, 0, "ff:ff:ff:ff:ff:ff", ap, ap, struct.pack("<QHH", 0, 100, 0x0001) + b"\x00\x05GUEST")
    probe = d11.Frame(0, 4, 0, "ff:ff:ff:ff:ff:ff", sta, "ff:ff:ff:ff:ff:ff", b"\x00\x04Home")
    data = d11.Frame(2, 0, 0x01, ap, sta, ap, b"")
    fr = [beacon, probe, data]
    found, rows = cli.analyse(fr, wifi.bss_table(fr), [], False, 1)
    assert sorted(f.check for f in found) == ["client-on-open-network", "client-static-mac"]
    assert rows[0]["random"] == "no"
