"""ClientProbeAudit — what wireless clients give away, by listening only.

Laptops and phones look for the networks they remember by sending probe requests with the network name in clear text.
ClientProbeAudit collects them from a monitor-mode capture (or a pcap) and reports, per client: the networks it
remembers (home networks, hotels, previous employers), whether it looks for open networks — which a karma / evil-twin
access point answers and the client then joins by itself —, whether it reveals the name of a hidden corporate network,
whether it uses its real (globally unique, trackable) MAC address, and whether it is connected to an open network
right now. Corporate SSIDs given with --ssid mark the corporate devices. Nothing is transmitted."""
from __future__ import annotations

import asyncio
import re

from . import __version__
from . import _core as core
from . import _wifi as wifi
from . import _wificap as cap

COLUMNS = [("mac", "CLIENT"), ("random", "RANDOM MAC"), ("probes", "PROBED NETWORKS"), ("connected", "CONNECTED TO"),
           ("signal", "DBM"), ("risk", "RISK")]

# public / commonly open hotspot names — a client remembering one joins any access point that uses the name
OPEN_HOTSPOTS = re.compile(r"(starbucks|mcdonald|free[ _-]?wi-?fi|wi-?fi[ _-]?free|guest|misafir|airport|havaliman|attwifi|"
                           r"xfinitywifi|optimumwifi|bt[ _-]?wi-?fi|openzone|telekom_fon|hotel|otel|cafe|kafe|lounge|wifionice|"
                           r"\bfree\b|\bpublic\b|\bopen\b)", re.I)


def analyse(frames, bss: dict, corp: list, show: bool, min_frames: int) -> tuple[list, list]:
    clients = wifi.client_table(frames, bss)
    open_names = {b["ssid"] for b in bss.values() if b["ssid"] and b["security"]["open"] and not b["ie"].get("owe_transition")}
    protected = {b["ssid"] for b in bss.values() if b["ssid"] and not b["security"]["open"]}
    hidden = {b["ssid"]: b for b in bss.values() if b["hidden"] and b["ssid"] and not b["by_design_hidden"]}
    by_bssid = {b["bssid"]: b for b in bss.values()}
    corp_set = {c.lower() for c in corp}
    rows, out = [], []
    for c in sorted(clients.values(), key=lambda c: (-len(c["probes"]), c["mac"])):
        if c["frames"] < min_frames and not c["associated"]:
            continue
        connected = [by_bssid[x] for x in c["associated"] if x in by_bssid]
        corporate = any(p.lower() in corp_set for p in c["probes"]) or any((b["ssid"] or "").lower() in corp_set for b in connected)
        shown = [cap.mask(p, show) if p.lower() not in corp_set else p for p in c["probes"]]
        risk = "low"
        host = c["mac"]
        ev = {"client": c["mac"], "random_mac": c["random"], "probes": shown, "connected": [b["ssid"] or b["bssid"] for b in connected],
              "corporate": corporate}

        def add(check, title, sev, detail, fix, extra=None):
            nonlocal risk
            out.append(core.Finding(host, None, check, title, sev, detail, dict(ev, **(extra or {})), fix))
            if core.sev_at_least(sev, risk):
                risk = sev

        opens = [p for p in c["probes"] if p in open_names or (OPEN_HOTSPOTS.search(p) and p not in protected)]
        if opens:
            add("client-probes-open-network", "%s%s looks for open network(s): %s" % ("Corporate device " if corporate else "", c["mac"],
                                                                                      ", ".join(cap.mask(p, show) for p in opens[:5])),
                "high" if corporate else "medium",
                "The client remembers network(s) without encryption and asks for them by name. Any attacker in range answers "
                "with an access point of that name (karma / evil twin) and the client joins automatically — no user "
                "interaction — exposing its traffic and the services it reaches%s." % (
                    "; a corporate device then leaks domain traffic, NTLM / Kerberos attempts and VPN pre-connect traffic" if corporate else ""),
                "Remove open networks from the saved profiles (MDM / GPO: disable auto-connect to open networks); use an "
                "always-on VPN on laptops.", {"open_probes": [cap.mask(p, show) for p in opens]})
        leaks = [p for p in c["probes"] if p in hidden]
        if leaks:
            add("client-reveals-hidden-ssid", "%s reveals hidden network '%s'" % (c["mac"], "', '".join(leaks)), "medium",
                "The access point hides its name, but the client asks for it by name in every probe — here and anywhere else "
                "it goes — so the name is public and an impostor can attract the client away from the building.",
                "Broadcast the SSID instead of hiding it, and clear 'connect even if not broadcasting' from client profiles.",
                {"hidden_bssids": [hidden[p]["bssid"] for p in leaks]})
        if len(c["probes"]) >= 3:
            add("client-pnl-disclosure", "%s discloses %d remembered networks" % (c["mac"], len(c["probes"])), "low",
                "Directed probes reveal the client's preferred network list: home network names, hotels, airports and former "
                "employers — material for profiling the owner and for targeted evil-twin lures.",
                "Remove stale network profiles; modern OSes only send directed probes for hidden networks.")
        if not c["random"] and (c["probes"] or c["wildcard"]):
            add("client-static-mac", "%s probes with its real MAC address" % c["mac"], "low" if corporate else "info",
                "The client scans with its globally unique hardware address, so it can be tracked across locations and tied "
                "to its owner.", "Enable MAC address randomisation for scanning (and per-network private addresses).")
        for b in connected:
            if b["security"]["open"] and not b["ie"].get("owe_transition"):
                add("client-on-open-network", "%s is connected to open network '%s'" % (c["mac"], b["ssid"]), "high" if corporate else "medium",
                    "The client exchanges unencrypted frames over the air on '%s' (%s): anyone nearby reads its traffic and can "
                    "inject into it." % (b["ssid"], b["bssid"]), "Move the device to an encrypted network or an always-on VPN.",
                    {"bssid": b["bssid"]})
            elif b["security"]["wep"]:
                add("client-on-wep-network", "%s is connected to WEP network '%s'" % (c["mac"], b["ssid"]), "high",
                    "WEP traffic is decrypted after the key is recovered, which takes minutes.", "Replace WEP.", {"bssid": b["bssid"]})
        rows.append({"mac": c["mac"], "random": "yes" if c["random"] else "no", "probes": ", ".join(shown) or
                     ("(broadcast only)" if c["wildcard"] else ""), "probe_list": shown, "wildcard_probes": c["wildcard"],
                     "connected": ", ".join("%s (%s)" % (b["ssid"] or "<hidden>", b["bssid"]) for b in connected),
                     "signal": c["signal"], "corporate": corporate, "risk": risk})
    return out, rows


async def run(args) -> int:
    report = core.Report("clientprobeaudit", __version__, targets=1)
    try:
        frames, where = await asyncio.to_thread(cap.gather, args, "clientprobeaudit", core)
    except cap.CaptureError as e:
        raise core.TargetError(str(e))
    except (OSError, ValueError) as e:
        raise core.TargetError("cannot read %s: %s" % (args.pcap, e))
    bss = wifi.bss_table(frames)
    report.findings, report.results = analyse(frames, bss, args.ssid, args.show_secrets, args.min_frames)
    core.info("clientprobeaudit: %d client(s), %d of them disclosing remembered networks" % (
        len(report.results), sum(1 for r in report.results if r["probe_list"])), args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("clientprobeaudit", "List the wireless clients in range and what their probe requests give away: remembered "
                         "networks, open networks a karma / evil-twin access point would answer, hidden corporate SSIDs, real "
                         "MAC addresses, connections to open or WEP networks. Listens only.", __version__,
                         epilog="examples:\n  sudo clientprobeaudit --monitor wlan0 --duration 300 --ssid CORP-WIFI\n"
                                "  clientprobeaudit --pcap lobby.pcap --show-secrets -o clients.json")
    cap.add_capture_args(p, duration=180)
    g = p.add_argument_group("clients")
    g.add_argument("--min-frames", type=int, default=1, metavar="N", help="ignore clients seen in fewer probe requests (default 1)")
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
