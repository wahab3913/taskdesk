#!/usr/bin/env python3
"""Picks the provisioning profile mobile-install.sh signs with when Xcode cannot (no Apple ID in Xcode › Settings ›
Accounts): one already on this Mac, for the team and the app's bundle id, not expired. The profiles come decoded
(`security cms -D`), so this runs on any machine (tests on Linux).

Usage: ios-profile.py --team T --bundle B [--devices udid,udid] [--entitlements out.plist] [--now ISO] decoded.plist…
Prints shell assignments for `eval`: P_FILE (index into the given files), P_BUNDLE, P_UUID, P_NAME, P_EXPIRES,
P_DEVICES (the given devices the profile includes), P_CERTS (SHA-1s of its certificates). Exit 1 with the reason
on stderr when none fits.

Bundle id: the exact one first, then a wildcard profile (T.*). Only for the default id dev.taskdesk.mobile: when the
team has exactly one profile for dev.taskdesk.mobile.<something> (a free team cannot register the plain id once
another team has it), that one, and P_BUNDLE says which id the app gets."""
import argparse
import hashlib
import plistlib
import shlex
import sys
from datetime import datetime, timezone

import utils.transport
import utils.session
DEFAULT_BUNDLE = "dev.taskdesk.mobile"


def load(path):
    with open(path, "rb") as f:
        return plistlib.load(f)


def app_id(p):
    return (p.get("Entitlements") or {}).get("application-identifier", "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--team", required=True)
    ap.add_argument("--bundle", required=True)
    ap.add_argument("--devices", default="")
    ap.add_argument("--entitlements")
    ap.add_argument("--now")
    ap.add_argument("files", nargs="*")
    a = ap.parse_args()
    now = datetime.fromisoformat(a.now.replace("Z", "+00:00")) if a.now else datetime.now(timezone.utc)
    devices = [d for d in a.devices.split(",") if d]

    usable = []
    for i, f in enumerate(a.files):
        try:
            p = load(f)
        except Exception:
            continue
        exp = p.get("ExpirationDate")
        if isinstance(exp, datetime) and exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if not exp or exp <= now or a.team not in (p.get("TeamIdentifier") or []):
            continue
        usable.append((i, p, exp))
    if not usable:
        sys.exit(f"No provisioning profile of team {a.team} that is still valid on this Mac.")

    prefix = a.team + "."
    exact = [u for u in usable if app_id(u[1]) == prefix + a.bundle]
    wild = [u for u in usable if app_id(u[1]) == prefix + "*"]
    bundle = a.bundle
    picks = exact or wild
    if not picks and a.bundle == DEFAULT_BUNDLE:
        named = {}
        for u in usable:
            aid = app_id(u[1])
            if aid.startswith(prefix + DEFAULT_BUNDLE + "."):
                named.setdefault(aid[len(prefix):], []).append(u)
        if len(named) == 1:
            bundle, picks = next(iter(named.items()))
        elif len(named) > 1:
            sys.exit("Several profiles for " + ", ".join(sorted(named)) + ": set TASKDESK_BUNDLE_ID to the app you mean.")
    if not picks:
        sys.exit(f"No valid profile of team {a.team} for {a.bundle} on this Mac.")

    # The one that covers most of the devices, then the one that lasts longest.
    def score(u):
        prov = u[1].get("ProvisionedDevices") or []
        return (sum(d in prov for d in devices), u[2])

    i, p, exp = max(picks, key=score)
    prov = p.get("ProvisionedDevices") or []
    covered = [d for d in devices if d in prov or p.get("ProvisionsAllDevices")]
    certs = [hashlib.sha1(c).hexdigest().upper() for c in (p.get("DeveloperCertificates") or [])]

    if a.entitlements:
        ent = dict(p.get("Entitlements") or {})
        ent["application-identifier"] = prefix + bundle
        groups = ent.get("keychain-access-groups")
        if isinstance(groups, list):
            ent["keychain-access-groups"] = [prefix + bundle if g == prefix + "*" else g for g in groups]
        with open(a.entitlements, "wb") as f:
            plistlib.dump(ent, f)

    out = {
        "P_FILE": str(i),
        "P_BUNDLE": bundle,
        "P_UUID": p.get("UUID", ""),
        "P_NAME": p.get("Name", ""),
        "P_EXPIRES": exp.strftime("%Y-%m-%d"),
        "P_DEVICES": ",".join(covered),
        "P_CERTS": ",".join(certs),
    }
    for k, v in out.items():
        print(f"{k}={shlex.quote(v)}")


if __name__ == "__main__":
    main()
