#!/usr/bin/env python3
"""Point flake.nix's policy sources at what the newest released Fedora ships.

The newest Fedora release in Bodhi's state "current" (not rawhide, not a
branched release before its release day). For each policy source, the build of
its Fedora package that is in the release's stable updates (Koji tag
f<N>-updates, which inherits the release's own tag): what a Fedora user of
that release has installed after an update, past Fedora's testing and gating.

Rewrites the url lines of flake.nix (and the comment naming the selinux-policy
build) and prints one line per changed input: "<input> <old> -> <new>".
The caller runs `nix flake update` for those inputs.

usage: fedora-stable.py [--dry-run] FLAKE_NIX
"""

import json
import re
import sys
import urllib.request
import xmlrpc.client

BODHI = "https://bodhi.fedoraproject.org"
KOJI = "https://koji.fedoraproject.org/kojihub"
DISTGIT = "https://src.fedoraproject.org/rpms"

# flake input -> (Fedora package, how its url is made from the build)
# version: the build's version (after "^really" when Fedora went back to an
# older release); upstream: the selinux-policy commit Fedora's spec builds;
# distgit: the commit of Fedora's package the build was made from.
SOURCES = {
    "fedora-selinux-policy": ("selinux-policy", "github:fedora-selinux/selinux-policy/{upstream}"),
    "container-selinux": ("container-selinux", "github:containers/container-selinux/v{version}"),
    "mysql-selinux": ("mysql-selinux", "github:devexp-db/mysql-selinux/{version}"),
    "flatpak": ("flatpak", "github:flatpak/flatpak/{version}"),
    "cockpit": ("cockpit", "github:cockpit-project/cockpit/{version}"),
    "fedora-fail2ban": (
        "fail2ban",
        "git+https://src.fedoraproject.org/rpms/fail2ban?ref={branch}&rev={distgit}&allRefs=1&shallow=0",
    ),
    "fedora-frr": (
        "frr",
        "git+https://src.fedoraproject.org/rpms/frr?ref={branch}&rev={distgit}&allRefs=1&shallow=0",
    ),
    "fedora-grafana": (
        "grafana",
        "git+https://src.fedoraproject.org/rpms/grafana?ref={branch}&rev={distgit}&allRefs=1&shallow=0",
    ),
}


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "nixos-selinux-policy-update"})
    with urllib.request.urlopen(req, timeout=60) as response:
        return response.read().decode()


def newest_release():
    releases = json.loads(get(f"{BODHI}/releases/?exclude_archived=true&rows_per_page=100"))[
        "releases"
    ]
    current = [
        r
        for r in releases
        if r["id_prefix"] == "FEDORA" and r["state"] == "current" and r["version"].isdigit()
    ]
    if not current:
        sys.exit("no current Fedora release in Bodhi")
    return max(current, key=lambda r: int(r["version"]))


def stable_build(koji, tag, package):
    # keyword arguments, as Koji takes them over XML-RPC
    builds = koji.getLatestBuilds(tag, {"package": package, "__starstar": True})
    if len(builds) != 1:
        sys.exit(f"{package}: {len(builds)} builds in {tag}")
    build = koji.getBuild(builds[0]["nvr"])
    match = re.fullmatch(
        r"git\+https://src\.fedoraproject\.org/rpms/[^#]+#([0-9a-f]{40})", build["source"] or ""
    )
    if not match:
        sys.exit(f"{build['nvr']}: no dist-git commit in its source {build['source']!r}")
    return build, match.group(1)


def main():
    args = sys.argv[1:]
    dry_run = "--dry-run" in args
    args = [a for a in args if a != "--dry-run"]
    if len(args) != 1:
        sys.exit(__doc__)
    path = args[0]
    with open(path) as f:
        text = f.read()

    pinned = set(re.findall(r"(?m)^    (\S+) = \{\n(?:      .*\n)*?      flake = false;", text))
    if missing := pinned - set(SOURCES) - {"usbguard-selinux"}:
        sys.exit(f"never updated, add to SOURCES: {', '.join(sorted(missing))}")

    release = newest_release()
    branch = release["branch"]  # f45
    tag = f"{branch}-updates"
    koji = xmlrpc.client.ServerProxy(KOJI, allow_none=True)
    print(f"Fedora {release['version']}: stable builds of {tag}", file=sys.stderr)

    changes = []
    for name, (package, template) in SOURCES.items():
        build, distgit = stable_build(koji, tag, package)
        version = build["version"].split("^really", 1)[-1]
        upstream = None
        if "{upstream}" in template:
            spec = get(f"{DISTGIT}/{package}/raw/{distgit}/f/{package}.spec")
            match = re.search(r"^%global\s+commit\s+([0-9a-f]{40})\s*$", spec, re.M)
            if not match:
                sys.exit(f"{build['nvr']}: no %global commit in its spec")
            upstream = match.group(1)
        url = template.format(version=version, upstream=upstream, distgit=distgit, branch=branch)
        block = re.compile(
            r"(^    " + re.escape(name) + r" = \{\n(?:      #[^\n]*\n)*)      url = \"([^\"]*)\";",
            re.M,
        )
        found = block.search(text)
        if not found:
            sys.exit(f"{name}: no url in {path}")
        old = found.group(2)
        print(f"{name}: {build['nvr']} -> {url}", file=sys.stderr)
        # the build, named in a comment above the url (rewritten every time)
        named = re.compile(r"(?m)^      # (\S+), in f\d+-updates\n")
        old_build = named.search(found.group(1))
        comment = f"      # {build['nvr']}, in {tag}\n"
        new_block = f'{named.sub("", found.group(1))}{comment}      url = "{url}";'
        if found.group(0) != new_block:
            text = text[: found.start()] + new_block + text[found.end() :]
        if old != url:
            before = old_build.group(1) if old_build else short(old)
            changes.append(f"{name} {before} -> {build['nvr']}")

    if not dry_run:
        with open(path, "w") as f:
            f.write(text)
    for change in changes:
        print(change)


def short(url):
    """The part of a url that changes: the tag or commit (and branch)."""
    if url.startswith("github:"):
        ref = url.rsplit("/", 1)[1]
        return ref[:12] if re.fullmatch(r"[0-9a-f]{40}", ref) else ref
    params = dict(p.split("=", 1) for p in url.split("?", 1)[1].split("&"))
    return params.get("ref", "") + ("@" + params["rev"][:12] if "rev" in params else "")


if __name__ == "__main__":
    main()
