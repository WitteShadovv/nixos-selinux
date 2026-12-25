"""pkgs/selinux-policy/bind-subs.py: which path the files of a bind mount are
labelled as, with a few lines of Fedora's policy:
python3 -I tests/bind-subs.py pkgs/selinux-policy/bind-subs.py   (just test-applier)"""

import importlib.util
import random
import re
import resource
import sys

sys.dont_write_bytecode = True
# a search that does not end shall fail, not fill the memory or run on
resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
spec = importlib.util.spec_from_file_location("bind_subs", sys.argv[1])
bind_subs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bind_subs)

# What Fedora's file contexts say (the last match wins; -d and -- as there)
SPECS = r"""
/.*	default_t
/[^/]+	--	etc_runtime_t
/(export|opt)(/.*)?	usr_t
/opt/google(/.*)?	bin_t
/(srv|var)(/.*)?	var_t
/srv/([^/]*/)?www(/.*)?	httpd_sys_content_t
/mnt(/[^/]*)?	-d	mnt_t
/mnt/[^/]*/.*	<<none>>
/tmp	-d	tmp_t
/tmp/.*	<<none>>
/etc(/.*)?	etc_t
/etc/shadow	--	shadow_t
/etc/ssh/ssh_host.*_key	--	sshd_key_t
/etc/NetworkManager(/.*)?	NetworkManager_etc_t
/var/log(/.*)?	var_log_t
/var/log/audit(/.*)?	auditd_log_t
/var/cache(/.*)?	var_t
/var/cache/cups(/.*)?	cupsd_rw_etc_t
/var/lib(/.*)?	var_lib_t
/var/lib/private/systemd(/.*)?	init_var_lib_t
/var/lib/samba(/.*)?	samba_var_t
/var/lib/postgres(ql)?(/.*)?	postgresql_db_t
/var/lib/containers(/.*)?	container_var_lib_t
/var/named/chroot/etc(/.*)?	etc_t
/var/www(/.*)?	httpd_sys_content_t
/var/www/html/wp-content(/.*)?	httpd_sys_rw_content_t
/var/ftp(/.*)?	public_content_t
/home	-d	home_root_t
/home/[^/]+	-d	user_home_dir_t
/home/[^/]+/.+	user_home_t
/home/[^/]+/\.ssh(/.*)?	ssh_home_t
/root(/.*)?	admin_home_t
""".strip().splitlines()


class Policy(bind_subs.Policy):
    def __init__(self, more=()):
        self.specs = [*SPECS, *more]
        self.found = {}

    def look_up(self, paths):
        for path in paths:
            if path in self.found:
                continue
            types = []
            for mode in ("-d", "--"):
                fields = [line.split("\t") for line in self.specs]
                last = [f for f in fields if re.fullmatch(f[0], path) and f[1:-1] in ([], [mode])]
                types.append(None if last[-1][-1] == "<<none>>" else last[-1][-1])
            self.found[path] = tuple(types)


HOMES = ["/home/alice", "/home/carol"]


def check(what, binds, want, declared=None, not_at=(), more=(), homes=HOMES):
    binds = [(*b, False)[:3] for b in binds]
    got = bind_subs.bind_aliases(binds, declared or {}, Policy(more), homes)
    assert got == (want, list(not_at)), f"{what}:\n  got  {got}\n  want {(want, list(not_at))}"
    print("ok  ", what)


# a persisted directory gets the labels of the place it is used at
for path in ("/home", "/home/carol", "/var/lib/later", "/var/log", "/etc/NetworkManager", "/srv"):
    for prefix in ("/persist", "/mnt/disk", "/srv/state", "/home/persist"):
        check(f"persisted: {prefix}{path}", [(prefix + path, path)], {prefix + path: path})
for source, target in (
    ("/data/web", "/var/www"),
    ("/data/a", "/data/b"),
    ("/data", "/var/lib/app/data"),
    ("/mnt/disk/media", "/srv/media"),
    ("/persist/shadow-file", "/etc/shadow"),
    # a big /home partition that holds other things too
    ("/home/disk/pg", "/var/lib/postgresql"),
    ("/home/disk/log", "/var/log"),
    ("/home/disk/shadow-file", "/etc/shadow"),
    ("/home/alice/site", "/var/www/alice"),
):
    check(f"used elsewhere: {source} at {target}", [(source, target)], {source: target})

# a standard directory shown a second time keeps its labels, there too
for source, target in (
    ("/home", "/export/home"),
    ("/home", "/srv/nfs"),
    ("/home", "/var/ftp/homes"),
    ("/home/alice", "/srv/alice"),
    ("/home/alice", "/alice"),
    ("/home/alice", "/var/www/alice"),
    ("/home/alice", "/var/lib/containers/c/home/alice"),
    ("/home/alice/.ssh", "/var/lib/backup"),
    ("/home/alice/Documents", "/var/lib/sync"),
    ("/var/lib/postgresql", "/srv/backup-view/pg"),
    ("/var/log", "/srv/logs"),
    ("/var", "/data/var"),
    ("/etc", "/var/lib/chroot/etc"),
    ("/etc", "/var/named/chroot/etc"),
    ("/srv", "/export/srv"),
    ("/opt", "/export/opt"),
):
    check(f"shown elsewhere: {source} at {target}", [(source, target)], {target: source})

# homes keep their labels at a standard directory too
for source, target in (
    ("/home", "/var/ftp"),
    ("/home", "/var/www/html"),
    ("/home", "/var/lib/samba"),
    ("/home/alice", "/var/www"),
    ("/home/alice", "/srv/www"),
    ("/root", "/var/ftp"),
):
    check(f"homes: {source} at {target}", [(source, target)], {target: source})
# ... also if another user's home is there, which the mount hides
for source, target, home in (
    ("/home", "/var/www", "/var/www/x"),
    ("/home/alice", "/srv", "/srv/git"),
    ("/home/alice", "/var/ftp", "/var/ftp"),
    ("/root", "/var/ftp", "/var/ftp"),
    ("/data/home", "/var/www", "/var/www/x"),
):
    check(
        f"homes: {source} at {target}, with the home {home}",
        [(source, target)],
        {target: source},
        homes=[*HOMES, "/data/home/dave", home],
    )
check(
    "homes: two that show each other",
    [("/data/a", "/data/b"), ("/data/b", "/data/a")],
    {},
    homes=["/data/a/x", "/data/b/x"],
)
# ... and one that is not below /home the label it has there
DATA = ["/data/home/alice"]
for source, target in (
    ("/data/home", "/export/home"),
    ("/data/home/alice", "/export/alice"),
    ("/data/home/alice", "/var/www/html"),
    ("/data", "/var/ftp"),
):
    check(f"homes: {source} at {target}", [(source, target)], {target: source}, homes=DATA)
check(
    "homes: declared as the homes of the system",
    [("/data/home", "/export/home")],
    {"/export/home": "/home"},
    {"/data/home": "/home"},
    homes=DATA,
)
check(
    "homes: mounted at /home",
    [("/data/home", "/home")],
    {"/data/home": "/home"},
    homes=DATA,
)
check(
    "homes: one mounted below /home",
    [("/data/home/alice", "/home/alice")],
    {"/data/home/alice": "/home/alice"},
    homes=DATA,
)

# what is below /home but no user's home: a big disk mounted there. The system
# directory wins ...
for source, target in (
    ("/home/log", "/var/log"),
    ("/home/private", "/var/lib/private"),
    ("/home/cache", "/var/cache"),
    ("/home/acme", "/var/lib/acme"),
    ("/home/jellyfin", "/var/lib/jellyfin"),
    ("/home/data/foo", "/var/lib/foo"),
    ("/home/web", "/var/www/web"),
):
    check(f"disk at /home: {source} at {target}", [(source, target)], {source: target})
# ... but not over what the policy names in a home, and nothing it does not know
# wins over a home: the user may be one that is not declared
for source, target in (
    ("/home/bob", "/srv/bob"),
    ("/home/bob", "/export/bob"),
    ("/home/bob/.ssh", "/var/lib/backup"),
):
    check(f"unknown user: {source} at {target}", [(source, target)], {target: source})
# ... nor does the place in the system that such a home is mounted from
for source, target in (
    ("/var/lib/homes/bob", "/home/bob"),
    ("/srv/www/bob", "/home/bob"),
    ("/var/lib/state/bobdocs", "/home/bob/docs"),
):
    check(f"unknown user: {source} at {target}", [(source, target)], {source: target})
check(
    "... shown again elsewhere",
    [("/var/lib/homes/bob", "/home/bob"), ("/home/bob/docs", "/export/docs")],
    {"/var/lib/homes/bob": "/home/bob", "/export/docs": "/home/bob/docs"},
)
check(
    "... but what the policy names stays that",
    [("/var/lib/postgresql", "/home/bob/pg")],
    {"/home/bob/pg": "/var/lib/postgresql"},
)
# (a persisted one is still a source for the system directory)
# /var/lib as a whole seen below /home too: what is persisted on its own is no
# home there, only another view of /var/lib
for state in ("/home/state", "/home/alice/state"):
    check(
        f"/var/lib at {state}, with a persisted directory",
        [("/persist/var/lib/acme", "/var/lib/acme"), ("/var/lib", state, True)],
        {"/persist/var/lib/acme": "/var/lib/acme", state: "/var/lib"},
    )
check(
    "/srv/www at /home/web, with a site from elsewhere",
    [("/srv/www", "/home/web"), ("/home/web/site", "/export/site")],
    {"/home/web": "/srv/www", **{p: "/srv/www/site" for p in ("/home/web/site", "/export/site")}},
)
check(
    "disk at /home: /home/jellyfin persisted, at /var/lib/jellyfin",
    [("/persist/home/jellyfin", "/home/jellyfin"), ("/home/jellyfin", "/var/lib/jellyfin")],
    {p: "/var/lib/jellyfin" for p in ("/persist/home/jellyfin", "/home/jellyfin")},
)
check(
    "disk at /home: persisted, and its jellyfin at /var/lib/jellyfin",
    [("/persist/home", "/home"), ("/persist/home/jellyfin", "/var/lib/jellyfin")],
    {
        "/persist/home": "/home",
        "/persist/home/jellyfin": "/var/lib/jellyfin",
        "/home/jellyfin": "/var/lib/jellyfin",
    },
)

# with what is mounted below it (rbind)
check("rbind: exported", [("/home", "/export/home", True)], {"/export/home": "/home"})
check("rbind: persisted", [("/persist/home", "/home", True)], {"/persist/home": "/home"})
check(
    "rbind: a mount below shows there too",
    [("/home", "/export/home", True), ("/var/lib/postgresql", "/home/alice/pg", False)],
    {
        "/export/home": "/home",
        "/home/alice/pg": "/var/lib/postgresql",
        "/export/home/alice/pg": "/var/lib/postgresql",
    },
)
check(
    "... and with bind not",
    [("/home", "/export/home"), ("/var/lib/postgresql", "/home/alice/pg")],
    {"/export/home": "/home", "/home/alice/pg": "/var/lib/postgresql"},
)
check("rbind: a directory below itself", [("/home", "/home/all", True)], {"/home/all": "/home"})

# several mounts, also of what another one shows
check(
    "persisted and exported",
    [("/persist/home", "/home"), ("/home", "/export/home")],
    {"/persist/home": "/home", "/export/home": "/home"},
)
check(
    "exported twice",
    [("/home", "/export/home"), ("/home", "/srv/home")],
    {"/export/home": "/home", "/srv/home": "/home"},
)
check(
    "a directory below a persisted one, with a mount of its own",
    [("/persist/home", "/home"), ("/persist/home/alice/site", "/var/www/alice")],
    {
        "/persist/home": "/home",
        "/persist/home/alice/site": "/var/www/alice",
        "/home/alice/site": "/var/www/alice",
    },
)
check(
    "a standard directory, reached through the persistent volume",
    [("/persist/var", "/var"), ("/persist/var/lib/postgresql", "/srv/pg")],
    {
        "/persist/var": "/var",
        "/persist/var/lib/postgresql": "/var/lib/postgresql",
        "/srv/pg": "/var/lib/postgresql",
    },
)
check(
    "a mount below an exported directory is not in the export",
    [("/home", "/export/home"), ("/persist/pg", "/home/alice/pg")],
    {"/export/home": "/home", "/persist/pg": "/home/alice/pg"},
)
check("a directory below itself", [("/home", "/home/all")], {"/home/all": "/home"})
check(
    "a mount made from another one",
    [("/data/x", "/data/y"), ("/data/y", "/data/z")],
    {"/data/x": "/data/y", "/data/z": "/data/y"},
)
check("two places that fit equally", [("/data/x", "/var/lib/a"), ("/data/x", "/var/lib/b")], {})
# mounts that hide their own source: these once made the search go on for ever
check("a circle", [("/data/a", "/data/b"), ("/data/b", "/data/a")], {})
check("a circle of parts", [("/a/x", "/b"), ("/b/y", "/a")], {"/a/x": "/b", "/b/y": "/a"})
check(
    "a mount over its own source, exported",
    [("/home/disk/home", "/home"), ("/home", "/export/home")],
    {"/home/disk/home": "/home", "/export/home": "/home"},
)
check(
    "a circle, with rbind",
    [("/a", "/b/a", True), ("/b", "/a/b", True)],
    {p: "/b/a" for p in ("/a", "/b/a", "/a/b/a")} | {p: "/a/b" for p in ("/b", "/a/b", "/b/a/b")},
)

# what file_contexts.subs cannot name
check(
    "a mount point with a blank", [("/home", "/export/my homes")], {}, not_at=["/export/my homes"]
)
check(
    "... and one without",
    [("/home", "/export/my homes"), ("/home", "/export/home")],
    {"/export/home": "/home"},
    not_at=["/export/my homes"],
)
check(
    "a persisted directory with a blank",
    [("/persist/home/alice/VirtualBox VMs", "/home/alice/VirtualBox VMs")],
    {},
)
check(
    "a source with a blank",
    [("/home/alice/My Documents", "/srv/docs")],
    {"/srv/docs": "/home/alice/My_Documents"},
)
check(
    "... and a label of its own",
    [("/home/alice/My Documents", "/srv/docs")],
    {},
    not_at=["/srv/docs"],
    more=["/home/alice/My\\sDocuments(/.*)?\tsite_docs_t"],
)

# declared aliases win, and so do declared labels
check("declared for the source", [("/home/nas", "/srv/nas")], {}, {"/home/nas": "/srv/nas"})
check("declared for the mount point", [("/home", "/srv/x")], {}, {"/srv/x": "/home"})
check(
    "a mount point with an alias",
    [("/persist/ssh", "/srv/ssh")],
    {"/persist/ssh": "/etc/ssh"},
    {"/srv/ssh": "/etc/ssh"},
)
check(
    "below a declared alias",
    [("/persist/home", "/home")],
    {"/persist/home": "/home"},
    {"/persist": "/"},
)
CUPS = {"/var/lib/cups": "/etc/cups", "/var/lib/cups/www": "/var/www"}
check(
    "aliases inside a persisted directory",
    [("/persist/var", "/var")],
    {
        "/persist/var": "/var",
        "/persist/var/lib/cups": "/etc/cups",
        "/persist/var/lib/cups/www": "/var/www",
    },
    CUPS,
)
check(
    "... that is an alias itself",
    [("/persist/var/lib/cups", "/var/lib/cups")],
    {"/persist/var/lib/cups": "/etc/cups", "/persist/var/lib/cups/www": "/var/www"},
    CUPS,
)
check("aliases outside all mounts", [], {}, CUPS)
check(
    "a label for the mount point",
    [("/home/nas", "/srv/nas")],
    {"/home/nas": "/srv/nas"},
    more=["/srv/nas(/.*)?\tsamba_share_t"],
)

# Any mounts at all: the search ends, no alias goes to another one (libselinux
# follows one only), and where one of the two paths of a mount has an alias both
# are labelled alike
random.seed(1224)
NAMES = ["/home", "/home/alice", "/home/log", "/persist", "/var/log", "/export", "/data", "/srv/a"]
policy = Policy()
for _ in range(3000):
    binds = []
    for _ in range(random.randint(1, 5)):
        source, target = (random.choice(NAMES) + random.choice(["", "/x", "/home"]) for _ in "ab")
        if source != target and target not in [t for _, t, _ in binds]:
            binds.append((source, target, random.random() < 0.5))
    found, not_at = bind_subs.bind_aliases(binds, {}, policy, HOMES)
    assert not not_at, (binds, not_at)
    for original in found.values():
        assert bind_subs.follow(original, found) == original, (binds, found)
    for source, target, _ in binds:
        ends = {bind_subs.follow(p, found) for p in (source, target)}
        assert len(ends) == 1 or not {source, target} & found.keys(), (binds, found)
print("ok   3000 random sets of mounts")
print("OK")
