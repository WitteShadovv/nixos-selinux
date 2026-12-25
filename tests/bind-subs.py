"""pkgs/selinux-policy/bind-subs.py: which path the files of a bind mount are
labelled as, with a few lines of Fedora's policy:
python3 -I tests/bind-subs.py pkgs/selinux-policy/bind-subs.py   (just test-applier)"""

import importlib.util
import re
import sys

sys.dont_write_bytecode = True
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
/var/lib(/.*)?	var_lib_t
/var/lib/postgres(ql)?(/.*)?	postgresql_db_t
/var/lib/containers(/.*)?	container_var_lib_t
/var/named/chroot/etc(/.*)?	etc_t
/var/www(/.*)?	httpd_sys_content_t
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
            types = []
            for mode in ("-d", "--"):
                fields = [line.split("\t") for line in self.specs]
                last = [f for f in fields if re.fullmatch(f[0], path) and f[1:-1] in ([], [mode])]
                types.append(None if last[-1][-1] == "<<none>>" else last[-1][-1])
            self.found[path] = tuple(types)


def check(what, binds, want, declared=None, not_at=(), more=()):
    got = bind_subs.bind_aliases(binds, declared or {}, Policy(more))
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
print("OK")
