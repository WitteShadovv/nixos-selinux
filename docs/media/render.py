# ruff: noqa: E501 (the story: captions and patterns read best on one line)
"""Draw the README's demo video from the recordings capture.sh made.

usage: python3 -I render.py RAW_DIR OUT_DIR FRAME_DIR VM_NIX FONT_DIR...

RAW_DIR/<scene>.txt holds commands (lines "#=cmd <command>"), their output
unchanged, and "#=status <n>" after a command that exited with n != 0. For each
scene of STORY below this draws a title card, then a terminal in which each
command is typed, then its output, then marks on the lines that matter, with a
caption saying what happens. Nothing is reworded or reordered; output longer
than the window would be cut at the end, and the picture would say so.

Before drawing, the claims of the captions and marks are checked against the
recordings (CHECKS and HIDDEN, and every mark's pattern must match a drawn
line); a check that fails stops the render. Marks are placed from the text
grid, so a new recording moves them with the text.

Writes FRAME_DIR/NNNN.png (each distinct picture once), FRAME_DIR/frames.txt
(an ffconcat list with each picture's duration), FRAME_DIR/vNNNNN.png (the
video's frames, 25 a second, links to the pictures), OUT_DIR/scene-<n>.png (each
scene's last frame) and OUT_DIR/poster.png. capture.sh makes the videos from
the frames with ffmpeg.
"""

import math
import re
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

W, H = 1280, 720
FPS = 25

BG = (17, 19, 24)
TERM = (30, 33, 39)
BAR = (40, 44, 52)
FG = (215, 218, 224)
DIM = (128, 134, 148)
FAINT = (104, 110, 122)
PROMPT = (97, 175, 239)
CMD = (229, 192, 123)
RED = (255, 82, 82)
GREEN = (72, 199, 116)
GREY = (150, 156, 168)
BLUE = (97, 175, 239)  # "look here": a fact, nothing refused
AMBER = (240, 180, 80)  # works, but wider than needed
CMD_DIM = (160, 140, 100)  # a command while marks are shown
WHITE = (245, 246, 248)

# the terminal window and its text grid
TX, TY, TW, TH = 40, 66, 1200, 528
TBAR = 28
PADX, PADY = 18, 12
FS = 19  # px
LH = 25
CAP_Y = 604  # the caption band
SHELL = "root shell in the test VM (selinux-test)"
EDITOR = "configuration.nix: the line to add (drawn from docs/media/vm.nix, not terminal output)"

# timing (seconds)
CARD_BASE, CARD_PER_WORD = 0.8, 0.14  # a title card: time to read it
TYPING_CPS, TYPING_MAX = 45, 2.0  # characters a second; a command line at most
BEFORE_TYPING = 0.3
AFTER_TYPING = 0.4
READ_BASE, READ_PER_LINE, READ_MAX = 1.6, 0.12, 3.5
SHOWN = 2.8  # a command shown at once, with its caption
MARK = 0.8  # each mark
HOLD = 3.0  # the scene's last picture
FADE = 0.3  # to the background, and from it

# ---------------------------------------------------------------- the story
#
# Each scene: its recording (raw/<raw>.txt), a title card (title, why), a
# caption per command, shown while that command and its output are on screen,
# a caption for the marks, and the marks: (pattern, label, colour, shape). A
# pattern is a regex; group 1 if it has one, else the whole match, is marked,
# on the first drawn line where it matches. "shown" commands appear with the
# terminal instead of being typed.

STORY = [
    dict(
        raw="confined",
        title="Each service in its own domain",
        why="Each process runs in a domain from Fedora's policy. Even root gets only what its domain allows.",
        captions=[
            "Is SELinux on? Enforcing: what the policy does not allow is refused, not only logged.",
            "This shell's own domain:",
            "Now the services. ps shows each process's label; its domain is the part ending in _t.",
        ],
        marks_caption="Each service in its own domain, whatever its user. The app behind nginx has no policy: like this shell, it runs unconfined.",
        marks=[
            (r"^(Enforcing)$", "enforcing", BLUE, "box"),
            (r"^(system_u:system_r:initrc_t:s0)$", "this shell: unconfined", GREY, "box"),
            (
                r"^\S+:httpd_t:\S+ +nginx +nginx$",
                "nginx: httpd_t, the policy's web server domain",
                BLUE,
                "lines3",
            ),
            (r"^\S+:sshd_t:\S+ +root +sshd", "sshd, as root: sshd_t", BLUE, "lines"),
            (r"^\S+:initrc_t:\S+ .*busybox$", "the app: no policy, unconfined", GREY, "lines"),
        ],
    ),
    dict(
        raw="contained",
        title="A hacked web server can't read the system's secrets",
        why="Say an attacker takes over nginx, and even gets root through a bug that keeps nginx's domain. Their code still runs in httpd_t.",
        shown=1,
        captions=[
            "A stand-in for the attacker's code: a shell started in nginx's domain (a copy of bash, labelled as nginx's program). No real exploit.",
            "First, in this unconfined root shell: both secret files can be read.",
            "Then the same uid, root, in nginx's domain (httpd_t): the same command.",
            "Now the audit log's record (an AVC) of the refusal for /etc/shadow.",
        ],
        marks_caption="Same uid, same files, same command: only the domain differs, and SELinux refused both reads. permissive=0: blocked, not only logged.",
        marks=[
            (
                r"^uid=0\(root\) .*(context=\S+:httpd_t:\S+)$",
                "root, in nginx's domain",
                BLUE,
                "box",
            ),
            (r"^wc: /etc/shadow: Permission denied$", "both refused", RED, "lines2"),
            (r"(tcontext=\S+:shadow_t:\S+)", "the file's label", BLUE, "box"),
            (r"(permissive=0)", "blocked", RED, "box"),
        ],
        hold=4.5,
    ),
    dict(
        raw="denial",
        title="When the policy blocks what you want",
        why="nginx forwards /app/ to an app on port 8080. The policy refuses that, unless a boolean, an on/off switch in the policy, allows it.",
        captions=[
            "First the app itself, on port 8080.",
            "Then the same through nginx, which forwards /app/ to it.",
            "Ask selinux-why: it reads nginx's denial and prints the Nix line that would allow it.",
        ],
        marks_caption="Fedora's policy gives port 8080 the type http_cache_port_t. Two booleans would allow it: take the narrower one.",
        marks=[
            (r"^(502)$", "bad gateway", RED, "circle"),
            (
                r"^denied \d+x: httpd_t -> http_cache_port_t tcp_socket \{ name_connect \}",
                "nginx to port 8080: refused",
                RED,
                "lines",
            ),
            (
                r"(security\.selinux\.booleans\.httpd_can_network_relay = true)",
                "narrower: a short list of port types",
                GREEN,
                "box",
            ),
            (
                r"(security\.selinux\.booleans\.httpd_can_network_connect = true)",
                "broad: any TCP port",
                AMBER,
                "box",
            ),
        ],
        hold=4.5,
    ),
    dict(
        raw="fix",
        title="Fix it the Nix way",
        why="Add the line selinux-why printed to your configuration, and switch to it.",
        config="The line to add to your configuration.",
        quiet=[0],
        captions=[
            "On your machine: nixos-rebuild switch. The VM switches to the same system with that line, built ahead (test: active now, not made the boot default).",
            "The switch set the boolean.",
            "And the request through nginx works.",
        ],
        marks_caption="The boolean belongs to the generation: switching back to the one before turns it off again.",
        marks=[
            (r"(--> on)$", "on", GREEN, "box"),
            (r"^(hello from the app)$", "works", GREEN, "box"),
        ],
    ),
]

INTRO = (
    "nixos-selinux",
    "SELinux confines each service to what it needs, so a hacked service cannot reach the rest of the system.",
    "Fedora's policy, enforcing, on NixOS. Real output from a test VM: long lines wrapped, exit codes noted, nothing else changed.",
)
LEGEND = [(RED, "refused"), (BLUE, "look here"), (GREEN, "the fix"), (GREY, "context")]
OUTRO = (
    "Try it in a throwaway VM",
    "nix run github:WitteShadovv/nixos-selinux#demo-vm",
    "Experimental. The README's setup starts in permissive mode (logs, never blocks), and booting the previous generation turns SELinux off.",
)

# What the captions and marks claim, checked on the recordings: (scene, regex).
CHECKS = [
    ("confined", r"^Enforcing$"),
    ("confined", r"^system_u:system_r:initrc_t:s0$"),
    (
        "confined",
        r"^\S+:httpd_t:\S+ +nginx +nginx\n\S+:httpd_t:\S+ +nginx +nginx\n\S+:httpd_t:\S+ +nginx +nginx$",
    ),
    ("confined", r"^\S+:sshd_t:\S+ +root +sshd"),
    ("confined", r"^\S+:initrc_t:\S+ .*busybox$"),
    # the control: the unconfined root shell reads both
    (
        "contained",
        r"^#=cmd wc -c /etc/shadow /etc/ssh/ssh_host_ed25519_key\n *\d+ /etc/shadow\n *\d+ /etc/ssh/ssh_host_ed25519_key\n",
    ),
    ("contained", r"^uid=0\(root\) gid=0\(root\).* context=system_u:system_r:httpd_t:s0$"),
    ("contained", r"^wc: /etc/shadow: Permission denied$"),
    ("contained", r"^wc: /etc/ssh/ssh_host_ed25519_key: Permission denied$"),
    (
        "contained",
        r'avc: +denied +\{ read \} .*comm="wc" name="shadow".* scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0',
    ),
    ("denial", r"^hello from the app$"),
    ("denial", r"^502$"),
    ("denial", r"httpd_t -> http_cache_port_t tcp_socket \{ name_connect \}"),
    ("denial", r"setsebool httpd_can_network_relay on would allow this"),
    ("denial", r"setsebool httpd_can_network_connect on would allow this"),
    ("fix", r"^httpd_can_network_relay --> on$"),
    ("fix", r"^hello from the app$"),
]
# What only the recorded, undrawn checks show (raw/checks.txt).
HIDDEN = [
    # every recording comes from one boot of the VM
    (
        r"(?ms)\A(?=.*^boot confined: (\S+)$)(?=.*^boot contained: \1$)(?=.*^boot denial: \1$)(?=.*^boot fix: \1$)",
        "all scenes from one boot",
    ),
    # seinfo works (the policy's own permissive domains are listed), and none
    # of the domains shown in scene 1 is among them
    (r"(?m)^permissive domains listed: [1-9]", "seinfo lists permissive domains"),
    (r"(?m)^permissive among them: 0$", "none of the shown domains is permissive"),
    # initrc_t is an unconfined domain
    (r"(?m)^initrc_t unconfined: 1$", "initrc_t is unconfined"),
    # root owns both files, and the owner may read them: the modes allow it
    (
        r"(?m)^modes: -r\S+ root /etc/shadow -r\S+ root /etc/ssh/ssh_host_ed25519_key$",
        "the modes let root read both",
    ),
    # the stand-in's audited denials in that window are the two reads, of
    # these two files (the control read shows nothing else stops it)
    (
        r"(?m)^stand-in denials: ([1-9]\d*)\nstand-in denials on the two files: \1$",
        "all the stand-in's denials are on the two files",
    ),
    (r"(?m)^stand-in shadow read: 1$", "the read of /etc/shadow, refused"),
    (r"(?m)^stand-in host key read: 1$", "the read of the host key, refused"),
    # nginx's denial is its connection to port 8080, typed http_cache_port_t,
    # and nginx itself got "Permission denied" for it
    (r"(?m)^nginx denied port: 1$", "nginx was refused port 8080"),
    (r"(?m)^nginx error: [1-9]", "nginx logged the refused connection"),
    # relay lets httpd_t connect to some port types, connect to every port
    (
        r"(?m)^relay ports: (?!.*\bport_type:)(?=.*\bhttp_port_t:)(?=.*\bhttp_cache_port_t:)",
        "relay: a short list of port types",
    ),
    (r"(?m)^connect ports: port_type:tcp_socket$", "connect: every port"),
    # the configuration switched to differs from the booted one in that boolean
    (
        r"(?m)^booleans changed: < httpd_can_network_relay=0 > httpd_can_network_relay=1$",
        "only the relay boolean differs",
    ),
    # and switching back turns it off
    (r"(?m)^after switching back: httpd_can_network_relay --> off$", "switching back turns it off"),
]


# ---------------------------------------------------------------- recordings


def commands(path):
    """[(command, [output lines], status)] of a recording."""
    out = []
    for raw in Path(path).read_text(errors="replace").rstrip("\n").split("\n"):
        if raw.startswith("#=cmd "):
            out.append([raw[len("#=cmd ") :], [], 0])
        elif raw.startswith("#=status ") and out:
            out[-1][2] = int(raw.split()[1])
        elif out:
            out[-1][1].append(raw)
    return out


def check(raw_dir):
    bad = []
    for scene, rx in CHECKS:
        if not re.search(rx, (raw_dir / f"{scene}.txt").read_text(), re.M):
            bad.append(f"{scene}: {rx}")
    hidden = (raw_dir / "checks.txt").read_text()
    for rx, what in HIDDEN:
        if not re.search(rx, hidden):
            bad.append(f"checks.txt: {what} ({rx})")
    if bad:
        sys.exit(
            "render.py: the recordings do not show what the video says:\n  " + "\n  ".join(bad)
        )


# ---------------------------------------------------------------- fonts

FONTS, F = {}, {}


def load_fonts(font_dirs):
    """JetBrains Mono without ligatures (a terminal draws -> as two cells) and
    Inter, found by file name below the given directories."""
    want = {
        "mono": "JetBrainsMonoNL-Regular.ttf",
        "mono-bold": "JetBrainsMonoNL-Bold.ttf",
        "inter": "InterVariable.ttf",
    }
    found = {}
    for d in font_dirs:
        for p in sorted(Path(d).rglob("*.ttf")):
            found.setdefault(p.name, p)
    for key, name in want.items():
        if name not in found:
            sys.exit(f"render.py: no {name} below {font_dirs}")
        FONTS[key] = found[name]
    F["mono"] = ImageFont.truetype(str(FONTS["mono"]), FS)
    F["mono-bold"] = ImageFont.truetype(str(FONTS["mono-bold"]), FS)
    F["code"] = ImageFont.truetype(str(FONTS["mono-bold"]), 26)
    for size in (16, 18, 19, 20, 23, 26, 30, 48):
        for key, weight in (("inter", b"Regular"), ("bold", b"Bold")):
            f = ImageFont.truetype(str(FONTS["inter"]), size)
            f.set_variation_by_name(weight)
            F[f"{key}{size}"] = f


# ---------------------------------------------------------------- the grid


def char_w():
    return F["mono"].getlength("M")


def cols():
    return int((TW - 2 * PADX) // char_w())


def rows():
    return int((TH - TBAR - 2 * PADY) // LH)


def cell(row, col):
    return TX + PADX + col * char_w(), TY + TBAR + PADY + row * LH


def wrap(line, width):
    """Lines of at most width characters, broken after a space where there is
    one, else inside a word."""
    # control characters draw nothing in a terminal (ausearch --raw ends
    # each record with \x1d); they are left out here too
    line = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", line.expandtabs(8))
    parts = []
    while len(line) > width:
        cut = line.rfind(" ", 0, width) + 1 or width
        parts.append(line[:cut])
        line = line[cut:]
    return parts + [line]


def wrap_px(s, fnt, width):
    out, cur = [], ""
    for w in s.split():
        t = f"{cur} {w}".strip()
        if fnt.getlength(t) > width and cur:
            out.append(cur)
            cur = w
        else:
            cur = t
    return out + [cur] if cur else out


def scene_lines(scene, raw_dir, first_row):
    """(kind, text, step) per drawn line; kind: cmd, cmd2 (a command's
    continuation), out or note. Output beyond the window is cut at the end."""
    name = f"{scene['raw']}.txt"
    lines = []
    for step, (cmd, output, status) in enumerate(commands(raw_dir / name)):
        for i, part in enumerate(wrap(cmd, cols() - 2)):
            lines.append(("cmd" if i == 0 else "cmd2", part, step))
        for line in output:
            lines += [("out", p, step) for p in wrap(line, cols())]
        if status:
            lines.append(("note", f"[exit status {status}]", step))
    room = rows() - first_row
    if len(lines) > room:
        rest = len(lines) - (room - 1)
        step = lines[room - 2][2]
        lines = lines[: room - 1] + [
            ("note", f"[... {rest} more lines: docs/media/raw/{name}]", step)
        ]
    return lines


def config_lines(vm_nix):
    """Scene 5's configuration pane: the boolean line of vm.nix's
    specialisation proxy, drawn as a line added to a configuration."""
    m = re.search(
        r"\n *specialisation\.proxy\.configuration = \{\n(.*?)\n *\};\n", vm_nix.read_text(), re.S
    )
    line = "security.selinux.booleans.httpd_can_network_relay = true;"
    if not m or line not in m.group(1):
        sys.exit("render.py: vm.nix has no specialisation.proxy with the relay boolean")
    return [("add", "+ " + line, -1), ("bar", SHELL, -1)]


# ---------------------------------------------------------------- marks


def place_marks(scene, lines):
    """For each mark: (row, box, label rect, arrow or None, label, colour,
    shape). Labels go in the free space at the end of a line (theirs or one up
    to 5 rows away), never over text, a mark or another label; of those spots
    the one whose arrow crosses the least text, then the nearest, wins."""
    n = len(lines)
    ends = [
        cell(r, len(t) + (2 if k in ("cmd", "cmd2") else 0))[0] for r, (k, t, _) in enumerate(lines)
    ]
    right = TX + TW - 14
    found = []
    for rx, label, colour, shape in scene["marks"]:
        for row, (kind, text, _s) in enumerate(lines):  # noqa: B007 (used after the break)
            m = re.search(rx, text)
            if m:
                break
        else:
            sys.exit(f"render.py: scene {scene['raw']}: no drawn line matches {rx!r}")
        g = 1 if m.groups() else 0
        off = 2 if kind in ("cmd", "cmd2") else 0
        x0, y0 = cell(row, m.start(g) + off)
        x1 = cell(row, m.end(g) + off)[0]
        y1 = y0 + LH
        if shape.startswith("lines"):
            # whole lines: this one and the next n - 1
            last = row + int(shape[5:] or 1) - 1
            indent = min(len(t) - len(t.lstrip()) for _k, t, _s in lines[row : last + 1])
            x0, x1 = cell(row, off + indent)[0], max(ends[row : last + 1])
            y1 = cell(last, 0)[1] + LH
        pad = (16, 8) if shape == "circle" else (5, 2)
        found.append(
            (row, (x0 - pad[0], y0 - pad[1], x1 + pad[0], y1 + pad[1] - 1), label, colour, shape)
        )

    def text_rect(r):
        y = cell(r, 0)[1]
        return (TX + PADX, y + 3, ends[r], y + LH - 3)

    def overlaps(a, b, gx=0, gy=0):
        return not (
            a[2] + gx <= b[0] or b[2] + gx <= a[0] or a[3] + gy <= b[1] or b[3] + gy <= a[1]
        )

    def crossings(seg, box):
        """How much text the arrow crosses: points along it inside a line's
        text (a marked line counts 5 times), outside its own mark."""
        (sx, sy, ex, ey), hits = seg, 0
        steps = max(2, int(math.hypot(ex - sx, ey - sy) / 4))
        marked = {f[0] for f in found}
        for i in range(steps + 1):
            px, py = sx + (ex - sx) * i / steps, sy + (ey - sy) * i / steps
            for r in range(n):
                tr = text_rect(r)
                inside = box[0] <= px <= box[2] and box[1] <= py <= box[3]
                if not inside and tr[0] <= px <= tr[2] and tr[1] <= py <= tr[3]:
                    hits += 5 if r in marked else 1
        return hits

    taken = [f[1] for f in found]  # labels keep off every mark
    out = []
    for row, box, label, colour, shape in found:
        lw, lh = F["bold19"].getlength(label) + 22, 24
        best = None
        for r in range(max(0, row - 5), min(rows(), row + 7)):
            cy = cell(r, 0)[1] + LH / 2
            start = (ends[r] if r < n else TX + PADX) + 30
            if box[1] <= cy <= box[3]:
                cy = (box[1] + box[3]) / 2
                start = max(
                    [start]
                    + [ends[q] + 30 for q in range(n) if box[1] < cell(q, 0)[1] + LH / 2 < box[3]]
                )
            if r == row:
                start = max(start, box[2] + 40)
            for lx in sorted(
                {start, max(start, box[0]), max(start, (box[0] + box[2]) / 2 - lw / 2)}
            ):
                rect = (lx, cy - lh / 2, lx + lw, cy + lh / 2)
                if rect[2] > right:
                    continue
                if any(overlaps(rect, text_rect(q), 10) for q in range(n)):
                    continue
                if any(overlaps(rect, t, 10, 0) for t in taken):
                    continue
                # the arrow: from the label's nearest edge to the mark's
                if box[1] <= cy <= box[3]:
                    seg = (lx - 2, cy, box[2] + 3, cy)
                else:
                    ax = min(max(lx + lw / 2, box[0] + 14), box[2] - 14)
                    ay = box[1] - 1 if cy < box[1] else box[3] + 1
                    sx = min(max(ax, lx + 8), lx + lw - 8)
                    sy = rect[3] if cy < box[1] else rect[1]
                    if lx > box[2]:
                        sx, sy = lx - 2, cy
                    seg = (sx, sy, ax, ay)
                cost = (crossings(seg, box), abs(r - row), lx)
                if best is None or cost < best[0]:
                    best = (cost, rect, seg)
        if best is None:
            sys.exit(f"render.py: scene {scene['raw']}: no room for the label {label!r}")
        taken.append(best[1])
        out.append((row, box, best[1], best[2], label, colour, shape))
    return out


# ---------------------------------------------------------------- drawing


class Frame:
    def __init__(self, title, num, total, bar=SHELL):
        self.im = Image.new("RGB", (W, H), BG)
        self.d = d = ImageDraw.Draw(self.im, "RGBA")
        d.text((TX, 32), f"{num}", font=F["bold26"], fill=DIM, anchor="lm")
        d.text((TX + 30, 32), title, font=F["bold26"], fill=WHITE, anchor="lm")
        d.rectangle((TX, TY, TX + TW, TY + TH), fill=TERM)
        d.rectangle((TX, TY, TX + TW, TY + TBAR), fill=BAR)
        d.text((TX + 14, TY + TBAR / 2), bar, font=F["inter16"], fill=DIM, anchor="lm")

    def lines(self, lines, bright=None):
        """bright: the rows to keep bright, the rest dimmed (None: all)."""
        for row, (kind, text, _s) in enumerate(lines):
            x, y = cell(row, 0)
            dim = bright is not None and row not in bright
            if not text.strip() and kind != "cmd":
                continue  # (raqm fails on an empty line)
            if kind == "cmd":
                self.d.text((x, y), "#", font=F["mono-bold"], fill=PROMPT)
            if kind in ("cmd", "cmd2"):
                self.d.text(cell(row, 2), text, font=F["mono-bold"], fill=CMD_DIM if dim else CMD)
            elif kind == "bar":
                # the terminal below an editor's lines
                self.d.rectangle((TX, y + 2, TX + TW, y + LH - 1), fill=BAR)
                self.d.text(
                    (TX + 14, y + LH / 2 + 1), text, font=F["inter16"], fill=DIM, anchor="lm"
                )
            elif kind == "add":
                self.d.rectangle((TX + 8, y - 1, TX + TW - 8, y + LH - 2), fill=GREEN + (38,))
                self.d.text((x, y), text, font=F["mono-bold"], fill=GREEN)
            elif kind == "note":
                self.d.text((x, y), text, font=F["mono"], fill=FAINT if dim else DIM)
            else:
                self.d.text((x, y), text, font=F["mono"], fill=FAINT if dim else FG)

    def cursor(self, row, col):
        x, y = cell(row, col)
        self.d.rectangle((x + 1, y + 2, x + char_w() - 1, y + LH - 3), fill=FG)

    def caption(self, text):
        lines = wrap_px(text, F["inter23"], W - 2 * TX)[:3]
        y = CAP_Y + 16 + (2 - len(lines)) * 16
        for ln in lines:
            self.d.text((TX, y), ln, font=F["inter23"], fill=WHITE)
            y += 33

    def mark(self, mk, alpha=255):
        _row, box, rect, arrow, label, colour, shape = mk
        col = colour + (alpha,)
        if shape == "circle":
            self.d.ellipse(box, outline=col, width=4)
        else:
            self.d.rounded_rectangle(box, 7, outline=col, width=3)
        if arrow:
            x0, y0, x1, y1 = arrow
            self.d.line((x0, y0, x1, y1), fill=col, width=3)
            a = math.atan2(y1 - y0, x1 - x0)
            for s in (-0.45, 0.45):
                self.d.line(
                    (x1, y1, x1 - 12 * math.cos(a + s), y1 - 12 * math.sin(a + s)),
                    fill=col,
                    width=3,
                )
        self.d.rounded_rectangle(rect, 11, fill=col)
        ink = (255, 255, 255, alpha) if colour == RED else (16, 18, 22, alpha)
        self.d.text(
            (rect[0] + 11, (rect[1] + rect[3]) / 2), label, font=F["bold19"], fill=ink, anchor="lm"
        )


def card(big, line1, line2, num=None, code=False, legend=None):
    """A title card, left aligned: the scene's number, its title, why it matters."""
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    x, width = 120, 1040
    title = wrap_px(big, F["bold48"], width)
    body = [] if code else wrap_px(line1, F["inter30"], width)
    small = wrap_px(line2, F["inter23"], width)
    height = 60 * len(title) + 40 + (76 if code else 46 * len(body) + 14) + 36 * len(small)
    y = (H - height) / 2 + 40
    if num:
        d.text((x, y - 58), num, font=F["bold26"], fill=DIM, anchor="ls")
    for ln in title:
        d.text((x, y), ln, font=F["bold48"], fill=WHITE, anchor="ls")
        y += 60
    d.rectangle((x, y - 36, x + 72, y - 32), fill=FG)
    y += 24
    if code:
        tw = F["code"].getlength(line1)
        d.rectangle((x, y - 34, x + tw + 48, y + 26), fill=TERM)
        d.text((x + 24, y - 4), line1, font=F["code"], fill=CMD, anchor="lm")
        y += 76
    else:
        for ln in body:
            d.text((x, y), ln, font=F["inter30"], fill=FG, anchor="ls")
            y += 46
        y += 14
    for ln in small:
        d.text((x, y), ln, font=F["inter23"], fill=DIM, anchor="ls")
        y += 36
    if legend:
        y += 24
        for colour, name in legend:
            w = F["bold19"].getlength(name) + 22
            d.rounded_rectangle((x, y - 18, x + w, y + 6), 11, fill=colour)
            d.text(
                (x + 11, y - 6),
                name,
                font=F["bold19"],
                fill=(255, 255, 255) if colour == RED else (16, 18, 22),
                anchor="lm",
            )
            x += w + 14
    return im


def card_time(*texts):
    return CARD_BASE + CARD_PER_WORD * sum(len(t.split()) for t in texts)


# ---------------------------------------------------------------- the film


class Film:
    def __init__(self, frame_dir):
        self.dir = frame_dir
        self.dir.mkdir(parents=True, exist_ok=True)
        for p in self.dir.glob("*.png"):  # pictures and video frames
            p.unlink()
        self.n, self.t = 0, 0.0
        self.list = ["ffconcat version 1.0"]
        self.last = Image.new("RGB", (W, H), BG)
        self.chapters = []

    def add(self, im, seconds):
        # whole video frames: ffmpeg would round each picture's time up
        seconds = max(1, round(seconds * FPS)) / FPS
        self.n += 1
        im.save(self.dir / f"{self.n:04d}.png", compress_level=1)
        self.list += [f"file {self.n:04d}.png", f"duration {seconds:.3f}"]
        self.last = im
        self.t += seconds

    def fade(self, b, seconds=0.4):
        """A cross-fade: for a change inside one terminal."""
        a = self.last
        steps = max(2, round(seconds * FPS))
        for i in range(1, steps + 1):
            self.add(Image.blend(a, b, i / steps), 1 / FPS)

    def cut(self, b):
        """From one picture to another through the background, never one
        over the other."""
        bg = Image.new("RGB", (W, H), BG)
        if self.last.tobytes() != bg.tobytes():
            self.fade(bg, FADE)
        self.fade(b, FADE)

    def close(self):
        (self.dir / "frames.txt").write_text("\n".join(self.list) + "\n")
        # the video's frames, FPS a second: links to the pictures, in order
        # (ffmpeg's concat demuxer drifted from the durations)
        n = 0
        for i in range(1, len(self.list), 2):
            name = self.list[i].split()[1]
            for _ in range(round(float(self.list[i + 1].split()[1]) * FPS)):
                n += 1
                (self.dir / f"v{n:05d}.png").hardlink_to(self.dir / name)


def scene_film(film, k, scene, raw_dir, vm_nix):
    total = len(STORY)
    pre = config_lines(vm_nix) if scene.get("config") else []
    lines = pre + scene_lines(scene, raw_dir, len(pre))
    marks = place_marks(scene, lines)
    shown = scene.get("shown", 0)

    quiet = {
        r
        for r, ln in enumerate(lines)
        if ln[2] in scene.get("quiet", ()) and ln[0] in ("out", "note")
    }

    def frame(upto, caption, typed=None, cursor=None, n_marks=0, alpha=255):
        f = Frame(scene["title"], k, total, EDITOR if pre else SHELL)
        body = lines[:upto] + ([typed] if typed else [])
        bright = set(range(len(lines))) - quiet if quiet else None
        if n_marks:
            bright = {r for r, ln in enumerate(lines) if ln[0] in ("add", "edit")}
            for mk in marks[:n_marks]:
                box = mk[1]
                bright |= {r for r in range(len(lines)) if box[1] < cell(r, 0)[1] + LH / 2 < box[3]}
        f.lines(body, bright)
        if cursor:
            f.cursor(*cursor)
        for i, mk in enumerate(marks[:n_marks]):
            f.mark(mk, alpha if i == n_marks - 1 else 255)
        f.caption(caption)
        return f.im

    film.chapters.append((film.t, scene["title"]))
    tc = card(scene["title"], scene["why"], "", num=f"{k}")
    film.cut(tc)
    film.add(tc, card_time(scene["title"], scene["why"]))
    row = len(pre)
    steps = sorted({s for _, _, s in lines if s >= 0})
    # commands shown at once come with the terminal, with their caption
    for step in steps[:shown]:
        row = max(i for i, ln in enumerate(lines) if ln[2] == step) + 1
    if pre or shown:
        cap = scene["config"] if pre else scene["captions"][shown - 1]
        film.cut(frame(row, cap))
        film.add(film.last, SHOWN)
    for step in steps[shown:]:
        cap = scene["captions"][min(step, len(scene["captions"]) - 1)]
        if step == steps[shown] and not (pre or shown):
            film.cut(frame(row, cap, cursor=(row, 2)))
        cmd = [i for i, ln in enumerate(lines) if ln[2] == step and ln[0] in ("cmd", "cmd2")]
        out = [i for i, ln in enumerate(lines) if ln[2] == step and ln[0] not in ("cmd", "cmd2")]
        film.add(frame(row, cap, cursor=(row, 2)), BEFORE_TYPING)
        for r in cmd:
            kind, text, _ = lines[r]
            cps = max(TYPING_CPS, len(text) / TYPING_MAX)
            for i in range(1, math.ceil(len(text) * FPS / cps) + 1):
                c = min(len(text), math.ceil(i * cps / FPS))
                film.add(frame(r, cap, typed=(kind, text[:c], -2), cursor=(r, 2 + c)), 1 / FPS)
            row = r + 1
        film.add(frame(row, cap, cursor=(row - 1, 2 + len(lines[row - 1][1]))), AFTER_TYPING)
        if out:
            row = out[-1] + 1
        last = step == steps[-1]
        film.add(
            frame(row, cap, cursor=None if last else (row, 2)),
            min(READ_MAX, READ_BASE + READ_PER_LINE * len(out)),
        )
    cap = scene["marks_caption"]
    for i in range(1, len(marks) + 1):
        for a in (70, 140, 210):
            film.add(frame(row, cap, n_marks=i, alpha=a), 1 / FPS)
        film.add(frame(row, cap, n_marks=i), MARK - 3 / FPS)
    film.add(frame(row, cap, n_marks=len(marks)), scene.get("hold", HOLD))
    return film.last


def main():
    raw_dir, out_dir, frame_dir, vm_nix = (Path(a) for a in sys.argv[1:5])
    load_fonts(sys.argv[5:])
    check(raw_dir)
    film = Film(frame_dir)
    film.add(film.last, 0.3)
    film.cut(card(*INTRO, legend=LEGEND))
    film.add(film.last, card_time(*INTRO))
    for k, scene in enumerate(STORY, 1):
        last = scene_film(film, k, scene, raw_dir, vm_nix)
        last.save(out_dir / f"scene-{k}.png", optimize=True)
        if scene["raw"] == "denial":
            last.save(out_dir / "poster.png", optimize=True)
    film.chapters.append((film.t, "End"))
    film.cut(card(*OUTRO, code=True))
    film.add(film.last, card_time(OUTRO[0], OUTRO[2]) + 1.5)
    film.close()
    (frame_dir / "chapters.txt").write_text("".join(f"{t:5.1f} s  {n}\n" for t, n in film.chapters))
    print(f"render.py: {film.n} frames, {film.t:.0f} s")


if __name__ == "__main__":
    main()
