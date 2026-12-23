"""Draw terminal pictures (SVG) from the recordings capture.sh made.

usage: python3 -I render.py RAW_DIR OUT_DIR

Each RAW_DIR/<name>.txt holds commands (lines "#=cmd <command>"), their output
unchanged, and "#=status <n>" after a command that exited with n != 0. This
draws OUT_DIR/<name>.svg: the same text in a terminal window, with a "#" root
prompt drawn before each command and long lines wrapped; nothing is reworded or
reordered. Output longer than the picture allows is cut, and the picture says
so and names the raw file with the rest. OUT_DIR/demo.svg shows status, denial
and fixed one command after the other, looping.
"""

import html
import sys
from pathlib import Path

COLS = 92
MAX_LINES = 40  # a still picture
DEMO_OUT = 9  # lines of each command's output in the animation
CHAR_W = 8.4
LINE_H = 18
PAD = 14
BAR = 28
BG, FG, DIM, PROMPT, CMD = "#1e2127", "#d7dae0", "#8b93a1", "#61afef", "#e5c07b"


def wrap(line):
    """Lines of at most COLS characters, broken after a space where there is
    one (the space stays at the end of the line), else inside a word."""
    line = line.expandtabs(8)
    parts = []
    while len(line) > COLS:
        cut = line.rfind(" ", 0, COLS) + 1 or COLS
        parts.append(line[:cut])
        line = line[cut:]
    return parts + [line]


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


def draw_lines(path, per_cmd=None, total=None):
    """(kind, text, step) per drawn line; kind: cmd, cmd2, out or note."""
    name = Path(path).name
    lines = []
    for step, (cmd, output, status) in enumerate(commands(path), 1):
        for i, part in enumerate(wrap(cmd)):
            lines.append(("cmd" if i == 0 else "cmd2", part, step))
        body = [part for line in output for part in wrap(line)]
        if per_cmd and len(body) > per_cmd:
            rest = len(body) - per_cmd
            lines += [("out", t, step) for t in body[:per_cmd]]
            lines.append(("note", f"[... {rest} more lines: docs/media/raw/{name}]", step))
        else:
            lines += [("out", t, step) for t in body]
        if status:
            lines.append(("note", f"[exit status {status}]", step))
    if total and len(lines) > total:
        rest = len(lines) - (total - 1)
        step = lines[total - 2][2]
        lines = lines[: total - 1]
        lines.append(("note", f"[... {rest} more lines: docs/media/raw/{name}]", step))
    return lines


def svg(lines, title, times=None, period=0.0):
    width = int(2 * PAD + COLS * CHAR_W)
    height = BAR + 2 * PAD + LINE_H * len(lines)
    css = [
        "text{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,'DejaVu Sans Mono',"
        f"monospace;font-size:14px;fill:{FG};white-space:pre}}",
        f".p{{fill:{PROMPT}}}.c{{fill:{CMD}}}.n{{fill:{DIM};font-style:italic}}.t{{fill:{DIM}}}",
    ]
    for step, t in (times or {}).items():
        on = 100 * t / period
        css.append(
            f"@keyframes k{step}{{0%,{on:.2f}%{{opacity:0}}{on + 0.01:.2f}%,100%{{opacity:1}}}}"
            f".s{step}{{animation:k{step} {period:.1f}s steps(1,end) infinite}}"
        )
    if times:
        # without animation (reduced motion, a renderer without CSS animations)
        # every line shows at once
        css.append("@media (prefers-reduced-motion:reduce){text{animation:none!important}}")
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="{html.escape(title)}">',
        f"<title>{html.escape(title)}</title>",
        f"<style>{''.join(css)}</style>",
        f'<rect width="{width}" height="{height}" rx="8" fill="{BG}"/>',
        '<circle cx="18" cy="14" r="5" fill="#e06c75"/><circle cx="36" cy="14" r="5" '
        'fill="#e5c07b"/><circle cx="54" cy="14" r="5" fill="#98c379"/>',
        f'<text class="t" x="{width / 2}" y="19" text-anchor="middle">{html.escape(title)}</text>',
    ]
    for i, (kind, text, step) in enumerate(lines):
        y = BAR + PAD + LINE_H * (i + 1) - 4
        cls = f' class="s{step}"' if times else ""
        body = html.escape(text)
        if kind == "cmd":
            body = f'<tspan class="p"># </tspan><tspan class="c">{body}</tspan>'
        elif kind == "cmd2":
            body = f'<tspan class="c">{body}</tspan>'
        elif kind == "note":
            body = f'<tspan class="n">{body}</tspan>'
        parts.append(f'<text x="{PAD}" y="{y}" xml:space="preserve"{cls}>{body}</text>')
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


TITLES = {
    "status": "Daemons in Fedora's domains; the app without a policy: initrc_t",
    "first-boot": "The first boot of a small test VM: labelling the store and every other file",
    "denial": "A reverse proxy refused, and what selinux-why says fixes it",
    "denials-all": "All of this boot's denials, as selinux-why shows them",
    "fixed": "The boolean set (until the next boot), and the request again",
    "service": "What nginx's domain may do (selinux-why --service)",
}
DEMO = ("status", "denial", "fixed")


def main():
    raw, out = Path(sys.argv[1]), Path(sys.argv[2])
    for name, title in TITLES.items():
        f = raw / f"{name}.txt"
        if f.exists():
            (out / f"{name}.svg").write_text(svg(draw_lines(f, total=MAX_LINES), title))
    if not all((raw / f"{n}.txt").exists() for n in DEMO):
        return
    # the animation: each command and its output appear one after the other
    demo, offset = [], 0
    for name in DEMO:
        lines = draw_lines(raw / f"{name}.txt", per_cmd=DEMO_OUT)
        demo += [(k, t, s + offset) for k, t, s in lines]
        offset = max(s for _, _, s in demo)
    # each step shows for 1.5 s plus 0.3 s a line of its output; the last
    # stays for 8 s before the loop starts again
    size = {s: sum(1 for _, _, t in demo if t == s) for s in range(1, offset + 1)}
    times, t = {}, 0.5
    for s in range(1, offset + 1):
        times[s] = t
        t += 1.5 + 0.3 * size[s]
    period = times[offset] + 8.0
    title = "nixos-selinux in a test VM (real output; full text in docs/media/raw/)"
    (out / "demo.svg").write_text(svg(demo, title, times, period))


if __name__ == "__main__":
    main()
