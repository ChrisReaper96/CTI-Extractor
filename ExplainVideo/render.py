"""Render the CTI-Extractor explainer video (Pillow frames -> ffmpeg).

Usage:  python render.py            full video -> CTI-Extractor-Explained.mp4
        python render.py --still T  write one frame at T seconds to build/still.png
"""
import json, math, pathlib, subprocess, sys
from functools import lru_cache
from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = pathlib.Path(__file__).parent
B = ROOT / "build"
W, H, FPS = 1920, 1080, 30
FFMPEG = "ffmpeg"

# ---------------------------------------------------------------- palette
BG = (9, 16, 30)
PANEL = (16, 28, 48)
PANEL_HI = (22, 44, 70)
LINE = (44, 70, 100)
TEXT = (232, 240, 248)
MUTED = (140, 160, 185)
TEAL = (45, 212, 191)
AMBER = (251, 176, 64)
RED = (248, 113, 113)
GREEN = (74, 222, 128)
BLUE = (96, 165, 250)

FD = pathlib.Path("C:/Windows/Fonts")


@lru_cache(None)
def font(size, kind="regular"):
    f = {"regular": "segoeui.ttf", "bold": "segoeuib.ttf", "semi": "seguisb.ttf",
         "black": "seguibl.ttf", "light": "segoeuil.ttf", "mono": "CascadiaMono.ttf",
         "monob": "consolab.ttf", "sym": "seguisym.ttf"}[kind]
    return ImageFont.truetype(str(FD / f), size)


def ease(p):
    p = max(0.0, min(1.0, p))
    return 1 - (1 - p) ** 3


# ---------------------------------------------------------------- audio timing
LEAD = 0.35   # silence before narration in each scene
TAIL = 0.75   # silence after narration
INTRO = 3.2   # title card before scene 1
OUTRO = 3.0   # extra hold at the end

AL = {}
for n in range(1, 8):
    d = json.loads((B / "audio" / f"s{n}.json").read_text())
    a = d["alignment"]
    AL[n] = {"text": "".join(a["characters"]), "st": a["character_start_times_seconds"],
             "en": a["character_end_times_seconds"]}

DUR = {n: LEAD + AL[n]["en"][-1] + TAIL for n in AL}
DUR[7] += OUTRO
START = {}
t = INTRO
for n in range(1, 8):
    START[n] = t
    t += DUR[n]
TOTAL = t


def cue(n, phrase, nth=0):
    """Scene-relative time at which `phrase` starts being spoken."""
    txt, i = AL[n]["text"], -1
    for _ in range(nth + 1):
        i = txt.find(phrase, i + 1)
        if i < 0:
            raise KeyError(f"scene {n}: cue {phrase!r} not found")
    return LEAD + AL[n]["st"][i]


# ---------------------------------------------------------------- subtitles
DISPLAY = {"C T I Extractor": "CTI-Extractor", "one point one point three point zero": "1.1.3.0"}


def build_subs(n):
    al = AL[n]
    txt = al["text"]
    for spoken, shown in DISPLAY.items():  # merge multi-word spoken forms into one token
        txt = txt.replace(spoken, shown.replace(" ", "\u00a0") + "\u0000" * (len(spoken) - len(shown)))
    words, i = [], 0
    while i < len(txt):
        if txt[i] == " ":
            i += 1
            continue
        j = i
        while j < len(txt) and txt[j] != " ":
            j += 1
        words.append((txt[i:j].replace("\u0000", ""), LEAD + al["st"][i], LEAD + al["en"][j - 1]))
        i = j
    chunks, cur = [], []
    for w in words:
        cur.append(w)
        line = " ".join(x[0] for x in cur)
        if len(line) > 52 or w[0][-1] in ".?!" and len(line) > 18:
            chunks.append(cur)
            cur = []
    if cur:
        chunks.append(cur)
    out = []
    for k, c in enumerate(chunks):
        s = c[0][1]
        e = chunks[k + 1][0][1] if k + 1 < len(chunks) else c[-1][2] + 0.4
        out.append((s, e, " ".join(x[0] for x in c)))
    return out


SUBS = {n: build_subs(n) for n in AL}


@lru_cache(64)
def sub_sprite(text):
    f = font(34, "semi")
    w = int(f.getlength(text)) + 56
    im = Image.new("RGBA", (w, 62), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle((0, 0, w - 1, 61), 14, fill=(5, 10, 20, 190))
    d.text((28, 9), text, font=f, fill=TEXT)
    return im


def draw_subs(frame, n, ts):
    for s, e, text in SUBS[n]:
        if s <= ts < e:
            sp = sub_sprite(text)
            frame.alpha_composite(sp, ((W - sp.width) // 2, H - 110))
            return


# ---------------------------------------------------------------- sprite helpers
def fade(sprite, a):
    if a >= 0.999:
        return sprite
    s = sprite.copy()
    s.putalpha(s.getchannel("A").point(lambda v: int(v * a)))
    return s


def put(frame, sprite, x, y, ts, t0, dy=24, dur=0.45):
    p = ease((ts - t0) / dur)
    if p <= 0:
        return
    frame.alpha_composite(fade(sprite, p), (int(x), int(y + (1 - p) * dy)))


def text_sprite(text, size, kind="regular", color=TEXT, pad=0):
    f = font(size, kind)
    l, t_, r, b = f.getbbox(text)
    im = Image.new("RGBA", (r + pad * 2 + 2, b + pad * 2 + 4), (0, 0, 0, 0))
    ImageDraw.Draw(im).text((pad, pad), text, font=f, fill=color)
    return im


def rich_sprite(parts, size, kind="regular"):
    """parts: list of (text, color[, kind])"""
    w = sum(int(font(size, p[2] if len(p) > 2 else kind).getlength(p[0])) for p in parts) + 4
    im = Image.new("RGBA", (w, int(size * 1.45)), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    x = 0
    for p in parts:
        f = font(size, p[2] if len(p) > 2 else kind)
        d.text((x, 0), p[0], font=f, fill=p[1])
        x += f.getlength(p[0])
    return im


def panel(w, h, fill=PANEL, outline=LINE, r=22, width=2, alpha=235):
    im = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    ImageDraw.Draw(im).rounded_rectangle((0, 0, w - 1, h - 1), r, fill=fill + (alpha,),
                                         outline=outline, width=width)
    return im


def glow(sprite, color, radius=18, strength=160):
    pad = radius * 2
    g = Image.new("RGBA", (sprite.width + pad * 2, sprite.height + pad * 2), (0, 0, 0, 0))
    mask = Image.new("L", g.size, 0)
    mask.paste(sprite.getchannel("A"), (pad, pad))
    mask = mask.filter(ImageFilter.GaussianBlur(radius)).point(lambda v: min(255, v * strength // 100))
    g.paste(Image.new("RGBA", g.size, color + (255,)), (0, 0), mask)
    g.alpha_composite(sprite, (pad, pad))
    return g, pad


@lru_cache(None)
def bg_image(name, darken=0.55):
    im = Image.open(B / "img" / f"{name}.png").convert("RGB").resize((W + 200, int((W + 200) * 1088 / 1920)))
    over = Image.new("RGB", im.size, BG)
    return Image.blend(im, over, darken)


def kenburns(name, ts, dur, darken=0.55):
    im = bg_image(name, darken)
    z = 1.0 + 0.06 * min(1.0, ts / max(dur, 1))
    cw = int(im.width / z)
    ch = int(cw * H / W)
    x = (im.width - cw) // 2
    y = (im.height - ch) // 2
    return im.crop((x, y, x + cw, y + ch)).resize((W, H), Image.BILINEAR).convert("RGBA")


@lru_cache(None)
def vignette():
    v = Image.new("L", (W // 4, H // 4), 0)
    d = ImageDraw.Draw(v)
    for i in range(60):
        d.rectangle((i, i, W // 4 - i, H // 4 - i), outline=int(150 * (1 - i / 60) ** 2))
    v = v.resize((W, H)).filter(ImageFilter.GaussianBlur(30))
    im = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    im.putalpha(v)
    return im


@lru_cache(None)
def plain_bg():
    im = Image.new("RGBA", (W, H), BG + (255,))
    d = ImageDraw.Draw(im)
    for x in range(0, W, 48):
        d.line((x, 0, x, H), fill=(14, 24, 42, 255))
    for y in range(0, H, 48):
        d.line((0, y, W, y), fill=(14, 24, 42, 255))
    g = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(g).ellipse((W * 0.15, -H * 0.4, W * 0.85, H * 0.6), fill=TEAL + (26,))
    im.alpha_composite(g.filter(ImageFilter.GaussianBlur(160)))
    return im


def scene_tag(num, label):
    f = font(26, "semi")
    s = f"{num:02d}  ·  {label.upper()}"
    w = int(f.getlength(s)) + 44
    im = Image.new("RGBA", (w, 50), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle((0, 0, w - 1, 49), 25, fill=(8, 20, 34, 220), outline=TEAL, width=2)
    d.text((22, 8), s, font=f, fill=TEAL)
    return im


# ================================================================ scenes
class Scene:
    def __init__(self, n):
        self.n = n
        self.d = DUR[n]
        self.items = []   # (sprite, x, y, t0, dy)

    def add(self, sprite, x, y, t0, dy=24):
        self.items.append((sprite, x, y, t0, dy))
        return sprite

    def background(self, ts):
        return plain_bg().copy()

    def extra(self, frame, ts):
        pass

    def frame(self, ts):
        fr = self.background(ts)
        for sp, x, y, t0, dy in self.items:
            put(fr, sp, x, y, ts, t0, dy)
        self.extra(fr, ts)
        draw_subs(fr, self.n, ts)
        return fr


class Intro:
    d = INTRO

    def __init__(self):
        self.title, self.tp = glow(text_sprite("CTI-Extractor", 150, "black"), TEAL, 30, 120)
        self.sub = text_sprite("How it turns threat reports into intelligence", 46, "light", MUTED)
        self.bar = Image.new("RGBA", (320, 6), TEAL + (255,))

    def frame(self, ts):
        fr = kenburns("title", ts + 4, 30, 0.45)
        fr.alpha_composite(vignette())
        put(fr, self.title, (W - self.title.width) // 2, 330, ts, 0.2, 30, )
        put(fr, self.bar, (W - 320) // 2, 560, ts, 0.7)
        put(fr, self.sub, (W - self.sub.width) // 2, 600, ts, 0.9)
        return fr


class S1(Scene):
    def __init__(self):
        super().__init__(1)
        self.add(scene_tag(1, "The problem"), 100, 90, 0.2)
        q = panel(1000, 250)
        d = ImageDraw.Draw(q)
        d.text((40, 30), "POLICE REPORT", font=font(24, "bold"), fill=AMBER)
        d.text((40, 75), "Who did it?  How did they get in?", font=font(40, "semi"), fill=TEXT)
        d.text((40, 135), "What clues did they leave behind?", font=font(40, "semi"), fill=TEXT)
        d.text((40, 196), "→ same questions for every cyber attack", font=font(28), fill=MUTED)
        self.add(q, 100, 200, cue(1, "like a police"))
        s = panel(470, 200)
        d = ImageDraw.Draw(s)
        d.text((40, 22), "50", font=font(100, "black"), fill=AMBER)
        d.text((200, 52), "pages each", font=font(34, "semi"), fill=TEXT)
        d.text((40, 140), "× hundreds of reports", font=font(30), fill=MUTED)
        self.add(s, 100, 500, cue(1, "fifty pages"))
        r = panel(500, 200, fill=(10, 50, 52), outline=TEAL)
        d = ImageDraw.Draw(r)
        d.text((40, 22), "seconds", font=font(80, "black"), fill=TEAL)
        d.text((40, 130), "CTI-Extractor reads it for you", font=font(30, "semi"), fill=TEXT)
        self.add(r, 600, 500, cue(1, "reads the report"))

    def background(self, ts):
        fr = kenburns("problem", ts, self.d, 0.35)
        g = Image.new("RGBA", (W, H), (0, 0, 0, 0))
        gd = ImageDraw.Draw(g)
        for x in range(1300):
            gd.line((x, 0, x, H), fill=BG + (int(235 * (1 - x / 1300) ** 0.8),))
        fr.alpha_composite(g)
        return fr


class S2(Scene):
    CARDS = [
        ("1", "THE CLUES", "Indicators of Compromise (IOCs)", AMBER, "First, the clues", [
            ("web addresses", "URL / domain", "invite-portal.com"),
            ("IP addresses", "IP address", "185.220.101.47"),
            ("emails", "email", "diplomat-office@mail-gov.eu"),
            ("hashes", "file hash", "d41d8cd98f00b204e98…"),
            ("CVE numbers", "CVE", "CVE-2023-38831")]),
        ("2", "HOW", "Techniques (TTPs) · MITRE ATT&CK", TEAL, "Second, how", [
            ("techniques", "T1566", "Phishing"),
            ("ID from MITRE", "T1059.001", "PowerShell"),
            ("free catalogue", "T1003", "OS Credential Dumping")]),
        ("3", "WHO & WITH WHAT", "Threat actors · malware · tools", BLUE, "And third", [
            ("hacker groups", "actor", "APT29"),
            ("Cobalt Strike", "malware", "Cobalt Strike"),
            ("Mimikatz", "tool", "Mimikatz")]),
    ]

    def __init__(self):
        super().__init__(2)
        self.add(scene_tag(2, "What it looks for"), 100, 90, 0.2)
        x = 100
        cw = 556
        for num, head, sub, col, c, rows in self.CARDS:
            t0 = cue(2, c)
            p = panel(cw, 700, outline=col)
            d = ImageDraw.Draw(p)
            d.ellipse((36, 36, 96, 96), fill=col)
            d.text((66, 66), num, font=font(36, "black"), fill=BG, anchor="mm")
            d.text((116, 34), head, font=font(36, "black"), fill=col)
            d.text((116, 78), sub, font=font(23), fill=MUTED)
            d.line((36, 130, cw - 36, 130), fill=LINE, width=2)
            self.add(p, x, 190, t0)
            for i, (rc, label, val) in enumerate(rows):
                rt = max(t0 + 0.5 + i * 0.12, cue(2, rc))
                row = Image.new("RGBA", (cw - 72, 96), (0, 0, 0, 0))
                rd = ImageDraw.Draw(row)
                rd.rounded_rectangle((0, 0, cw - 73, 86), 14, fill=PANEL_HI + (255,))
                rd.text((22, 10), label, font=font(22, "semi"), fill=col)
                rd.text((22, 40), val, font=font(28, "mono"), fill=TEXT)
                self.add(row, x + 36, 190 + 152 + i * 104, rt, 14)
            x += cw + 26
        # alias note on card 3
        self.alias = rich_sprite([("APT29 = ", MUTED), ("Cozy Bear", BLUE, "semi"), (" = ", MUTED),
                                  ("NOBELIUM", BLUE, "semi"), (" = …", MUTED)], 24)

    def extra(self, fr, ts):
        put(fr, self.alias, 100 + 2 * 582 + 36, 190 + 152 + 3 * 104 + 10, ts, cue(2, "Mimikatz") + 0.9)


class S3(Scene):
    def __init__(self):
        super().__init__(3)
        self.add(scene_tag(3, "No magic, no AI"), 100, 90, 0.2)
        big = text_sprite("Two simple tricks.", 72, "black")
        self.add(big, 100, 170, cue(3, "Just two"))
        # trick 1
        p = panel(820, 520, outline=AMBER)
        d = ImageDraw.Draw(p)
        d.text((40, 30), "TRICK 1", font=font(24, "bold"), fill=AMBER)
        d.text((40, 60), "Patterns  (regex)", font=font(48, "black"), fill=TEXT)
        d.text((40, 128), "Recognise the shape, not the value.", font=font(28), fill=MUTED)
        self.add(p, 100, 300, cue(3, "Trick one"))
        ex = [("four numbers", [("185", AMBER), (".", MUTED), ("220", AMBER), (".", MUTED), ("101", AMBER), (".", MUTED), ("47", AMBER), ("   → IPv4", MUTED, "regular")]),
              ("at-sign", [("user", TEXT), ("@", AMBER), ("mail-gov.eu", TEXT), ("    → email", MUTED, "regular")]),
              ("You recognise", [("32 hex chars", TEXT), ("            → MD5 hash", MUTED, "regular")])]
        for i, (c, parts) in enumerate(ex):
            parts = [(p_[0], p_[1], p_[2] if len(p_) > 2 else "mono") for p_ in parts]
            self.add(rich_sprite(parts, 36), 150, 500 + i * 90, cue(3, c), 14)
        # trick 2
        p2 = panel(820, 520, outline=TEAL)
        d = ImageDraw.Draw(p2)
        d.text((40, 30), "TRICK 2", font=font(24, "bold"), fill=TEAL)
        d.text((40, 60), "A dictionary", font=font(48, "black"), fill=TEXT)
        d.text((40, 128), "Every ATT&CK technique, group & malware.", font=font(28), fill=MUTED)
        self.add(p2, 1000, 300, cue(3, "Trick two"))
        names = ["Cozy Bear", "NOBELIUM", "Midnight Blizzard"]
        t0 = cue(3, "APT29, Cozy")
        for i, nm in enumerate(names):
            self.add(rich_sprite([(nm, TEXT, "semi")], 34), 1050, 490 + i * 72, t0 + i * 0.35, 14)
            self.add(text_sprite("→", 36, "bold", TEAL), 1380, 488 + i * 72, t0 + 0.2 + i * 0.35, 0)
        tag = panel(250, 90, fill=(10, 50, 52), outline=TEAL)
        ImageDraw.Draw(tag).text((125, 45), "APT29", font=font(44, "black"), fill=TEAL, anchor="mm")
        self.add(tag, 1450, 556, cue(3, "same group"))
        badges = ["Fast", "Free", "Offline", "Same answer every time"]
        x = 100
        t0 = cue(3, "fast, free")
        for i, b in enumerate(badges):
            f = font(30, "semi")
            w = int(f.getlength(b)) + 60
            im = Image.new("RGBA", (w, 60), (0, 0, 0, 0))
            dd = ImageDraw.Draw(im)
            dd.rounded_rectangle((0, 0, w - 1, 59), 30, fill=(10, 50, 52, 240), outline=TEAL, width=2)
            dd.text((30, 10), b, font=f, fill=TEXT)
            self.add(im, x, 850, t0 + i * 0.45, 14)
            x += w + 20

    def background(self, ts):
        fr = kenburns("tricks", ts, self.d, 0.82)
        return fr


class S4(Scene):
    def __init__(self):
        super().__init__(4)
        self.add(scene_tag(4, "The pipeline"), 100, 90, 0.2)
        self.boxes = []  # (x, y, w, h, title, sub, color, t_on)
        Y = 420
        self.boxes.append((100, Y, 260, 170, "Input", "txt · html · pdf · URL", MUTED, cue(4, "Step one")))
        self.boxes.append((430, Y, 260, 170, "1  Ingest", "→ plain text", AMBER, cue(4, "and turn it")))
        self.boxes.append((760, Y, 260, 170, "2  Refang", "undo hxxp, [.]", AMBER, cue(4, "Step two")))
        ex = [("IOCs", "ioc.py", cue(4, "indicators")), ("Techniques", "ttp.py", cue(4, "ATT&CK techniques")),
              ("Actors & malware", "entities.py", cue(4, "actors and malware"))]
        for i, (tt, ss, tn) in enumerate(ex):
            self.boxes.append((1110, 250 + i * 190, 340, 150, tt, ss, TEAL, tn))
        self.boxes.append((1540, 330, 280, 150, "Report", "one object", BLUE, cue(4, "collected")))
        self.boxes.append((1540, 560, 280, 150, "Output", "JSON · CSV · MD", BLUE, cue(4, "written out")))
        self.dim, self.lit = [], []
        for (x, y, w, h, tt, ss, col, tn) in self.boxes:
            for lit in (False, True):
                p = panel(w, h, fill=PANEL_HI if lit else PANEL, outline=col if lit else LINE, width=3 if lit else 2)
                d = ImageDraw.Draw(p)
                d.text((w // 2, h // 2 - 20), tt, font=font(34 if len(tt) < 12 else 30, "bold"),
                       fill=TEXT if lit else MUTED, anchor="mm")
                d.text((w // 2, h // 2 + 28), ss, font=font(24, "mono" if ".py" in ss else "regular"),
                       fill=col if lit else (90, 110, 135), anchor="mm")
                (self.lit if lit else self.dim).append(p)
        ref = panel(560, 130, outline=AMBER)
        d = ImageDraw.Draw(ref)
        d.text((30, 22), "hxxps://evil[.]com", font=font(32, "mono"), fill=RED)
        d.text((30, 72), "https://evil.com", font=font(32, "mono"), fill=GREEN)
        d.text((400, 46), "fixed", font=font(30, "semi"), fill=AMBER)
        d.text((480, 44), "✓", font=font(32, "sym"), fill=AMBER)
        self.add(ref, 430, 660, cue(4, "fixes them back"))
        self.t_wires = cue(4, "Step one")
        self.t_par = cue(4, "three extractors")

    def extra(self, fr, ts):
        d = ImageDraw.Draw(fr)
        # wires (dim always, lit after the target box lights)
        B_ = self.boxes
        def wire(a, b, t_on):
            ax, ay = a[0] + a[2], a[1] + a[3] // 2
            bx, by = b[0], b[1] + b[3] // 2
            mx = (ax + bx) // 2
            col = TEAL if ts >= t_on else LINE
            pts = [(ax, ay), (mx, ay), (mx, by), (bx, by)]
            d.line(pts, fill=col, width=4, joint="curve")
            d.polygon([(bx, by), (bx - 14, by - 9), (bx - 14, by + 9)], fill=col)
        a0 = ease((ts - 0.5) / 0.6)
        if a0 > 0:
            wire(B_[0], B_[1], B_[1][7])
            wire(B_[1], B_[2], B_[2][7])
            for k in (3, 4, 5):
                wire(B_[2], B_[k], self.t_par)
                wire(B_[k], B_[6], B_[6][7])
            wire(B_[6], B_[7], B_[7][7]) if False else None
            # report -> output (vertical)
            x6 = B_[6][0] + B_[6][2] // 2
            col = TEAL if ts >= B_[7][7] else LINE
            d.line((x6, B_[6][1] + B_[6][3], x6, B_[7][1]), fill=col, width=4)
            d.polygon([(x6, B_[7][1]), (x6 - 9, B_[7][1] - 14), (x6 + 9, B_[7][1] - 14)], fill=col)
        for i, (x, y, w, h, *_r, t_on) in enumerate(B_):
            put(fr, self.dim[i], x, y, ts, 0.4 + i * 0.06, 10)
            p = ease((ts - t_on) / 0.4)
            if p > 0:
                fr.alpha_composite(fade(self.lit[i], p), (x, y))
        # step-0 knowledge base note
        if ts > 0.4:
            pass


class S5(Scene):
    ROWS = [
        ("report dot pdf", "thrown away", "report.pdf", "looks like a website", "“.pdf” is not a real internet ending (IANA TLD list)", False),
        ("Version", "rejected", "version 1.1.3.0", "looks like an IP address", "preceded by “version” → a version number", False),
        ("Silence", "capital S", "“the silence after…”  vs  “the Silence group”", "", "common words only match when written as a name", True),
    ]

    def __init__(self):
        super().__init__(5)
        self.add(scene_tag(5, "Avoiding false alarms"), 100, 90, 0.2)
        self.add(text_sprite("Looks like a clue… but isn’t.", 64, "black"), 100, 170, cue(5, "The hard part"))
        for i, (c1, c2, val, looks, why, ok) in enumerate(self.ROWS):
            y = 300 + i * 200
            p = panel(1720, 170)
            d = ImageDraw.Draw(p)
            d.text((40, 30), val, font=font(40, "mono"), fill=AMBER)
            if looks:
                d.text((40 + font(40, "mono").getlength(val) + 30, 40), looks, font=font(28), fill=MUTED)
            self.add(p, 100, y, cue(5, c1))
            verdict = panel(1640, 56, fill=(40, 20, 26) if not ok else (14, 44, 34),
                            outline=RED if not ok else GREEN, r=14)
            vd = ImageDraw.Draw(verdict)
            vd.text((20, 6), "✗" if not ok else "✓", font=font(30, "sym"), fill=RED if not ok else GREEN)
            vd.text((60, 8), why, font=font(28, "semi"), fill=RED if not ok else GREEN)
            self.add(verdict, 140, y + 96, cue(5, c2), 8)


TERM = """$ cti-extract extract tests\\fixtures\\sample_report.txt -f md"""

ACT = [("actor", "G0016", "APT29", "APT29, Cozy Bear, NOBELIUM"),
       ("malware", "S0154", "Cobalt Strike", ""),
       ("tool", "S0552", "AdFind", ""),
       ("tool", "S0002", "Mimikatz", "")]
TEC = [("T1003", "OS Credential Dumping", "credential-access"),
       ("T1053.005", "Scheduled Task", "execution, persistence, …"),
       ("T1059.001", "PowerShell", "execution")]
IOC = [("url", "https://invite-portal.com/agenda/download.php?id=7731", "defanged"),
       ("url", "http://185.220.101.47/stage2.bin", "defanged"),
       ("domain", "invite-portal.com", "defanged"),
       ("domain", "update-cdn.net", "defanged"),
       ("ipv4", "185.220.101.47", "defanged"),
       ("ipv4", "10.20.30.40", "private"),
       ("ipv6", "2a01:4f8:c17:3b6e::1", ""),
       ("email", "diplomat-office@mail-gov.eu", "defanged"),
       ("md5", "d41d8cd98f00b204e9800998ecf8427e", ""),
       ("sha256", "3b4f1c2d9e8a7b6c5d4e3f…f5e4f3a2b3c", ""),
       ("cve", "CVE-2023-38831", "")]


class S6(Scene):
    X, Y, WW, HH = 80, 50, 1760, 870

    def __init__(self):
        super().__init__(6)
        win = Image.new("RGBA", (self.WW, self.HH), (0, 0, 0, 0))
        d = ImageDraw.Draw(win)
        d.rounded_rectangle((0, 0, self.WW - 1, self.HH - 1), 18, fill=(12, 14, 20, 250), outline=LINE, width=2)
        d.rounded_rectangle((0, 0, self.WW - 1, 50), 18, fill=(30, 36, 48, 255))
        d.rectangle((0, 30, self.WW - 1, 50), fill=(30, 36, 48, 255))
        for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
            d.ellipse((22 + i * 30, 17, 38 + i * 30, 33), fill=c)
        d.text((self.WW // 2, 25), "PowerShell — CTI-Extractor", font=font(22), fill=MUTED, anchor="mm")
        self.win = win
        self.t_type = cue(6, "One command")
        f = font(23, "mono")
        lh = 31
        x0, y = self.X + 40, self.Y + 130
        def row(parts, t0):
            self.add(rich_sprite([(p[0], p[1], "mono") for p in parts], 23), x0, y, t0, 6)
        def head(txt, col, t0):
            self.add(text_sprite(txt, 26, "bold", col), x0, y, t0, 6)
        t_a = cue(6, "we get the actor")
        head("## Threat Actors & Software", TEAL, t_a)
        y += 40
        for i, (ty, idd, nm, al) in enumerate(ACT):
            parts = [(f"{ty:<8}", MUTED), (f"{idd:<7}", BLUE), (f"{nm:<15}", TEXT)]
            row(parts, t_a + 0.15 + i * 0.12)
            if al:
                self.add(rich_sprite([("matched as: ", MUTED, "mono"), ("APT29, ", TEXT, "mono"),
                                      ("Cozy Bear, NOBELIUM", AMBER, "monob")], 23),
                         x0 + int(f.getlength(" " * 32)), y, cue(6, "matched as"), 6)
            y += lh
        y += 10
        t_t = cue(6, "the techniques")
        head("## MITRE ATT&CK Techniques", TEAL, t_t)
        y += 40
        for i, (idd, nm, tac) in enumerate(TEC):
            row([(f"{idd:<11}", AMBER), (f"{nm:<24}", TEXT), (tac, MUTED)], t_t + 0.15 + i * 0.12)
            y += lh
        y += 10
        t_i = cue(6, "the indicators")
        head("## Indicators of Compromise", TEAL, t_i)
        y += 40
        for i, (ty, val, note) in enumerate(IOC):
            nc = GREEN if note == "defanged" else (AMBER if note == "private" else MUTED)
            row([(f"{ty:<8}", MUTED), (f"{val:<56}", TEXT), (note, nc)], t_i + 0.1 + i * 0.09)
            y += lh - 2.5
        self.t_ref = cue(6, "refanged")
        self.badge = panel(560, 120, fill=(14, 44, 34), outline=GREEN)
        bd = ImageDraw.Draw(self.badge)
        bd.text((30, 18), "hxxps://invite-portal[.]com", font=font(26, "mono"), fill=RED)
        bd.text((30, 64), "→ https://invite-portal.com", font=font(26, "mono"), fill=GREEN)

    def frame(self, ts):
        fr = plain_bg().copy()
        put(fr, self.win, self.X, self.Y, ts, 0.0, 20)
        if ts > 0.3:
            d = ImageDraw.Draw(fr)
            n = int(max(0, ts - self.t_type) * 32)
            shown = TERM[:n]
            d.text((self.X + 40, self.Y + 75), shown, font=font(27, "mono"), fill=GREEN)
            if n < len(TERM) or int(ts * 2) % 2 == 0:
                cx = self.X + 40 + font(27, "mono").getlength(shown)
                d.rectangle((cx + 2, self.Y + 78, cx + 16, self.Y + 108), fill=TEXT)
        for sp, x, y, t0, dy in self.items:
            put(fr, sp, x, y, ts, t0, dy)
        put(fr, self.badge, 1240, 660, ts, self.t_ref, 16)
        draw_subs(fr, self.n, ts)
        return fr


class S7(Scene):
    def __init__(self):
        super().__init__(7)
        self.add(scene_tag(7, "Results & limits"), 100, 90, 0.2)
        st = panel(760, 380, outline=TEAL)
        d = ImageDraw.Draw(st)
        d.text((40, 30), "HELD-OUT BENCHMARK", font=font(24, "bold"), fill=TEAL)
        d.text((40, 70), "99.2%", font=font(150, "black"), fill=TEXT)
        d.text((40, 260), "of indicators that appear in the text found", font=font(28, "semi"), fill=TEXT)
        d.text((40, 304), "9 CISA advisories never seen during tuning", font=font(26), fill=MUTED)
        self.add(st, 100, 190, cue(7, "Tested"))
        lim = panel(860, 380, outline=AMBER)
        d = ImageDraw.Draw(lim)
        d.text((40, 30), "LIMITS", font=font(24, "bold"), fill=AMBER)
        self.add(lim, 960, 190, cue(7, "Its limits"))
        self.add(rich_sprite([("• Only finds what is ", MUTED), ("named", TEXT, "semi"), (" or written as an ", MUTED), ("ID", TEXT, "semi")], 30),
                 1000, 270, cue(7, "it only finds"), 10)
        self.add(rich_sprite([("• Can’t ", MUTED), ("understand", TEXT, "semi"), (" descriptions like a human", MUTED)], 30),
                 1000, 340, cue(7, "it can't"), 10)
        self.add(rich_sprite([("• ", MUTED), ("Scanned image PDFs", TEXT, "semi"), (" have no text", MUTED)], 30),
                 1000, 410, cue(7, "scanned image"), 10)
        cmd = panel(1720, 110, fill=(12, 14, 20), outline=LINE)
        d = ImageDraw.Draw(cmd)
        d.text((40, 30), "$ cti-extract update-data", font=font(38, "mono"), fill=GREEN)
        d.text((1000, 36), "refresh ATT&CK data", font=font(30), fill=MUTED)
        self.add(cmd, 100, 620, cue(7, "update-data"))
        self.t_end = cue(7, "That's")
        self.title, _ = glow(text_sprite("CTI-Extractor", 130, "black"), TEAL, 30, 120)
        self.sub = text_sprite("offline · rule-based · repeatable", 40, "light", MUTED)

    def background(self, ts):
        return kenburns("outro", ts, self.d, 0.8)

    def frame(self, ts):
        fr = self.background(ts)
        p_end = ease((ts - self.t_end) / 0.8)
        for sp, x, y, t0, dy in self.items:
            if p_end > 0:
                sp = fade(sp, 1 - p_end)
            put(fr, sp, x, y, ts, t0, dy)
        if p_end > 0:
            fr = Image.blend(fr, kenburns("outro", ts, self.d, 0.45), p_end)
            fr.alpha_composite(vignette())
            put(fr, self.title, (W - self.title.width) // 2, 360, ts, self.t_end + 0.2, 30)
            put(fr, self.sub, (W - self.sub.width) // 2, 590, ts, self.t_end + 0.7)
        draw_subs(fr, self.n, ts)
        return fr


# ================================================================ timeline
def build_timeline():
    tl = [(0.0, Intro())]
    for n, cls in zip(range(1, 8), [S1, S2, S3, S4, S5, S6, S7]):
        tl.append((START[n], cls()))
    return tl


FADE = 0.4


def render_frame(tl, t):
    for k, (s0, sc) in enumerate(tl):
        if s0 <= t < s0 + sc.d or k == len(tl) - 1:
            ts = t - s0
            fr = sc.frame(ts).convert("RGB")
            a = 1.0
            if k > 0 and ts < FADE:
                a = ts / FADE
            if ts > sc.d - FADE:
                a = min(a, max(0.0, (sc.d - ts) / FADE))
            if a < 1:
                fr = Image.blend(Image.new("RGB", (W, H), (0, 0, 0)), fr, a)
            return fr


def build_audio(out):
    args, filt = [FFMPEG, "-y", "-loglevel", "error"], []
    for n in range(1, 8):
        args += ["-i", str(B / "audio" / f"s{n}.mp3")]
        ms = int((START[n] + LEAD) * 1000)
        filt.append(f"[{n - 1}]adelay={ms}|{ms}[a{n}]")
    filt.append("".join(f"[a{n}]" for n in range(1, 8)) + f"amix=inputs=7:normalize=0,apad=whole_dur={TOTAL:.3f}[out]")
    args += ["-filter_complex", ";".join(filt), "-map", "[out]", "-t", f"{TOTAL:.3f}", "-c:a", "pcm_s16le", str(out)]
    subprocess.run(args, check=True)


def main():
    tl = build_timeline()
    if len(sys.argv) > 2 and sys.argv[1] == "--still":
        for i, tt in enumerate(sys.argv[2:]):
            render_frame(tl, float(tt)).save(B / f"still{i}.png")
        return
    wav = B / "narration.wav"
    build_audio(wav)
    out = ROOT / "CTI-Extractor-Explained.mp4"
    p = subprocess.Popen([FFMPEG, "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24",
                          "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-", "-i", str(wav),
                          "-c:v", "libx264", "-preset", "medium", "-crf", "18", "-pix_fmt", "yuv420p",
                          "-c:a", "aac", "-b:a", "192k", "-shortest", "-movflags", "+faststart", str(out)],
                         stdin=subprocess.PIPE)
    nf = int(TOTAL * FPS)
    for i in range(nf):
        p.stdin.write(render_frame(tl, i / FPS).tobytes())
        if i % 300 == 0:
            print(f"{i}/{nf} frames", flush=True)
    p.stdin.close()
    p.wait()
    print("done:", out, f"{TOTAL:.1f}s")


if __name__ == "__main__":
    main()
