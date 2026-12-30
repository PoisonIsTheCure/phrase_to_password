"""Phrase to password, for Pythonista 3 on iPhone and iPad.

Works fully offline. Saves nothing and sends nothing.
Gives the same passwords as the web page and the Python script (recipe v1).
Never write your phrase or code in this file.
"""
import hashlib
import hmac
import json
import re
import unicodedata

import clipboard
import console
import ui

# ---------- Recipe v1: changing anything here changes every password ----------

ROUNDS = 1_000_000
LOWER = "abcdefghijkmnpqrstuvwxyz"
UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
DIGITS = "23456789"
SYMBOLS = "!#$%&*+-=?@_"
# Exactly what JavaScript calls a space. Python's own list is slightly different.
SPACES = "[\t-\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+"


def nfkc(s):
    return unicodedata.normalize("NFKC", s)


def clean(s):
    s = nfkc(s)
    s = re.sub("[\u2018\u2019\u02bc]", "'", s)
    s = re.sub("[\u201c\u201d]", '"', s)
    s = re.sub("[\u2013\u2014]", "-", s)
    return re.sub(SPACES, " ", s).strip(" ")


def pack(x):
    return json.dumps(x, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def make_password(phrase, code, site="", length=20, symbols=True, version=1):
    key = hashlib.pbkdf2_hmac(
        "sha256",
        pack([clean(phrase), nfkc(code)]),
        pack(["phrase-to-password", "v1", clean(site).lower()]),
        ROUNDS,
    )

    def stream():
        n = 0
        while True:
            yield from hmac.new(key, pack(["pw", length, symbols, version, n]), "sha256").digest()
            n += 1

    source = stream()

    def pick(limit):
        for b in source:
            if b < 256 - 256 % limit:
                return b % limit

    sets = [LOWER, UPPER, DIGITS] + ([SYMBOLS] if symbols else [])
    everything = "".join(sets)
    out = [s[pick(len(s))] for s in sets]
    while len(out) < length:
        out.append(everything[pick(len(everything))])
    for i in range(len(out) - 1, 0, -1):
        j = pick(i + 1)
        out[i], out[j] = out[j], out[i]

    c = hmac.new(key, b"check", "sha256").digest()
    return "".join(out), "{:03d}".format((c[0] << 8 | c[1]) % 1000)


# ---------- Interface ----------

try:
    DARK = ui.get_ui_style() == "dark"
except AttributeError:  # older Pythonista
    DARK = False

if DARK:
    BG, FIELD, BORDER = "#0a0d18", "#171e38", "#5f6c9e"
    INK, HINT, LINK, WARN = "#f4f6ff", "#b4bee0", "#a9bcff", "#ffb98a"
    BLUE, SOFT, CARD = "#2b55ee", "#222b4d", "#1b3bb8"
else:
    BG, FIELD, BORDER = "#f1f4ff", "#ffffff", "#7c87ab"
    INK, HINT, LINK, WARN = "#0b0c10", "#48506d", "#1240e0", "#a33a00"
    BLUE, SOFT, CARD = "#1240e0", "#dbe3ff", "#1240e0"
# Password tiles: background and text for letters, digits and symbols
TILES = {"letter": ("#ffffff", "#0b0c10"), "digit": ("#b9c9ff", "#0b0c10"), "symbol": ("#0b0c10", "#ffffff")}
CODE_HINT = "Keep this secret. Letters and digits both work."
CODE_SHORT = "Short: 8 or more characters is much safer."
LIMITS = {"length": (8, 40), "version": (1, 99)}
IDLE = "Same phrase, code, site and settings: same password, every time."


def keep_typing_plain(field):
    """Stop iOS from turning ' into a curly quote or -- into a long dash."""
    try:
        from objc_util import ObjCInstance, sel
        native = ObjCInstance(field)
        for v in [native] + list(native.subviews()):
            if v.respondsToSelector_(sel("setSmartQuotesType:")):
                v.setSmartQuotesType_(1)  # 1 means "no"
                v.setSmartDashesType_(1)
    except Exception:
        pass  # the app works without it


class App(ui.View):
    def __init__(self):
        self.name = "Phrase to password"
        self.background_color = BG
        self.length, self.version = 20, 1
        self.password = ""
        self.run = 0  # goes up at each change, so an outdated result is dropped

        self.placeholders = []
        self.busy = False

        self.scroll = ui.ScrollView(background_color=BG, always_bounce_vertical=True)
        self.add_subview(self.scroll)

        self.phrase_lab = self.label("Your phrase", bold=True)
        self.phrase_box, self.phrase = self.box(ui.TextView(), "A sentence you never forget")
        self.phrase_hint = self.label("Capitals, accents and punctuation count.", size=14, color=HINT)
        self.code_lab = self.label("Your code", bold=True)
        self.code_box, self.code = self.box(ui.TextField(), "Your secret code")
        self.code.secure = True
        self.code_hint = self.label(CODE_HINT, size=14, color=HINT)
        self.eye = self.button("Show", self.toggle_code)
        self.site_lab = self.label("Site or app (optional)", bold=True)
        self.site_box, self.site = self.box(ui.TextField(), "github.com")
        self.site_hint = self.label("Each site gives a different password.", size=14, color=HINT)
        self.site.keyboard_type = ui.KEYBOARD_URL

        self.length_lab = self.label("Length", bold=True)
        self.length_val = self.label("20", bold=True, align=ui.ALIGN_CENTER)
        self.length_less = self.button("\u2212", lambda s: self.step("length", -1))
        self.length_more = self.button("+", lambda s: self.step("length", 1))
        self.version_lab = self.label("Version", bold=True)
        self.version_val = self.label("1", bold=True, align=ui.ALIGN_CENTER)
        self.version_less = self.button("\u2212", lambda s: self.step("version", -1))
        self.version_more = self.button("+", lambda s: self.step("version", 1))

        self.symbols_lab = self.label("Include symbols", bold=True)
        self.symbols = ui.Switch(value=True, action=lambda s: self.reset())
        self.scroll.add_subview(self.symbols)

        self.go = self.button("Create password", self.create, filled=True)
        self.result = ui.View(background_color=CARD, corner_radius=12)
        self.scroll.add_subview(self.result)
        self.tiles = []
        self.copy = self.button("Copy password", self.copy_password, filled=True)
        self.clear = self.button("Clear all", self.clear_all)
        self.note = self.label(IDLE, size=15, color=HINT)
        self.reset()

    # Building blocks

    def label(self, text, bold=False, size=16, align=ui.ALIGN_LEFT, color=INK):
        v = ui.Label(text=text, text_color=color, alignment=align, number_of_lines=0)
        v.font = ("<system-bold>" if bold else "<system>", size)
        self.scroll.add_subview(v)
        return v

    def button(self, title, action, filled=False):
        v = ui.Button(title=title, action=action, corner_radius=8)
        v.font = ("<system-bold>", 17)
        v.background_color = BLUE if filled else SOFT
        v.tint_color = "#ffffff" if filled else LINK
        self.scroll.add_subview(v)
        return v

    def box(self, field, placeholder):
        frame = ui.View(background_color=FIELD, corner_radius=8, border_width=1)
        frame.border_color = BORDER
        field.background_color = "clear"
        field.text_color = INK
        field.tint_color = LINK
        field.font = ("<system>", 17)
        field.autocapitalization_type = ui.AUTOCAPITALIZE_NONE
        field.autocorrection_type = False
        field.spellchecking_type = False
        if isinstance(field, ui.TextField):
            field.bordered = False
        field.delegate = self
        keep_typing_plain(field)
        # Our own placeholder: the iOS one is too faint, above all in dark mode.
        field_hint = ui.Label(text=placeholder, text_color=HINT, touch_enabled=False)
        field_hint.font = ("<system>", 17)
        self.placeholders.append((field, field_hint))
        frame.add_subview(field_hint)
        frame.add_subview(field)
        self.scroll.add_subview(frame)
        return frame, field

    # Layout, called by Pythonista at start and on rotation

    def layout(self):
        self.scroll.frame = self.bounds
        w = min(self.width - 32, 560)
        x = (self.width - w) / 2
        half = (w - 16) / 2
        y = 16

        self.phrase_lab.frame = (x, y, w, 22); y += 28
        self.phrase_box.frame = (x, y, w, 84)
        self.phrase.frame = (6, 2, w - 12, 80); y += 90
        self.phrase_hint.frame = (x, y, w, 20); y += 36

        self.code_lab.frame = (x, y, w, 22); y += 28
        self.code_box.frame = (x, y, w - 84, 48)
        self.code.frame = (12, 0, w - 84 - 24, 48)
        self.eye.frame = (x + w - 76, y, 76, 48); y += 54
        self.code_hint.frame = (x, y, w, 20); y += 36

        self.site_lab.frame = (x, y, w, 22); y += 28
        self.site_box.frame = (x, y, w, 48)
        self.site.frame = (12, 0, w - 24, 48); y += 54
        self.site_hint.frame = (x, y, w, 20); y += 36
        for field, hint in self.placeholders:
            # a text view starts its text 8 pt down and 5 pt in
            hint.frame = (11, 9, w - 24, 22) if field is self.phrase else (12, 13, field.width, 22)

        for i, k in enumerate(("length", "version")):
            left = x + i * (half + 16)
            getattr(self, k + "_lab").frame = (left, y, half, 22)
            getattr(self, k + "_less").frame = (left, y + 28, 48, 48)
            getattr(self, k + "_val").frame = (left + 48, y + 28, half - 96, 48)
            getattr(self, k + "_more").frame = (left + half - 48, y + 28, 48, 48)
        y += 90

        self.symbols_lab.frame = (x, y, w - 80, 32)
        self.symbols.frame = (x + w - 54, y, 51, 31); y += 48
        self.go.frame = (x, y, w, 52); y += 66

        if self.password:
            cols = min(10, int((w - 18) // 32))
            size = min(44, (w - 24 - 6 * (cols - 1)) / cols)
            left = (w - cols * size - 6 * (cols - 1)) / 2
            for i, tile in enumerate(self.tiles):
                row, col = divmod(i, cols)
                tile.frame = (left + col * (size + 6), 12 + row * (size * 1.25 + 6), size, size * 1.25)
            rows = -(-len(self.tiles) // cols)
            h = 18 + rows * (size * 1.25 + 6)
            self.result.frame = (x, y, w, h); y += h + 12
            self.copy.frame = (x, y, w - 112, 48)
            self.clear.frame = (x + w - 104, y, 104, 48); y += 60
        self.note.frame = (x, y, w, 120)
        self.note.size_to_fit()  # keeps the text right under the buttons
        y += self.note.height
        self.scroll.content_size = (self.width, y + 40)

    def keyboard_frame_did_change(self, frame):
        self.scroll.content_inset = (0, 0, frame[3], 0)

    # Behaviour

    def textfield_did_begin_editing(self, field):
        field.superview.border_color = LINK
        field.superview.border_width = 2

    def textfield_did_end_editing(self, field):
        field.superview.border_color = BORDER
        field.superview.border_width = 1

    textview_did_begin_editing = textfield_did_begin_editing
    textview_did_end_editing = textfield_did_end_editing

    def show_password(self, password):
        for tile in self.tiles:
            self.result.remove_subview(tile)
        self.tiles = []
        for c in password:
            kind = "digit" if c in DIGITS else "symbol" if c in SYMBOLS else "letter"
            back, ink = TILES[kind]
            tile = ui.Label(text=c, alignment=ui.ALIGN_CENTER, background_color=back, text_color=ink)
            tile.font = ("Menlo-Bold", 20)
            tile.corner_radius = 5
            self.result.add_subview(tile)
            self.tiles.append(tile)
        self.password = password

    def textfield_did_change(self, field):
        self.reset()

    def textview_did_change(self, field):
        self.reset()

    def textfield_should_return(self, field):
        field.end_editing()
        return True

    def step(self, name, by):
        low, high = LIMITS[name]
        value = min(high, max(low, getattr(self, name) + by))
        setattr(self, name, value)
        getattr(self, name + "_val").text = str(value)
        self.reset()

    def toggle_code(self, sender):
        self.code.secure = not self.code.secure
        self.eye.title = "Show" if self.code.secure else "Hide"

    def reset(self, note=IDLE, problem=False):
        self.run += 1
        self.show_password("")
        self.result.hidden = self.copy.hidden = self.clear.hidden = True
        self.busy = False
        self.go.title = "Create password"
        self.note.text = note
        self.note.text_color = WARN if problem else HINT
        short = 0 < len(self.code.text) < 8
        self.code_hint.text = CODE_SHORT if short else CODE_HINT
        self.code_hint.text_color = WARN if short else HINT
        for field, hint in self.placeholders:
            hint.hidden = bool(field.text)
        self.layout()

    def create(self, sender):
        if self.busy:
            return
        for f in (self.phrase, self.code, self.site):
            f.end_editing()
        if not clean(self.phrase.text):
            return self.reset("Add your phrase first.", problem=True)
        if not self.code.text:
            return self.reset("Add your code first.", problem=True)
        self.reset("")
        self.busy = True
        self.go.title = "Calculating\u2026"
        self.calculate(self.run, self.phrase.text, self.code.text, self.site.text,
                       self.length, bool(self.symbols.value), self.version)

    @ui.in_background
    def calculate(self, run, *inputs):
        try:
            password, check = make_password(*inputs)
        except Exception as e:
            if run == self.run:
                self.reset("Could not calculate it: {}".format(type(e).__name__), problem=True)
            return
        if run != self.run:
            return  # something was edited meanwhile
        self.show_password(password)
        self.result.hidden = self.copy.hidden = self.clear.hidden = False
        self.busy = False
        self.go.title = "Create password"
        _, _, site, length, symbols, version = inputs
        self.note.text = ("Site: {}. Length {}, symbols {}, version {}.\n"
                          "Check number {}. A different one next time for this site means "
                          "a typo in the phrase or code. Keep it private.").format(
            clean(site).lower() or "none", length, "on" if symbols else "off", version, check)
        self.layout()
        bottom = self.scroll.content_size[1] - self.scroll.height
        if bottom > 0:
            self.scroll.content_offset = (0, bottom)

    def copy_password(self, sender):
        clipboard.set(self.password)
        console.hud_alert("Copied", "success", 1)

    def clear_all(self, sender=None):
        self.phrase.text = self.code.text = self.site.text = ""
        self.length, self.version = 20, 1
        self.length_val.text, self.version_val.text = "20", "1"
        self.symbols.value = True
        self.code.secure = True
        self.eye.title = "Show"
        self.reset()

    def will_close(self):
        self.clear_all()


if __name__ == "__main__":
    App().present("fullscreen")
