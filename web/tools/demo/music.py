"""The score of the film: a light tune in D major for marimba, plucked strings and soft piano, 120 beats a minute.

Piano: Salamander Grand Piano V3 by Alexander Holm (CC BY 3.0). Everything else: VSCO 2 Community Edition (CC0).
There are no sound effects and nothing loud. The film moves on the beat, so the tune is all the sound it needs. The one
thing that follows the picture is a small bell-like note at each stop of the attack path, one step higher every time.
"""
import glob, os, re, sys
import numpy as np, soundfile as sf
from functools import lru_cache
from scipy.signal import butter, fftconvolve, resample_poly, sosfilt
HERE = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../build/demo")); S = HERE + "/samples"; SR, B, BAR, END = 48000, 0.5, 2.0, 32.0
rng = np.random.default_rng(11); STEP = {"C": 0, "D": 2, "E": 4, "F": 5, "G": 7, "A": 9, "B": 11}
def midi(name): m = re.fullmatch(r"([A-G])(#?)(-?\d)", name); return 12 * (int(m[3]) + 1) + STEP[m[1]] + (m[2] == "#")
def note(n): return midi(n) if isinstance(n, str) else n

@lru_cache(None)
def read(path):
    x, sr = sf.read(path, dtype="float32", always_2d=True); x = x[:, :2] if x.shape[1] > 1 else np.repeat(x, 2, 1)
    if sr != SR: x = resample_poly(x, 160, 147, axis=0).astype("float32")
    env = np.abs(x).max(1); first = int(np.argmax(env > env.max() * 0.02)); return x[max(0, first - 96):]
class Kit:
    def __init__(self, pattern, shift=0, take=None):
        self.notes = {}
        for f in sorted(glob.glob(S + "/" + pattern)):
            m = re.search(take or r"_([A-G]#?-?\d)", os.path.basename(f)); self.notes.setdefault(midi(m[1]) + shift, []).append(f)
        assert self.notes, pattern
        self.turn = 0
    def play(self, n, length, gain=1.0, release=0.25, attack=0.0, cut=None):
        n = note(n); near = min(self.notes, key=lambda k: abs(k - n)); files = self.notes[near]; self.turn += 1; x = read(files[self.turn % len(files)]); x = x / max(1e-4, level(files[self.turn % len(files)]))
        r = 2 ** ((n - near) / 12); need = int(min(length + release, (len(x) - 2) / SR / r) * SR); at = np.arange(need) * r; i = at.astype(int); f = (at - i)[:, None]; y = x[i] * (1 - f) + x[np.minimum(i + 1, len(x) - 1)] * f
        env = np.ones(need); k = int(release * SR)
        if k and need > k: env[-k:] = np.cos(np.linspace(0, np.pi / 2, k)) ** 2
        if attack: k = min(need, int(attack * SR)); env[:k] *= np.sin(np.linspace(0, np.pi / 2, k)) ** 2
        y = y * env[:, None] * gain; return low(y, cut) if cut else y
@lru_cache(None)
def level(path):
    """Loudness of a recording: its loudest 0.4 s."""
    x = read(path); w = int(0.4 * SR); e = np.convolve((x ** 2).mean(1), np.ones(w) / w, "valid") if len(x) > w else np.array([(x ** 2).mean()]); return float(np.sqrt(e.max())) * 8
def low(y, hz, order=2): return sosfilt(butter(order, hz, "low", fs=SR, output="sos"), y, axis=0)
def high(y, hz, order=2): return sosfilt(butter(order, hz, "high", fs=SR, output="sos"), y, axis=0)

N = int((END + 0.02) * SR); buses = {}
def put(bus, y, t, pan=0.0):
    b = buses.setdefault(bus, np.zeros((N + SR * 8, 2), dtype="float64")); i = int(t * SR)
    if i < 0: y, i = y[-i:], 0
    y = y[: len(b) - i]; b[i:i + len(y), 0] += y[:, 0] * min(1, 1 - pan); b[i:i + len(y), 1] += y[:, 1] * min(1, 1 + pan)
hum = lambda s=0.006: rng.normal(0, s)

soft, mid = (Kit(f"p{v}/package/audio/*.ogg", 0, r"^([A-G]#?\d)v") for v in (5, 8))
bass, pluck = Kit("vsco/Strings/Cello Section/pizzT/*_v1_*.wav", 12), Kit("vsco/Strings/Violin Section/Pizz/*_v1_*.wav", 12)
harp, mar = Kit("vsco/Strings/Harp/*.wav", 0), Kit("vsco/Percussion/Marimba/*.wav", 12)

def piano(t, n, v=0.4, length=2.0, pan=0.0, cut=4200): put("piano", (soft if v < 0.42 else mid).play(n, length, v, 0.4, 0, cut), t + hum(0.003), pan)
def pick(kit, bus, t, n, v, length=0.7, pan=0.0, cut=None): put(bus, kit.play(n, length, v * rng.uniform(0.9, 1.08), 0.2, 0, cut), t + hum(0.003), pan)
def tap(t, v): f = f"{S}/vsco/Percussion/BDrumNewhit_v2_rr{1 + int(rng.integers(2))}_Sum.wav"; x = read(f); k = min(len(x), int(0.32 * SR)); y = x[:k] / np.abs(x).max() * np.linspace(1, 0, k)[:, None] ** 2; put("drum", high(low(y, 240), 45) * v, t)

# One chord to a bar of two seconds: bass, then the four notes the marimba walks over.
CHORDS = [("D2", "D4 F#4 A4 D5"), ("B1", "D4 F#4 A4 B4"), ("G1", "D4 G4 B4 D5"), ("D2", "D4 F#4 A4 D5"), ("G1", "D4 G4 B4 D5"), ("A1", "E4 A4 C#5 E5"), ("B1", "D4 F#4 B4 D5"), ("G1", "D4 G4 B4 D5"),
          ("D2", "D4 F#4 A4 D5"), ("B1", "D4 F#4 B4 D5"), ("G1", "D4 G4 B4 D5"), ("A1", "E4 A4 C#5 E5"), ("D2", "D4 F#4 A4 D5"), ("G1", "D4 G4 B4 D5"), ("A1", "E4 A4 C#5 E5")]
RIFF = [(0, 0), (1.5, 2), (3, 1), (4, 3), (5.5, 2), (7, 1)]                 # (eighth, which note): three, three, two
for bar, (b, notes) in enumerate(CHORDS):
    t, run = bar * BAR, notes.split(); full_band, busy = 3 <= bar, 8 <= bar < 14
    for k, i in RIFF: pick(mar, "marimba", t + k * B / 2, run[i], .30 if k in (0, 4) else .23, 1.0, .22 if i % 2 else -.18, 9000)
    if busy: [pick(mar, "marimba", t + k * B / 2, note(run[i]) + 12, .10, .7, .35, 9000) for k, i in ((2, 0), (5, 1), (6, 2))]
    piano(t, note(b) + 12, .30, 1.9, -.05, 2600); [piano(t + (0 if full_band else .02 * i), n, .20, 1.7, -.1 + .1 * i, 3400) for i, n in enumerate(run[:3])]
    if full_band:
        for k, up in ((0, 12), (3, 12), (4, 19), (6, 12)): pick(bass, "bass", t + k * B / 2, note(b) + up, .30 if k == 0 else .22, .8, 0, 2400)
        for k in range(4): tap(t + k * B, .30 if k % 2 == 0 else .20)
        for k in (2, 6): [pick(pluck, "pluck", t + k * B / 2, n, .11, .5, -.3, 9000) for n in run[1:3]]
# The tune the piano sings on top, in small phrases with room between them. (seconds, note, how long)
SONG = [(0, "A5", .7), (.75, "F#5", .6), (1.5, "E5", .5), (2, "D5", 1.4), (3.5, "F#5", .5), (4, "G5", 1.2), (5.25, "F#5", .4), (5.5, "E5", .5), (6, "F#5", 1.0), (7, "A5", .9), (8, "B5", 1.4), (9.5, "A5", .5), (10, "E5", 1.4), (11.5, "F#5", .5), (12, "D5", .9), (13, "F#5", .9), (14, "G5", .5), (14.5, "B5", 1.3),
        (24, "A5", .7), (24.75, "F#5", .6), (25.5, "E5", .5), (26, "D5", .9), (27, "G5", .9), (28, "E5", .5), (28.5, "A5", 1.2)]
for t, n, l in SONG: piano(t, n, .36, l + .5, .12, 9000); piano(t, note(n) - 12, .16, l + .4, .05, 3600)
# The four stops of the attack path, and the look from above.
for t, n in ((16, "F#5"), (18, "B5"), (20, "D6"), (22, "E6"), (23.25, "C#6")): pick(harp, "harp", t, n, .30, 2.2, .15, 10000); piano(t, n, .32, 1.8, .1, 9000); piano(t, note(n) - 12, .18, 1.6, .05, 3600)
# Home.
for n, v in (("D2", .34), ("A2", .24), ("D3", .26), ("F#4", .24), ("A4", .24), ("D5", .30)): piano(30, n, v, 4, 0, 4200)
for i, n in enumerate(("D4", "A4", "D5", "F#5")): pick(mar, "marimba", 30 + i * B / 2, n, .24 - .02 * i, 1.2, (-.2, .2)[i % 2], 9000)
pick(bass, "bass", 30, "D3", .28, 1.2, 0, 2400); pick(harp, "harp", 31, "D6", .16, 2.4, .2, 10000)

# --- the mix: close and dry, a small room
GAIN = {"piano": 1.0, "marimba": .95, "bass": 1.0, "pluck": .8, "harp": .8, "drum": .8}
WET = {"piano": .14, "marimba": .16, "bass": .05, "pluck": .16, "harp": .22, "drum": .04}
k = np.arange(int(1.4 * SR)) / SR; ir = rng.standard_normal((len(k), 2)); room = sum(high(low(ir, h), l) * np.exp(-k * 6.9 / d)[:, None] for l, h, d in ((220, 700, 1.0), (700, 2600, 1.0), (2600, 7000, .7))); room[: int(.012 * SR)] = 0; room /= np.sqrt((room ** 2).sum(0)); dry = sum(buses[b] * GAIN[b] for b in buses); send = sum(buses[b] * GAIN[b] * WET[b] for b in buses)
wet = np.stack([fftconvolve(send[:, c], room[:, c])[: len(dry)] for c in (0, 1)], 1); mix = high((dry + wet)[:N], 40)
if __name__ == "__main__":
    if "stems" in sys.argv:
        for b in buses: print(f"{b:8s} rms {20 * np.log10(np.sqrt(((buses[b][:N] * GAIN[b]) ** 2).mean()) + 1e-9):6.1f} dB  peak {20 * np.log10(np.abs(buses[b][:N] * GAIN[b]).max() + 1e-9):6.1f} dB")
    fade = np.clip((END - np.arange(N) / SR) / 1.2, 0, 1)[:, None] ** 1.5; mix = mix * fade; mix /= np.abs(mix).max() * 1.12
    lead = mix[: int((BAR + .4) * SR)] * np.clip((BAR + .4 - np.arange(int((BAR + .4) * SR)) / SR) / .4, 0, 1)[:, None]; mix = np.concatenate([np.zeros((int(BAR * SR), 2)), mix]); mix[: len(lead)] += lead      # the first bar twice: the site's front page stands over it
    sf.write(HERE + "/score.wav", mix.astype("float32"), SR); print("written", round(len(mix) / SR, 2), "s")
