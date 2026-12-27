"""Draws the film, frame by frame: python tools/demo/frames.py stills 1.2 3 ... | render [scene ...] | join"""
import http.server, io, json, os, subprocess, sys, threading, time
import numpy as np
from PIL import Image
from playwright.sync_api import sync_playwright
HERE = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../build/demo")); W, H, FPS = 1920, 1080, 60
class Quiet(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k): super().__init__(*a, directory=HERE, **k)
    def log_message(self, *a): pass
def serve():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet); threading.Thread(target=s.serve_forever, daemon=True).start(); return s.server_address[1]
class Film:
    def __init__(self, pw, port):
        self.b = pw.chromium.launch(args=["--font-render-hinting=none", "--force-color-profile=srgb", "--ignore-gpu-blocklist", "--use-angle=swiftshader", "--enable-unsafe-swiftshader"]); self.p = self.b.new_page(viewport={"width": W, "height": H}); self.errors = []
        self.p.on("pageerror", lambda e: self.errors.append(str(e))); self.p.on("console", lambda m: m.type == "error" and self.errors.append(m.text)); self.p.goto(f"http://127.0.0.1:{port}/film.html"); self.p.wait_for_function("window.ready !== undefined"); self.p.evaluate("window.ready"); self.cdp = self.p.context.new_cdp_session(self.p)
        self.scenes = self.p.evaluate("import('./scenes.js').then(m => m.SCENES)")
    def shot(self, t, fmt="jpeg"):
        import base64
        self.p.evaluate("t => window.show(t)", t); d = self.cdp.send("Page.captureScreenshot", {"format": fmt, **({"quality": 96} if fmt == "jpeg" else {}), "optimizeForSpeed": True}); return Image.open(io.BytesIO(base64.b64decode(d["data"]))).convert("RGB")
def join():
    """The scenes one after the other, with the score at about -16 LUFS and no peak above -1.5 dB."""
    names = ["skill", "command", "verdict", "attack", "path", "tested", "end"]; open(HERE + "/out/list.txt", "w").write("".join(f"file '{n}.mp4'\n" for n in names))
    seen = subprocess.run(["ffmpeg", "-hide_banner", "-i", HERE + "/score.wav", "-af", "loudnorm=print_format=json", "-f", "null", "-"], capture_output=True, text=True).stderr; loud = float(json.loads(seen[seen.rindex("{"):seen.rindex("}") + 1])["input_i"])
    level = f"volume={-16 - loud:.2f}dB,alimiter=limit=0.8:attack=4:release=90:level=false"      # one gain for the whole film, so quiet stays quiet
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", HERE + "/out/list.txt", "-i", HERE + "/score.wav", "-map", "0:v", "-map", "1:a", "-c:v", "libx264", "-crf", "23", "-preset", "veryfast", "-pix_fmt", "yuv420p", "-af", level, "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", "-shortest", HERE + "/out/skillaudit-demo.mp4"], check=True)
def main():
    what, rest = sys.argv[1], sys.argv[2:]
    if what == "join": return join()
    with sync_playwright() as pw:
        f = Film(pw, serve())
        if what == "stills":
            t0 = time.time(); ims = [f.shot(float(t)) for t in rest]; print("s per frame", round((time.time() - t0) / len(ims), 2)); cols = 2 if len(ims) > 1 else 1; w = 960 if len(ims) > 1 else 1920; h = w * 9 // 16
            sheet = Image.new("RGB", (cols * w + (cols - 1) * 8, ((len(ims) + cols - 1) // cols) * (h + 8)), (128, 128, 128))
            for i, im in enumerate(ims): sheet.paste(im.resize((w, h), Image.LANCZOS), ((i % cols) * (w + 8), (i // cols) * (h + 8)))
            sheet.save(HERE + "/still.png")
        else:
            os.makedirs(HERE + "/out", exist_ok=True)
            for name, a, b in f.scenes:
                if rest and name not in rest: continue
                t0, tmp, done = time.time(), f"{HERE}/out/{name}.tmp.mp4", f"{HERE}/out/{name}.mp4"
                ff = subprocess.Popen(["ffmpeg", "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-", "-c:v", "libx264", "-crf", "14", "-preset", "veryfast", "-pix_fmt", "yuv420p", "-colorspace", "bt709", "-color_primaries", "bt709", "-color_trc", "bt709", "-vf", "scale=out_color_matrix=bt709:out_range=tv", tmp], stdin=subprocess.PIPE)
                for i in range(round(a * FPS), round(b * FPS)):
                    ff.stdin.write(np.asarray(f.shot(i / FPS)).tobytes())
                ff.stdin.close(); assert ff.wait() == 0; os.replace(tmp, done); print(name, round(time.time() - t0), "s", flush=True)
        print("errors:", f.errors[:5])
main()
