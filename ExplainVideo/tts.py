"""Narrate each scene of script.md with ElevenLabs (with word timestamps)."""
import base64, json, pathlib, re, sys, requests

ROOT = pathlib.Path(__file__).parent
env = dict(l.split("=", 1) for l in (ROOT / ".env").read_text().split() if "=" in l)
KEY = env["ELEVENLABS_API_KEY"]
VOICE = "JBFqnCBsd6RMkjVDRZzb"  # "George" premade narrator voice
OUT = ROOT / "build" / "audio"
OUT.mkdir(parents=True, exist_ok=True)

# Spoken-form fixes (the on-screen text keeps the written form)
SAY = {"1.1.3.0": "one point one point three point zero", "CTI-Extractor": "C T I Extractor"}


def scenes():
    text = (ROOT / "script.md").read_text(encoding="utf-8")
    for m in re.finditer(r"^## (\d+)\..*?\n(.+?)(?=\n## |\Z)", text, re.S | re.M):
        body = " ".join(m.group(2).split())
        for k, v in SAY.items():
            body = body.replace(k, v)
        yield int(m.group(1)), body


only = {int(a) for a in sys.argv[1:]}
for n, body in scenes():
    if only and n not in only:
        continue
    r = requests.post(
        f"https://api.elevenlabs.io/v1/text-to-speech/{VOICE}/with-timestamps?output_format=mp3_44100_128",
        headers={"xi-api-key": KEY},
        json={"text": body, "model_id": "eleven_multilingual_v2",
              "voice_settings": {"stability": 0.5, "similarity_boost": 0.75, "style": 0.15}},
        timeout=300)
    if r.status_code != 200:
        sys.exit(f"scene {n}: {r.status_code} {r.text[:400]}")
    d = r.json()
    (OUT / f"s{n}.mp3").write_bytes(base64.b64decode(d["audio_base64"]))
    (OUT / f"s{n}.json").write_text(json.dumps({"text": body, "alignment": d["alignment"]}))
    print(f"scene {n}: {len(body)} chars, {d['alignment']['character_end_times_seconds'][-1]:.1f}s")
