"""Generate scene background images with Runware (FLUX.1 schnell)."""
import os, sys, uuid, pathlib, requests

ROOT = pathlib.Path(__file__).parent
env = dict(l.split("=", 1) for l in (ROOT / ".env").read_text().split() if "=" in l)
KEY = env["RUNWARE_API_KEY"]
OUT = ROOT / "build" / "img"
OUT.mkdir(parents=True, exist_ok=True)

STYLE = ("cinematic digital illustration, dark navy and teal palette with subtle amber accents, "
         "soft volumetric light, clean composition, lots of negative space, no text, no letters, no logos")
PROMPTS = {
    "title": "abstract cyber security network of glowing nodes and data streams flowing into a funnel, " + STYLE,
    "problem": "a tired security analyst at a desk at night buried under tall stacks of paper reports and glowing monitors, " + STYLE,
    "tricks": "a large magnifying glass hovering over glowing lines of abstract code and document text, highlighting fragments, " + STYLE,
    "outro": "a calm shield made of light protecting a city skyline of servers at dawn, " + STYLE,
}

only = sys.argv[1:] or list(PROMPTS)
for name in only:
    task = {
        "taskType": "imageInference", "taskUUID": str(uuid.uuid4()),
        "positivePrompt": PROMPTS[name], "model": "runware:100@1",
        "width": 1920, "height": 1088, "steps": 4, "numberResults": 1,
        "outputType": "URL", "outputFormat": "PNG", "includeCost": True,
    }
    r = requests.post("https://api.runware.ai/v1", json=[task],
                      headers={"Authorization": f"Bearer {KEY}"}, timeout=120)
    data = r.json()
    if "errors" in data or r.status_code != 200:
        sys.exit(f"{name}: {r.status_code} {data}")
    res = data["data"][0]
    img = requests.get(res["imageURL"], timeout=120).content
    (OUT / f"{name}.png").write_bytes(img)
    print(name, "ok, cost:", res.get("cost"))
