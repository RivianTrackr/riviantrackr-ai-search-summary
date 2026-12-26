#!/usr/bin/env python3
"""Turn Point to Point video transcripts into timestamped notes.

The notes file (data/p2p-sources.json) is what the Point to Point question box
reads, so answers can link the exact moment in a video. Each transcript is
read once by Claude, which keeps only what the video shows or says about
Point to Point, with the transcript time it happens at.

Run on the Mac with the youtube-autopilot venv (it has the anthropic SDK and
reads the API key from the same Keychain item):

    ~/Developer/youtube-autopilot/.venv/bin/python tools/p2p/build_sources.py

Drive notes Jose writes down after a drive (no video) go in tools/p2p/drives.json
by hand and are copied into the output as they are.

Only videos missing from the output, or whose transcript changed, are sent.
Pass --force to redo them all. Check the notes before shipping: transcripts are
automatic and words can be misheard.
"""
import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys

import anthropic

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
MANIFEST = HERE / "videos.json"
DRIVES = HERE / "drives.json"
OUT = ROOT / "data" / "p2p-sources.json"
WORK = pathlib.Path.home() / "Library/Application Support/youtube-autopilot/work"
MODEL = "claude-opus-5-5"

SYSTEM = """You read the transcript of one of Jose's RivianTrackr videos about Rivian Point to Point (P2P), Rivian's hands-free driving feature that follows the navigation route on city streets and highways. Jose is a Rivian owner in the early access program.

Write notes that a question box will answer owner questions from, such as "does it slow for speed bumps", "can it park" or "does it handle roundabouts". Each note is one moment or one fact.

Keep:
- What Point to Point did in a specific situation (speed humps, stop signs, roundabouts, merges, lane changes, right on red, U-turns, tolls, construction, emergency vehicles, school zones, parking lots and garages, speed limits, weather, lighting), and whether it handled it.
- Nudges and takeovers, and why.
- Facts Jose states about Point to Point: settings, how to start it, requirements, rollout, what it can't do, comparisons with Universal Hands-Free or Tesla FSD, his overall verdicts.
- Answers Jose gives to viewer questions about Point to Point.

Leave out: greetings, shirts, sponsors, chat that isn't about Point to Point, names of family or friends, where Jose lives, and anything you'd have to guess. The notes file is public.

Rules:
- t is the transcript timestamp of the line where the moment starts, copied exactly as it appears in the brackets.
- note is one or two plain sentences in Jose's first person voice, past tense for what happened ("It slowed almost to a stop for the speed hump."). Only what the transcript supports. Automatic transcripts mishear words, so fix an obvious mishearing (like "race speed humps" for "raised speed humps") but never invent detail.
- quote is a short exact phrase Jose said that backs the note, or an empty string.
- topic is two to four lowercase words naming the situation, reused across notes ("speed humps", "parking garage", "right on red").
- result: handled (P2P did it well), mixed (did it, with a problem), struggled (Jose nudged or took over, or it got it wrong), not_supported (P2P can't do it yet), info (a fact, setting or opinion, not a driving moment).
- No em dashes and no semicolons."""

SCHEMA = {
    "type": "object",
    "properties": {
        "notes": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "t": {"type": "string"},
                    "topic": {"type": "string"},
                    "note": {"type": "string"},
                    "quote": {"type": "string"},
                    "result": {"type": "string", "enum": ["handled", "mixed", "struggled", "not_supported", "info"]},
                },
                "required": ["t", "topic", "note", "quote", "result"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["notes"],
    "additionalProperties": False,
}

STAMP = re.compile(r"^\[(\d+):(\d\d):(\d\d)\]")


def secs(t):
    parts = [int(p) for p in t.strip().strip("[]").split(":")]
    total = 0
    for p in parts:
        total = total * 60 + p
    return total


def api_key():
    r = subprocess.run(
        ["/usr/bin/security", "find-generic-password", "-s", "youtube-autopilot", "-a", "anthropic", "-w"],
        capture_output=True, text=True,
    )
    return r.stdout.strip() or None


def notes_for(client, video, transcript):
    lines = [l for l in transcript.splitlines() if STAMP.match(l)]
    length = secs(STAMP.match(lines[-1]).group(0)) if lines else 0
    with client.beta.messages.stream(
        model=MODEL,
        max_tokens=32000,
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
        output_config={"effort": "high", "format": {"type": "json_schema", "schema": SCHEMA}},
        system=SYSTEM,
        messages=[{"role": "user", "content": (
            f"Video: {video['title']}\nRecorded: {video['date']}\nVehicle: {video['vehicle']}\n"
            f"Software: {video['software']}\n\nTranscript:\n{transcript}"
        )}],
    ) as stream:
        response = stream.get_final_message()
    if response.stop_reason != "end_turn":
        raise RuntimeError(f"{video['id']}: Claude stopped early ({response.stop_reason})")
    text = next(b.text for b in response.content if b.type == "text")
    notes = []
    for n in json.loads(text)["notes"]:
        s = secs(n["t"])
        if s < 0 or s > length + 5:
            print(f"  dropped a note at {n['t']}: outside the video", file=sys.stderr)
            continue
        notes.append({"s": s, "topic": n["topic"].strip(), "note": n["note"].strip(),
                      "quote": n["quote"].strip(), "result": n["result"]})
    notes.sort(key=lambda n: n["s"])
    return notes, length


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    manifest = json.loads(MANIFEST.read_text())
    old = {v["id"]: v for v in json.loads(OUT.read_text())["videos"]} if OUT.exists() else {}
    client = anthropic.Anthropic(api_key=api_key()) if api_key() else anthropic.Anthropic()

    videos = []
    for video in manifest["videos"]:
        transcript = (WORK / video["transcript"] / "transcript.txt").read_text()
        digest = hashlib.sha256(transcript.encode()).hexdigest()[:16]
        prev = old.get(video["id"])
        if prev and prev.get("transcript_hash") == digest and not args.force:
            videos.append({**prev, **{k: video[k] for k in ("title", "date", "kind", "vehicle", "software")}, "beta": video.get("beta", "")})
            print(f"{video['id']}: unchanged")
            continue
        print(f"{video['id']}: reading transcript")
        notes, length = notes_for(client, video, transcript)
        print(f"  {len(notes)} notes")
        videos.append({
            "id": video["id"], "title": video["title"], "date": video["date"], "kind": video["kind"],
            "vehicle": video["vehicle"], "software": video["software"], "beta": video.get("beta", ""), "length": length,
            "transcript_hash": digest, "notes": notes,
        })

    videos.sort(key=lambda v: v["date"])
    drives = json.loads(DRIVES.read_text())["drives"] if DRIVES.exists() else []
    drives.sort(key=lambda d: d["date"])
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps({"videos": videos, "drives": drives}, indent=1, ensure_ascii=False) + "\n")
    print(f"wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
