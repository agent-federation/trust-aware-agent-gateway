#!/usr/bin/env bash
# Build the submission video from captured frames + ElevenLabs voice.
#
#   1. bun capture.mjs                 — frames into video/frames/<seg>/
#   2. ElevenLabs: one mp3 per segment into video/voice/<seg>.mp3
#      (text for each segment is narration.json .voice; settings in README.md)
#   3. bash build.sh                   — out/gateway-submission.mp4
#
# Segments without a voice file are still rendered (silent), so the picture
# pipeline can be validated before the voice is recorded.
set -euo pipefail
cd "$(dirname "$0")"

FPS=$(python3 -c 'import json;print(json.load(open("narration.json"))["fps"])')
W=$(python3 -c 'import json;print(json.load(open("narration.json"))["width"])')
H=$(python3 -c 'import json;print(json.load(open("narration.json"))["height"])')
mkdir -p out .tmp

segment() { # $1 = id, $2 = duration
  local id="$1" dur="$2" frames_dir="frames/$1"
  local seg_mp4="out/seg-$1.mp4"

  if [ -d "$frames_dir" ] && ls "$frames_dir"/f*.jpg >/dev/null 2>&1; then
    # Slide segment: frames are already the animation; encode at the capture rate.
    ffmpeg -y -nostdin -loglevel error -framerate "$FPS" -i "$frames_dir/f%05d.jpg" \
      -vf "scale=$W:$H" -c:v libx264 -preset medium -crf 20 -pix_fmt yuv420p "$seg_mp4"
  elif [ -d "$frames_dir" ] && ls "$frames_dir"/key*.jpg >/dev/null 2>&1; then
    # Site segment: stills with a slow Ken Burns zoom. The segment duration is
    # split across the captured keys; each becomes a zoompan clip, then concat.
    local keys=("$frames_dir"/key*.jpg)
    local n=${#keys[@]}
    local per
    per=$(python3 -c "print(max(3.0, round($dur/$n, 2)))")
    : > .tmp/concat-$1.txt
    local i=0
    for key in "${keys[@]}"; do
      local clip=".tmp/pan-$1-$i.mp4"
      local frames
      frames=$(python3 -c "print(int(round($per*$FPS)))")
      ffmpeg -y -nostdin -loglevel error -loop 1 -framerate "$FPS" -i "$key" -vf \
        "scale=${W}x${H},zoompan=z='min(zoom+0.0009,1.14)':d=$frames:x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':s=${W}x${H}:fps=$FPS" \
        -t "$per" -c:v libx264 -preset medium -crf 20 -pix_fmt yuv420p "$clip"
      echo "file '$PWD/$clip'" >> ".tmp/concat-$1.txt"
      i=$((i + 1))
    done
    ffmpeg -y -nostdin -loglevel error -f concat -safe 0 -i ".tmp/concat-$1.txt" -c copy "$seg_mp4"
  else
    echo "skip $id (no frames in $frames_dir)" >&2
    return 0
  fi

  # Voice: mux when the mp3 exists; pad with silence up to the segment duration
  # so the picture timeline stays exact regardless of narration length.
  local voice="voice/$1.mp3"
  if [ -f "$voice" ]; then
    local voiced=".tmp/voiced-$1.mp4"
    ffmpeg -y -nostdin -loglevel error -i "$seg_mp4" -i "$voice" \
      -af "apad=pad_dur=$dur" -t "$dur" \
      -map 0:v:0 -map 1:a:0 -c:v copy -c:a aac -b:a 160k "$voiced"
    mv "$voiced" "$seg_mp4"
  else
    echo "no voice for $id yet — segment stays silent" >&2
  fi
}

# Per-segment pass, in narration order
python3 - <<'SEG' > .tmp/segments.txt
import json
for s in json.load(open("narration.json"))["segments"]:
    print(s["id"], s["duration_s"], sep="\t")
SEG
while IFS=$'\t' read -r id dur; do
  segment "$id" "$dur"
done < .tmp/segments.txt

# Final concat in narration order (only segments that produced a file)
python3 - <<'PY'
import json, os
plan = json.load(open("narration.json"))
lines = ["file '" + os.path.abspath("out/seg-%s.mp4" % s["id"]) + "'" for s in plan["segments"] if os.path.exists("out/seg-%s.mp4" % s["id"])]
open(".tmp/final.txt", "w").write("\n".join(lines) + "\n")
PY
ffmpeg -y -nostdin -loglevel error -f concat -safe 0 -i .tmp/final.txt -c copy out/gateway-submission.mp4
echo "duration: $(ffprobe -v error -show_entries format=duration -of csv=p=0 out/gateway-submission.mp4)s"
echo "OK: out/gateway-submission.mp4"
