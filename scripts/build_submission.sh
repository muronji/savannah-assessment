#!/usr/bin/env bash
# Build the assessment submission package into ./submission/ (git-ignored).
#   - Word documents (.docx) from the Markdown docs, with Mermaid diagrams rendered to PNG
#   - REVIEW comments made VISIBLE (highlighted) so they can't be missed; delete them before submitting
#   - evidence.zip and source-code.zip built ONLY from git-tracked files (never .env, secrets/, rendered realm, caches)
# Tools run in pinned containers with no network: mermaid-cli 12.0.1, pandoc 3.14.0.
set -euo pipefail
cd "$(dirname "$0")/.."
MERMAID="minlag/mermaid-cli:12.0.1@sha256:18938e53497376d524e04b1fc0bf7b6d61a491ce9ff7032bb2855d57155acb10"
PANDOC="pandoc/core:3.14.0@sha256:f6c6e92d8b150cc1e106e0fbdf2697dea179c737c99c8dbf36caa907b7ba7e73"
OUT=submission
BUILD="$OUT/.build"
rm -rf -- "${OUT:?}"
mkdir -p "$BUILD" "$OUT/supporting" "$OUT/not-for-submission"

docs=(
  "ASSESSMENT_RESPONSES:01-Assessment-Responses:SIL Information Security Analyst Assessment: Responses"
  "ARCHITECTURE:02-Architecture:Architecture and Diagrams"
  "SECURITY_FINDINGS:supporting/Security-Findings:Security Findings Register"
  "TEST_RESULTS:supporting/Test-Results:Test Results"
  "DECISIONS:supporting/Decisions:Design Decisions"
  "REVIEW_NOTES:not-for-submission/Review-Notes:Review Notes (not for submission)"
)

for entry in "${docs[@]}"; do
  IFS=: read -r src dst title <<<"$entry"
  # 1. Make REVIEW comments visible; drop other HTML comments (pandoc would drop them silently anyway).
  python3 - "documentation/$src.md" "$BUILD/$src.md" <<'PY'
import re, sys
s = open(sys.argv[1], encoding="utf-8").read()
s = re.sub(r"<!--\s*REVIEW:(.*?)-->",
           lambda m: "\n**[REVIEW, delete before submitting: " + " ".join(m.group(1).split()) + "]**\n", s, flags=re.S)
s = re.sub(r"<!--.*?-->", "", s, flags=re.S)
# relative links to other Markdown docs don't work in Word: keep the text, drop the link
s = re.sub(r"\[([^\]]+)\]\((?!https?://)[^)]+\.md[^)]*\)", r"\1", s)
open(sys.argv[2], "w", encoding="utf-8").write(s)
PY
  # 2. Render Mermaid blocks to PNG (mmdc rewrites the Markdown with image links).
  if grep -q '```mermaid' "$BUILD/$src.md"; then
    docker run --rm --network none -u "$(id -u):$(id -g)" -v "$PWD/$BUILD":/data "$MERMAID" \
      -i "/data/$src.md" -o "/data/$src.rendered.md" -e png -s 2 -b white -q
  else
    cp "$BUILD/$src.md" "$BUILD/$src.rendered.md"
  fi
  # 3. Convert to Word.
  docker run --rm --network none -u "$(id -u):$(id -g)" -v "$PWD/$BUILD":/data -v "$PWD/$OUT":/out "$PANDOC" \
    "/data/$src.rendered.md" --from gfm --resource-path=/data --metadata "title=$title" --toc --toc-depth=2 \
    -o "/out/$dst.docx"
  echo "built $OUT/$dst.docx"
done

# 4. Zips from git-tracked files only (working-tree versions, so pending doc edits are included).
python3 - "$OUT" <<'PY'
import subprocess, sys, zipfile, os
out = sys.argv[1]
files = subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=True).stdout.decode().split("\0")
files = [f for f in files if f and os.path.isfile(f)]
with zipfile.ZipFile(f"{out}/evidence.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for f in files:
        if f.startswith("evidence/"): z.write(f)
with zipfile.ZipFile(f"{out}/source-code.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for f in files: z.write(f, f"savannah-assessment/{f}")
print(f"built {out}/evidence.zip and {out}/source-code.zip ({len(files)} tracked files)")
PY
rm -rf -- "${BUILD:?}"
