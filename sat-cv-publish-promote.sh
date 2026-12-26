#!/usr/bin/env bash
# sat-cv-publish-promote.sh
# Publish and/or promote selected Red Hat Satellite content views, with status
# in console, log file, CSV report, exit code and (optionally) a Teams channel.
#
# Run on the Satellite server or any host with hammer configured:
#   ~/.hammer/cli.modules.d/foreman.yml  (username/password or PAT, chmod 600)
#
# Examples
#   ./sat-cv-publish-promote.sh -o "MyOrg" -c "cv-rhel8,cv-rhel9" -m both -e Dev -d "CHG0012345"
#   ./sat-cv-publish-promote.sh -o "MyOrg" -f cvs.txt -m promote -e Test
#   ./sat-cv-publish-promote.sh -o "MyOrg" -f cvs.txt -m publish -n      # dry run
#
# Teams: create a "Post to a channel when a webhook request is received" workflow
# (Teams > Workflows) and export its URL:  export TEAMS_WEBHOOK_URL='https://...'
set -uo pipefail

ORG=""; ENVIRONMENT=""; CVLIST=""; CVFILE=""; MODE="both"; DESC=""; DRY=0
WEBHOOK="${TEAMS_WEBHOOK_URL:-}"
LOGDIR="${LOGDIR:-/var/log/sat-cv}"

usage() {
  cat <<EOF
Usage: $0 -o ORG (-c cv1,cv2 | -f file) [-m publish|promote|both] [-e ENV] [-d DESC] [-n] [-w WEBHOOK]
  -o  Organization name
  -c  Comma-separated content view names
  -f  File with one content view name per line (# comments allowed)
  -m  publish | promote | both (default both). 'promote' uses each CV's latest version
  -e  Target lifecycle environment (required for promote/both)
  -d  Version description (default: timestamp + user)
  -n  Dry run: show what would happen, change nothing
  -w  Teams workflow webhook URL (or env TEAMS_WEBHOOK_URL)
EOF
  exit 2
}

while getopts "o:c:f:m:e:d:nw:h" opt; do
  case "$opt" in
    o) ORG="$OPTARG" ;;  c) CVLIST="$OPTARG" ;;  f) CVFILE="$OPTARG" ;;
    m) MODE="$OPTARG" ;; e) ENVIRONMENT="$OPTARG" ;; d) DESC="$OPTARG" ;;
    n) DRY=1 ;;          w) WEBHOOK="$OPTARG" ;;  *) usage ;;
  esac
done

[[ -n "$ORG" ]] || usage
[[ "$MODE" =~ ^(publish|promote|both)$ ]] || usage
[[ "$MODE" == "publish" || -n "$ENVIRONMENT" ]] || { echo "ERROR: -e is required for $MODE" >&2; exit 2; }
command -v hammer >/dev/null || { echo "ERROR: hammer not found" >&2; exit 2; }

# ---- collect the CV names -------------------------------------------------
declare -a SELECTED=()
if [[ -n "$CVFILE" ]]; then
  while IFS= read -r line; do
    line="${line%%#*}"; line="$(echo "$line" | xargs)"
    [[ -n "$line" ]] && SELECTED+=("$line")
  done < "$CVFILE"
fi
if [[ -n "$CVLIST" ]]; then
  IFS=',' read -r -a _tmp <<< "$CVLIST"
  for c in "${_tmp[@]}"; do c="$(echo "$c" | xargs)"; [[ -n "$c" ]] && SELECTED+=("$c"); done
fi
[[ ${#SELECTED[@]} -gt 0 ]] || { echo "ERROR: no content views given" >&2; exit 2; }

# ---- single instance, logging ---------------------------------------------
mkdir -p "$LOGDIR" 2>/dev/null || LOGDIR="/tmp/sat-cv"; mkdir -p "$LOGDIR"
exec 9>"$LOGDIR/.lock"
flock -n 9 || { echo "ERROR: another run is in progress" >&2; exit 3; }
TS="$(date +%Y%m%d-%H%M%S)"
LOG="$LOGDIR/run-$TS.log"
REPORT="$LOGDIR/report-$TS.csv"
exec > >(tee -a "$LOG") 2>&1

[[ -n "$DESC" ]] || DESC="Automated $MODE $(date '+%F %H:%M') by ${SUDO_USER:-${USER:-$(id -un)}}"
echo "== $(date '+%F %T') org='$ORG' mode=$MODE env='${ENVIRONMENT:-n/a}' dry_run=$DRY"
echo "== log: $LOG"
echo "content_view,type,action,status,version,seconds,detail" > "$REPORT"

# ---- order: component CVs first, composite CVs last ------------------------
COMPOSITES="$(hammer --csv --no-headers content-view list --organization "$ORG" 2>/dev/null \
              | awk -F, 'tolower($4)=="yes"||tolower($4)=="true"{print $2}')"
declare -a COMPONENT_CVS=() COMPOSITE_CVS=()
for cv in "${SELECTED[@]}"; do
  if grep -qxF "$cv" <<< "$COMPOSITES"; then COMPOSITE_CVS+=("$cv"); else COMPONENT_CVS+=("$cv"); fi
done
ORDERED=("${COMPONENT_CVS[@]}" "${COMPOSITE_CVS[@]}")
is_composite() { grep -qxF "$1" <<< "$COMPOSITES" && echo composite || echo standard; }

latest_version() {   # highest version id -> prints its version number
  hammer --csv --no-headers content-view version list --organization "$ORG" --content-view "$1" 2>/dev/null \
    | awk -F, '{print $1","$3}' | sort -t, -k1,1n | tail -1 | cut -d, -f2
}

FAILS=0
record() { # cv type action status version seconds detail
  local d="${7//\"/\'}"; d="${d//$'\n'/ }"
  echo "$1,$2,$3,$4,$5,$6,\"${d:0:300}\"" >> "$REPORT"
  [[ "$4" == "FAILED" ]] && FAILS=$((FAILS+1))
  printf '%-40s %-9s %-8s %-8s v%-8s %4ss  %s\n' "$1" "$2" "$3" "$4" "${5:--}" "$6" "${d:0:120}"
}

run_step() { # cv action -> sets STEP_STATUS/STEP_DETAIL/STEP_SECS; uses hammer's own task wait
  local cv="$1" action="$2" start=$SECONDS out rc
  if (( DRY )); then STEP_STATUS="DRYRUN"; STEP_DETAIL="would $action"; STEP_SECS=0; return 0; fi
  if [[ "$action" == "publish" ]]; then
    out=$(hammer content-view publish --organization "$ORG" --name "$cv" --description "$DESC" 2>&1); rc=$?
  else
    out=$(hammer content-view version promote --organization "$ORG" --content-view "$cv" \
            --version "$VERSION" --to-lifecycle-environment "$ENVIRONMENT" 2>&1); rc=$?
  fi
  STEP_SECS=$((SECONDS-start))
  if (( rc == 0 )); then STEP_STATUS="OK"; STEP_DETAIL="$(tail -n1 <<< "$out")"
  else STEP_STATUS="FAILED"; STEP_DETAIL="$(tail -n3 <<< "$out" | tr '\n' ' ')"; fi
  echo "---- $cv $action rc=$rc"; echo "$out" >> "$LOG.detail"
  return $rc
}

# ---- main loop: strictly sequential ----------------------------------------
for cv in "${ORDERED[@]}"; do
  type="$(is_composite "$cv")"; VERSION=""
  if [[ "$MODE" == "publish" || "$MODE" == "both" ]]; then
    run_step "$cv" publish; pub_rc=$?
    (( pub_rc == 0 )) && VERSION="$(latest_version "$cv")"
    record "$cv" "$type" publish "$STEP_STATUS" "$VERSION" "$STEP_SECS" "$STEP_DETAIL"
    (( pub_rc != 0 )) && continue          # do not promote an unpublished CV
  fi
  if [[ "$MODE" == "promote" || "$MODE" == "both" ]]; then
    [[ -n "$VERSION" ]] || VERSION="$(latest_version "$cv")"
    if [[ -z "$VERSION" ]]; then
      record "$cv" "$type" promote FAILED "" 0 "no version found"; continue
    fi
    run_step "$cv" promote
    record "$cv" "$type" promote "$STEP_STATUS" "$VERSION" "$STEP_SECS" "$STEP_DETAIL"
  fi
done

TOTAL=$(( $(wc -l < "$REPORT") - 1 ))
echo "== finished: $TOTAL step(s), $FAILS failed. report: $REPORT"

# ---- Teams notification -----------------------------------------------------
if [[ -n "$WEBHOOK" ]] && (( DRY == 0 )); then
  python3 - "$REPORT" "$WEBHOOK" "$ORG" "$MODE" "$ENVIRONMENT" "$FAILS" "$(hostname -s)" <<'PY'
import csv, json, sys, urllib.request
report, url, org, mode, env, fails, host = sys.argv[1:8]
rows = list(csv.DictReader(open(report)))
icon = "❌" if int(fails) else "✅"
body = [{"type": "TextBlock", "weight": "Bolder", "size": "Medium", "wrap": True,
         "text": f"{icon} Satellite content views: {mode}" + (f" → {env}" if env else "")},
        {"type": "TextBlock", "isSubtle": True, "wrap": True,
         "text": f"Org: {org} | Host: {host} | {len(rows)} step(s), {fails} failed"}]
for r in rows:
    ok = r["status"] in ("OK", "DRYRUN")
    body.append({"type": "TextBlock", "wrap": True, "spacing": "Small",
                 "text": f"{'✅' if ok else '❌'} **{r['content_view']}** ({r['type']}) {r['action']}: "
                         f"{r['status']} v{r['version'] or '-'} in {r['seconds']}s"
                         + ("" if ok else f" — {r['detail']}")})
card = {"type": "message", "attachments": [{
    "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None,
    "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard", "version": "1.4", "body": body}}]}
req = urllib.request.Request(url, json.dumps(card).encode(), {"Content-Type": "application/json"})
try:
    urllib.request.urlopen(req, timeout=30)
except Exception as e:
    print("Teams notification failed:", e)
PY
fi

exit $(( FAILS > 0 ? 1 : 0 ))
