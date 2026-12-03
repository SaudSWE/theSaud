#!/bin/bash
# Live check: is each feature active right now? READ-ONLY - changes nothing.
# Run on the Pi:  bash ~/check_features.sh
R="root@192.168.8.1"
ok()   { printf "  \033[32mACTIVE\033[0m   %s\n" "$1"; }
bad()  { printf "  \033[31mOFF\033[0m      %s\n" "$1"; }
info() { printf "           %s\n" "$1"; }
rsh()  { ssh -o BatchMode=yes -o ConnectTimeout=5 "$R" "$1" 2>/dev/null; }
svc()  { systemctl is-active --quiet "$1"; }

echo "StreamWatch feature check  $(date '+%Y-%m-%d %H:%M:%S')"
SW=$(rsh 'pgrep -af streamwatch_v12 | grep -v pgrep')
has() { echo "$SW" | grep -q -- "$1"; }

echo; echo "01 Intruder detection"
[ -n "$SW" ] && ok "StreamWatch running on the router" || bad "StreamWatch NOT running on the router"
GATE=$(rsh 'iptables -S FORWARD | grep -c SW_GATE')
[ "${GATE:-0}" -gt 0 ] && ok "approval gate (SW_GATE) installed" || bad "approval gate not installed"
info "allow list: $(rsh 'grep -c "^[0-9a-fA-F]" /etc/streamwatch/allow.txt') devices, deny list: $(rsh 'grep -c "^[0-9a-fA-F]" /etc/streamwatch/deny.txt') devices"

echo; echo "02 Bandwidth management"
[ -n "$SW" ] && ok "throttle()/limit() available (StreamWatch running)" || bad "needs StreamWatch running"
info "active throttles: $(rsh 'cat /root/.streamwatch_throttles.json 2>/dev/null' | grep -o '"[0-9.]*": *{' | wc -l), data caps: $(rsh 'cat /root/.streamwatch_quotas.json 2>/dev/null' | grep -o '"[0-9.]*": *{' | wc -l)"

echo; echo "03 Location tracking"
svc mesh-tracker && ok "mesh-tracker service running" || bad "mesh-tracker service not running"
EV=~/mesh_tracker/tracker_events.csv
if [ -f "$EV" ]; then
  AGE=$(( $(date +%s) - $(stat -c %Y "$EV") ))
  [ "$AGE" -lt 600 ] && ok "tracker events updated ${AGE}s ago" || bad "no tracker events for ${AGE}s"
fi
curl -s -o /dev/null -m 5 -w "%{http_code}" http://127.0.0.1:8090 | grep -q "^[23]" && ok "live map answering on port 8090" || bad "live map not answering on port 8090"

echo; echo "04 Unified network access (mesh)"
for ip in 1 2 3; do
  S=$(ssh -o BatchMode=yes -o ConnectTimeout=5 root@192.168.8.$ip "uci show wireless | grep -E 'mesh_id' | head -1 | cut -d= -f2" 2>/dev/null)
  [ -n "$S" ] && ok "192.168.8.$ip in mesh $S" || bad "192.168.8.$ip unreachable or no mesh"
done

echo; echo "05 Remote access"
svc ngrok && ok "ngrok service running" || bad "ngrok service not running"
svc ttyd && ok "web terminal (ttyd) running" || bad "web terminal (ttyd) not running"
curl -s -m 5 http://127.0.0.1:4040/api/tunnels | grep -q public_url && ok "ngrok tunnel online (link: run the PDF command to see it)" || bad "no ngrok tunnel online"

echo; echo "06 Email-based control"
has "--accept-commands" && ok "email commands accepted" || bad "--accept-commands not on"

echo; echo "07 No client software"
ok "nothing installed on devices (by design)"

echo; echo "09 Network reports"
svc streamwatch-report.timer && ok "nightly report timer on" || bad "nightly report timer off"
info "$(systemctl list-timers streamwatch-report.timer --no-pager 2>/dev/null | sed -n 2p | awk '{print "next run: "$1" "$2" "$3}')"
has "--usage-report" && ok "hourly usage report on (router)" || info "hourly usage report off (optional)"

echo; echo "10 On-device offline AI"
svc ollama && ok "local AI model (ollama) running" || bad "ollama not running"
[ -f ~/theSaud/eagle_eye.py ] && ok "Eagle-Eye model present (~/theSaud/eagle_eye.py)" || info "Eagle-Eye not in ~/theSaud on this branch"

echo; echo "11 Fault detection"
if [ -n "$SW" ] && ! has "--no-detect"; then ok "outage + missing-device detection on"; else bad "detection off"; fi
info "last health event: $(rsh 'tail -1 /root/.streamwatch_health.log 2>/dev/null' | cut -c1-110)"

echo; echo "12 Historical analysis"
svc mesh-recorder && ok "mesh-recorder service running" || bad "mesh-recorder not running"
F=~/mesh_records/records_$(date +%F).csv
[ -f "$F" ] && ok "today's record file: $(du -h "$F" | cut -f1), $(wc -l < "$F") rows" || bad "no record file for today"

echo; echo "13 Network speed analysis"
has "--speed-report" && ok "speed report on" || bad "--speed-report not on"
has "--speed-latency-only" && info "latency only (no download test)"

echo; echo "Done. Nothing was changed."
