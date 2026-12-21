# Record the LIVE lab walkthrough with VHS (https://github.com/charmbracelet/vhs):
#
#   # lab up per docs/m1-sof-elk-attach.md (SOF-ELK tunnel + live broker), then from the repo root:
#   vhs docs/live-lab.tape                       # writes docs/live-lab.gif
#
# This cannot run in CI: it needs the M1 lab (a SOF-ELK VM, the tunnel, a live broker).
# VHS types the command into a real shell and records the actual output — every
# step hits live SOF-ELK; only step 6 replays recorded model runs (and says so).

Output docs/live-lab.gif

Set Shell bash
Set FontSize 14
Set Width 1440
Set Height 720
Set Theme "Dracula"
Set TypingSpeed 30ms
Set Padding 18

Hide
Type "source .venv/bin/activate && export ES_URL=http://localhost:19200 BROKER_URL=http://localhost:18080 && export PS1='$ ' && clear"
Enter
Sleep 1s
Show

Type "# Vantage on a live SOF-ELK evidence lake: broker-governed AI analyst"
Enter
Sleep 1s
Type "./scripts/live_lab_demo.sh"
Enter
Sleep 9s
