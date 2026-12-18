# Generate the demo GIF deterministically with VHS (https://github.com/charmbracelet/vhs):
#
#   pip install -r broker/requirements.txt      # one-time, so the broker can start
#   vhs docs/demo.tape                           # writes docs/demo.gif
#
# Run from the repo root. VHS types the command into a real shell and records the
# actual output of scripts/demo.sh — no faking.

Output docs/demo.gif

Set Shell bash
Set FontSize 15
Set Width 1200
Set Height 860
Set Theme "Dracula"
Set TypingSpeed 25ms
Set Padding 18

Type "./scripts/demo.sh"
Enter
Sleep 18s
