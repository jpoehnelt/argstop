# Record with:
#   ./tools/record-demo.sh openshell

Output docs/assets/argstop-openshell-demo.gif

Set Shell "bash"
Set FontSize 17
Set LineHeight 1.28
Set Width 1040
Set Height 740
Set Padding 20
Set Framerate 15
Set TypingSpeed 48ms
Set Theme { "name": "argstop", "black": "#0b1117", "red": "#f87171", "green": "#2dd4bf", "yellow": "#fbbf24", "blue": "#60a5fa", "magenta": "#c084fc", "cyan": "#22d3ee", "white": "#e2e8f0", "brightBlack": "#64748b", "brightRed": "#fca5a5", "brightGreen": "#5eead4", "brightYellow": "#fde68a", "brightBlue": "#93c5fd", "brightMagenta": "#d8b4fe", "brightCyan": "#67e8f9", "brightWhite": "#f8fafc", "background": "#0b1117", "foreground": "#e2e8f0", "selection": "#1e293b", "cursor": "#14b8a6" }

Hide
Type@0ms `"$AM_DEMO_DIR/say" "STEP 1/3" "Derive & lint OpenShell policy" "Compile git, gh, and kubectl contracts + approval socket into one OpenShell YAML."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" kill-server 2>/dev/null || true; tmux -L "$AM_DEMO_TMUX" -f /dev/null new-session -d -s demo -c "$AM_DEMO_DIR" "python3 $AM_CAPTION_BAR $AM_DEMO_DIR/caption.json"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" set -g default-command "bash --norc --noprofile"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" set -g status off`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" set -g pane-border-status top`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" set -g pane-border-style "fg=#334155"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" set -g pane-active-border-style "fg=#14b8a6"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" set -g pane-border-format "#{?pane_active, #[fg=#2dd4bf#,bold]#{pane_title}#[default] , #[fg=#64748b]#{pane_title}#[default] }"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" split-window -v -t demo:0.0 -c "$AM_DEMO_DIR"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" resize-pane -t demo:0.0 -y 2`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" respawn-pane -k -t demo:0.1 "docker run --rm -it --name $AM_DEMO_CNAME $AM_DEMO_IMAGE bash --norc --noprofile"`
Enter
Type@0ms `for _ in $(seq 1 50); do [ "$(docker inspect -f '{{.State.Running}}' "$AM_DEMO_CNAME" 2>/dev/null)" = "true" ] && break; sleep 0.1; done`
Enter
Sleep 350ms
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.1 -l "set -o pipefail && export PS1='\[\033[1;32m\]openshell$\[\033[0m\] '" && tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.1 Enter`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.0 -T "ARGSTOP + NVIDIA OPENSHELL · Z3 proofs & runtime monitor"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.1 -T "LINUX CONTAINER · openshell 0.1.13 + openshell-prover + argstop"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.1 "clear" Enter`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.1`
Enter
Sleep 350ms
Type@0ms `tmux -L "$AM_DEMO_TMUX" attach -t demo`
Enter
Sleep 450ms
Show

# Stage 1: Derive and lint merged OpenShell blueprint policy
Sleep 2000ms
Type "openshell --version && openshell-prover --version"
Enter
Sleep 2200ms
Type "argstop policy derive --target openshell --tools git,gh,kubectl --approval-socket /run/argstop/approval.sock > blueprint.yaml"
Enter
Sleep 2200ms
Type "openshell policy lint blueprint.yaml"
Enter
Sleep 2200ms
Type `grep -E 'approval\.sock|github\.com' blueprint.yaml | head -n 5`
Enter
Sleep 4000ms

# Stage 2a: Valid policy passes Z3 containment proof
Hide
Ctrl+B
Type@0ms "d"
Sleep 150ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 2/3" "Z3 proves boundary containment" "Checking the derived blueprint stays strictly inside org-boundary.openshell.yaml."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.1 "clear" Enter`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" attach -t demo`
Enter
Sleep 300ms
Show

Sleep 2000ms
Type `openshell-prover check blueprint.yaml --boundary policies/org-boundary.openshell.yaml -o json | jq -c '{result}'`
Enter
Sleep 2200ms
Type `echo "exit=$?"`
Enter
Sleep 2200ms

# Stage 2b: Tampered exfiltration policy rejected by Z3
Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 2/3" "Tampered policy rejected (Z3)" "Adding evil.example.com:443 fails the proof with exceeds_boundary (exit 1)."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" attach -t demo`
Enter
Sleep 250ms
Show

Sleep 2000ms
Type "diff -u blueprint.yaml evil-blueprint.yaml | tail -n 8"
Enter
Sleep 2200ms
Type `openshell-prover check evil-blueprint.yaml --boundary policies/org-boundary.openshell.yaml -o json | jq -c '{result}'`
Enter
Sleep 2200ms
Type `echo "exit=$?"`
Enter
Sleep 4000ms

# Stage 3a: Clean mediated telemetry passes
Hide
Ctrl+B
Type@0ms "d"
Sleep 150ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 3/3" "Mediated telemetry passes" "Observed process and network events match the signed git push intent (0 issues)."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.1 "clear" Enter`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" attach -t demo`
Enter
Sleep 300ms
Show

Sleep 2000ms
Type `argstop attest monitor --intents-dir intents --observer-log clean.ndjson | jq -c '{status, violations: (.violations | length)}'`
Enter
Sleep 2200ms
Type `echo "exit=$?"`
Enter
Sleep 2200ms

# Stage 3b: Unmediated /usr/bin/git bypass caught
Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 3/3" "Unmediated bypass caught" "Direct /usr/bin/git call without an intent triggers violations_detected (exit 1)."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" attach -t demo`
Enter
Sleep 250ms
Show

Sleep 2000ms
Type "cat unmediated.ndjson"
Enter
Sleep 2200ms
Type `argstop attest monitor --intents-dir intents --observer-log unmediated.ndjson | jq -c '{status, type: .violations[0].type, binary: .violations[0].binary}'`
Enter
Sleep 2200ms
Type `echo "exit=$?"`
Enter
Sleep 4500ms

Hide
Ctrl+B
Type@0ms "d"
Sleep 150ms
Type@0ms `tmux -L "$AM_DEMO_TMUX" kill-server 2>/dev/null || true`
Enter
