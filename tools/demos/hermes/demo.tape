# Record with:
#   ./tools/record-demo.sh hermes

Output docs/assets/argstop-hermes-demo.gif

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
Type@0ms `"$AM_DEMO_DIR/say" "STEP 1/3" "Hermes SandboxedShell safe read" "Shims survive Hermes bash -l login-shell PATH resets. Safe read runs cleanly."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" kill-server 2>/dev/null || true; tmux -L "$AM_DEMO_TMUX" -f /dev/null new-session -d -s demo -c "$AM_DEMO_DIR"`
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
Type@0ms `tmux -L "$AM_DEMO_TMUX" split-window -v -l 10 -t demo:0.1 -c "$AM_DEMO_DIR"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" respawn-pane -k -t demo:0.0 "python3 $AM_CAPTION_BAR $AM_DEMO_DIR/caption.json"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" resize-pane -t demo:0.0 -y 2`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" resize-pane -t demo:0.2 -y 10`
Enter
Sleep 200ms
Type@0ms `tmux -L "$AM_DEMO_TMUX" respawn-pane -k -t demo:0.1 "docker run --rm -it --name $AM_DEMO_CNAME -v $AM_DEMO_VOL:/run/argstop $AM_DEMO_IMAGE bash --norc --noprofile"`
Enter
Type@0ms `for _ in $(seq 1 50); do [ "$(docker inspect -f '{{.State.Running}}' "$AM_DEMO_CNAME" 2>/dev/null)" = "true" ] && break; sleep 0.1; done`
Enter
Sleep 350ms
Type@0ms `docker exec "$AM_DEMO_CNAME" sh -c 'mkdir -p /sandbox/repo && cd /sandbox/repo && /usr/bin/git init -q -b main && /usr/bin/git config core.hooksPath /dev/null && /usr/bin/git config user.name Demo && /usr/bin/git config user.email demo@example.invalid && echo "fn main() {}" > main.rs && echo "temp" > temp.txt && /usr/bin/git add main.rs temp.txt && /usr/bin/git commit -qm "init" && echo "// draft" > draft.rs'`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.1 -l "cd /sandbox/repo && export PS1='\[\033[1;32m\]hermes$\[\033[0m\] '" && tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.1 Enter`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" respawn-pane -k -t demo:0.2 -c "$AM_DEMO_DIR" "bash --norc --noprofile"`
Enter
Sleep 200ms
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 -l "export PORT=$AM_DEMO_BRIDGE_PORT ARGSTOP_WEBHOOK_TOKEN=$AM_DEMO_WEBHOOK_TOKEN AM_DEMO_REPO_ROOT=$AM_DEMO_REPO_ROOT PS1='\[\033[1;36m\]host$\[\033[0m\] '" && tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 Enter`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 -l "clear && printf '\033[90mPOST /approve ready (Bearer-verified) · waiting for gated commands...\033[0m\n' && python3 $AM_DEMO_REPO_ROOT/tools/demos/hermes/host_bridge.py" && tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 Enter`
Enter
Type@0ms `for _ in $(seq 1 50); do python3 -c "import socket; s=socket.create_connection(('127.0.0.1', int('$AM_DEMO_BRIDGE_PORT')), 0.1); s.close()" 2>/dev/null && break; sleep 0.1; done`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.0 -T "ARGSTOP + HERMES · SandboxedShell & webhook approvals"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.1 -T "INSIDE HERMES CONTAINER (SandboxedShell · bash -l)"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.2 -T "OUTSIDE ON HOST · Hermes approval webhook bridge"`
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

# Stage 1a: Safe read in SandboxedShell
Sleep 2000ms
Type `python3 /opt/demo_hermes.py shell "git status --short"`
Enter
Sleep 2200ms

# Stage 1b: Plugin + shim defense in depth
Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 1/3" "Hook + shim defense in depth" "pre_tool_call blocks smuggled -c flags. SandboxedShell also exits 126 before running."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" attach -t demo`
Enter
Sleep 250ms
Show

Sleep 2000ms
Type `python3 /opt/demo_hermes.py hook "git -c core.sshCommand=id status"`
Enter
Sleep 2200ms
Type `python3 /opt/demo_hermes.py shell "git -c core.sshCommand=id status"`
Enter
Sleep 2200ms
Type `echo "exit=$?"`
Enter
Sleep 4000ms

# Stage 2a: Destructive reset sends Hermes approval card
Hide
Ctrl+B
Type@0ms "d"
Sleep 150ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 2/3" "Hermes approval card on host" "SandboxedShell runs git reset --hard. Broker sends card to Hermes bridge below."`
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
Type `python3 /opt/demo_hermes.py shell "git reset --hard HEAD"`
Enter
Sleep 2400ms

# Stage 2b: Operator denies via Hermes bridge
Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 2/3" "Operator denies the card" "Entering n tells broker {approved: false}. SandboxedShell receives exit 126."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.2`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" attach -t demo`
Enter
Sleep 250ms
Show

Sleep 2600ms
Type "n"
Enter
Sleep 1800ms

Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 2/3" "Reset denied (exit 126)" "Enforced on the real command even when invoked inside Hermes SandboxedShell."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" attach -t demo`
Enter
Sleep 250ms
Show

Sleep 2000ms
Type `echo "exit=$?"`
Enter
Sleep 4000ms

# Stage 3a: Obfuscated sh -c normalized after expansion
Hide
Ctrl+B
Type@0ms "d"
Sleep 150ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 3/3" "Obfuscated sh -c caught" "Hook skips shell variables. Shim catches post-expansion git reset inside bash -l."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 C-c`
Enter
Sleep 300ms
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 -l "clear && printf '\033[90mPOST /approve ready (Bearer-verified)...\033[0m\n' && python3 $AM_DEMO_REPO_ROOT/tools/demos/hermes/host_bridge.py" && tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 Enter`
Enter
Type@0ms `for _ in $(seq 1 50); do python3 -c "import socket; s=socket.create_connection(('127.0.0.1', int('$AM_DEMO_BRIDGE_PORT')), 0.1); s.close()" 2>/dev/null && break; sleep 0.1; done`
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
Type `python3 /opt/demo_hermes.py shell "sh -c 'g=git; \$g reset --hard HEAD'"`
Enter
Sleep 2400ms

# Stage 3b: Operator approves -> Ed25519 grant
Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 3/3" "Approved via Hermes bridge" "Card shows canonical git reset --hard HEAD. Entering y signs an Ed25519 grant."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.2`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" attach -t demo`
Enter
Sleep 250ms
Show

Sleep 2600ms
Type "y"
Enter
Sleep 1800ms

Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 3/3" "Reset executed (exit 0)" "SandboxedShell verifies the Ed25519 grant with approval.pub and completes reset."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" attach -t demo`
Enter
Sleep 250ms
Show

Sleep 2000ms
Type `echo "exit=$?"`
Enter
Sleep 4500ms

Hide
Ctrl+B
Type@0ms "d"
Sleep 150ms
Type@0ms `tmux -L "$AM_DEMO_TMUX" kill-server 2>/dev/null || true`
Enter
