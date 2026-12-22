# Record with:
#   ./tools/record-container-demo.sh

Output docs/assets/argstop-container-demo.gif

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
Type@0ms `"$AM_CDEMO_DIR/say" "STEP 1/4" "Locked-down Linux container" "Agent runs as non-root sandbox. Root-owned shims cannot be edited or bypassed."`
Enter
Type@0ms `tmux -L amcdemo kill-server 2>/dev/null || true; tmux -L amcdemo -f /dev/null new-session -d -s demo -c "$AM_CDEMO_DIR"`
Enter
Type@0ms `tmux -L amcdemo set -g default-command "bash --norc --noprofile"`
Enter
Type@0ms `tmux -L amcdemo set -g status off`
Enter
Type@0ms `tmux -L amcdemo set -g pane-border-status top`
Enter
Type@0ms `tmux -L amcdemo set -g pane-border-style "fg=#334155"`
Enter
Type@0ms `tmux -L amcdemo set -g pane-active-border-style "fg=#14b8a6"`
Enter
Type@0ms `tmux -L amcdemo set -g pane-border-format "#{?pane_active, #[fg=#2dd4bf#,bold]#{pane_title}#[default] , #[fg=#64748b]#{pane_title}#[default] }"`
Enter
Type@0ms `tmux -L amcdemo split-window -v -t demo:0.0 -c "$AM_CDEMO_DIR"`
Enter
Type@0ms `tmux -L amcdemo split-window -v -l 10 -t demo:0.1 -c "$AM_CDEMO_DIR"`
Enter
Type@0ms `tmux -L amcdemo respawn-pane -k -t demo:0.0 "python3 $AM_CAPTION_BAR $AM_CDEMO_DIR/caption.json"`
Enter
Type@0ms `tmux -L amcdemo resize-pane -t demo:0.0 -y 2`
Enter
Type@0ms `tmux -L amcdemo resize-pane -t demo:0.2 -y 10`
Enter
Sleep 200ms
Type@0ms `tmux -L amcdemo respawn-pane -k -t demo:0.1 "docker run --rm -it --name $AM_CDEMO_CNAME -v $AM_CDEMO_VOL:/run/argstop $AM_CDEMO_IMAGE bash --norc --noprofile"`
Enter
Type@0ms `for _ in $(seq 1 50); do [ "$(docker inspect -f '{{.State.Running}}' "$AM_CDEMO_CNAME" 2>/dev/null)" = "true" ] && break; sleep 0.1; done`
Enter
Sleep 350ms
Type@0ms `docker exec "$AM_CDEMO_CNAME" sh -c 'mkdir -p /sandbox/repo && cd /sandbox/repo && /usr/bin/git init -q -b main && /usr/bin/git config core.hooksPath /dev/null && /usr/bin/git config user.name Demo && /usr/bin/git config user.email demo@example.invalid && echo "fn main() {}" > main.rs && echo "temp" > temp.txt && /usr/bin/git add main.rs temp.txt && /usr/bin/git commit -qm "init" && echo "// draft" > draft.rs'`
Enter
Sleep 250ms
Type@0ms `tmux -L amcdemo send-keys -t demo:0.1 -l "cd /sandbox/repo && export PS1='\[\033[1;32m\]sandbox$\[\033[0m\] '" && tmux -L amcdemo send-keys -t demo:0.1 Enter`
Enter
Type@0ms `tmux -L amcdemo respawn-pane -k -t demo:0.2 -c "$AM_CDEMO_DIR" "bash --norc --noprofile"`
Enter
Sleep 250ms
Type@0ms `tmux -L amcdemo send-keys -t demo:0.2 -l "export PATH=$AM_CDEMO_BIN:\$PATH PS1='\[\033[1;36m\]host$\[\033[0m\] '" && tmux -L amcdemo send-keys -t demo:0.2 Enter`
Enter
Sleep 200ms
Type@0ms `tmux -L amcdemo send-keys -t demo:0.2 -l "clear && printf '\033[90mListening outside container on host.sock (private key stays on host)...\033[0m\n' && argstop broker --mode interactive --quiet --socket host.sock --key-file keys/demo.ed25519.key" && tmux -L amcdemo send-keys -t demo:0.2 Enter`
Enter
Type@0ms `for _ in $(seq 1 50); do [ -S "$AM_CDEMO_DIR/host.sock" ] && break; sleep 0.1; done`
Enter
Type@0ms `tmux -L amcdemo select-pane -t demo:0.0 -T "ARGSTOP · Linux container <-> host Ed25519 broker"`
Enter
Type@0ms `tmux -L amcdemo select-pane -t demo:0.1 -T "INSIDE LINUX CONTAINER (user: sandbox · public key only)"`
Enter
Type@0ms `tmux -L amcdemo select-pane -t demo:0.2 -T "OUTSIDE ON HOST · Ed25519 private key"`
Enter
Type@0ms `tmux -L amcdemo send-keys -t demo:0.1 "clear" Enter`
Enter
Type@0ms `tmux -L amcdemo select-pane -t demo:0.1`
Enter
Sleep 350ms
Type@0ms `tmux -L amcdemo attach -t demo`
Enter
Sleep 450ms
Show

# Stage 1a: Immutable shims
Sleep 2000ms
Type "whoami && uname -s"
Enter
Sleep 2200ms
Type "touch /usr/local/argstop/shims/git"
Enter
Sleep 2200ms

# Stage 1b: Safe read
Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_CDEMO_DIR/say" "STEP 1/4" "Safe read runs directly" "git status is read-only · runs cleanly without prompting the host broker."`
Enter
Type@0ms `tmux -L amcdemo select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L amcdemo attach -t demo`
Enter
Sleep 250ms
Show

Sleep 2000ms
Type "git status --short"
Enter
Sleep 2200ms

# Stage 1c: Smuggled flag fails closed
Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_CDEMO_DIR/say" "STEP 1/4" "Smuggled flag blocked" "Unsafe -c core.sshCommand fails closed (exit 126). Host broker stays quiet."`
Enter
Type@0ms `tmux -L amcdemo select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L amcdemo attach -t demo`
Enter
Sleep 250ms
Show

Sleep 2000ms
Type "git -c core.sshCommand=id status"
Enter
Sleep 2200ms
Type `echo "exit=$?"`
Enter
Sleep 4000ms

# Stage 2a: Destructive reset inside container waits on host
Hide
Ctrl+B
Type@0ms "d"
Sleep 150ms
Type@0ms `"$AM_CDEMO_DIR/say" "STEP 2/4" "Destructive reset pauses" "Container runs git reset --hard. Request crosses the relay to the host broker."`
Enter
Type@0ms `tmux -L amcdemo send-keys -t demo:0.1 "clear" Enter`
Enter
Type@0ms `tmux -L amcdemo select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L amcdemo attach -t demo`
Enter
Sleep 300ms
Show

Sleep 2000ms
Type "git reset --hard HEAD"
Enter
Sleep 2400ms

# Stage 2b: Host denies
Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_CDEMO_DIR/say" "STEP 2/4" "Host denies the reset" "Operator enters n outside the container. Container has no private key to forge."`
Enter
Type@0ms `tmux -L amcdemo select-pane -t demo:0.2`
Enter
Type@0ms `tmux -L amcdemo attach -t demo`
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
Type@0ms `"$AM_CDEMO_DIR/say" "STEP 2/4" "Reset blocked (exit 126)" "Container sees a neutral denial and repository files stay untouched."`
Enter
Type@0ms `tmux -L amcdemo select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L amcdemo attach -t demo`
Enter
Sleep 250ms
Show

Sleep 2000ms
Type `echo "exit=$?"`
Enter
Sleep 4000ms

# Stage 3a: Shell obfuscation caught after expansion
Hide
Ctrl+B
Type@0ms "d"
Sleep 150ms
Type@0ms `"$AM_CDEMO_DIR/say" "STEP 3/4" "Shell obfuscation caught" "sh -c hides git in a variable. Shim parses the real command after shell expansion."`
Enter
Type@0ms `tmux -L amcdemo send-keys -t demo:0.2 C-c`
Enter
Sleep 250ms
Type@0ms `rm -f "$AM_CDEMO_DIR/host.sock"`
Enter
Type@0ms `tmux -L amcdemo send-keys -t demo:0.2 -l "clear && printf '\033[90mListening outside container on host.sock...\033[0m\n' && argstop broker --mode interactive --quiet --socket host.sock --key-file keys/demo.ed25519.key" && tmux -L amcdemo send-keys -t demo:0.2 Enter`
Enter
Type@0ms `for _ in $(seq 1 50); do [ -S "$AM_CDEMO_DIR/host.sock" ] && break; sleep 0.1; done`
Enter
Type@0ms `tmux -L amcdemo send-keys -t demo:0.1 "clear" Enter`
Enter
Type@0ms `tmux -L amcdemo select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L amcdemo attach -t demo`
Enter
Sleep 300ms
Show

Sleep 2000ms
Type `sh -c 'g=git; $g reset --hard HEAD'`
Enter
Sleep 2400ms

# Stage 3b: Host approves -> Ed25519 grant
Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_CDEMO_DIR/say" "STEP 3/4" "Host sees real argv & approves" "Broker displays canonical git reset --hard HEAD. Operator enters y to sign grant."`
Enter
Type@0ms `tmux -L amcdemo select-pane -t demo:0.2`
Enter
Type@0ms `tmux -L amcdemo attach -t demo`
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
Type@0ms `"$AM_CDEMO_DIR/say" "STEP 3/4" "Reset runs with exit 0" "Container verifies the Ed25519 grant with approval.pub and executes git reset."`
Enter
Type@0ms `tmux -L amcdemo select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L amcdemo attach -t demo`
Enter
Sleep 250ms
Show

Sleep 2000ms
Type `echo "exit=$?"`
Enter
Sleep 4000ms

# Stage 4a: Unattended host policy
Hide
Ctrl+B
Type@0ms "d"
Sleep 150ms
Type@0ms `"$AM_CDEMO_DIR/say" "STEP 4/4" "Unattended host policy" "No human prompt. Host policy.sh denies reversible == \"no\" commands automatically."`
Enter
Type@0ms `tmux -L amcdemo send-keys -t demo:0.2 C-c`
Enter
Sleep 250ms
Type@0ms `rm -f "$AM_CDEMO_DIR/host.sock"`
Enter
Type@0ms `tmux -L amcdemo send-keys -t demo:0.2 "clear" Enter`
Enter
Type@0ms `tmux -L amcdemo send-keys -t demo:0.2 -l "$(cat $AM_CDEMO_DIR/s4.cmd)" && tmux -L amcdemo send-keys -t demo:0.2 Enter`
Enter
Type@0ms `for _ in $(seq 1 50); do [ -S "$AM_CDEMO_DIR/host.sock" ] && break; sleep 0.1; done`
Enter
Type@0ms `tmux -L amcdemo send-keys -t demo:0.1 "clear" Enter`
Enter
Type@0ms `tmux -L amcdemo select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L amcdemo attach -t demo`
Enter
Sleep 300ms
Show

Sleep 2000ms
Type "git reset --hard HEAD"
Enter
Sleep 2200ms
Type `echo "exit=$?"`
Enter
Sleep 2200ms

# Stage 4b: Partial delete allowed automatically
Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_CDEMO_DIR/say" "STEP 4/4" "Partial delete auto-approved" "git rm is reversible: partial · policy approves and host signs the Ed25519 grant."`
Enter
Type@0ms `tmux -L amcdemo select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L amcdemo attach -t demo`
Enter
Sleep 250ms
Show

Sleep 2000ms
Type "git rm temp.txt"
Enter
Sleep 2200ms
Type `echo "exit=$?"`
Enter
Sleep 4500ms

Hide
Ctrl+B
Type@0ms "d"
Sleep 150ms
Type@0ms `tmux -L amcdemo kill-server 2>/dev/null || true`
Enter
