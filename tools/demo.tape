# Record with:
#   ./tools/record-demo.sh cli

Output docs/assets/argstop-cli-demo.gif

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
Type@0ms `mkdir -p "$AM_DEMO_DIR/repo" "$AM_DEMO_DIR/shims"`
Enter
Type@0ms `git init --bare -b demo "$AM_DEMO_DIR/remote.git" >/dev/null 2>&1`
Enter
Type@0ms `git -C "$AM_DEMO_DIR/repo" init -b demo >/dev/null 2>&1`
Enter
Type@0ms `git -C "$AM_DEMO_DIR/repo" config core.hooksPath /dev/null`
Enter
Type@0ms `git -C "$AM_DEMO_DIR/repo" config user.name Demo && git -C "$AM_DEMO_DIR/repo" config user.email demo@example.invalid`
Enter
Type@0ms `echo 'fn main() {}' > "$AM_DEMO_DIR/repo/main.rs" && echo 'temp' > "$AM_DEMO_DIR/repo/temp.txt"`
Enter
Type@0ms `git -C "$AM_DEMO_DIR/repo" add main.rs temp.txt && git -C "$AM_DEMO_DIR/repo" commit -qm 'init'`
Enter
Type@0ms `git -C "$AM_DEMO_DIR/repo" remote add origin "$AM_DEMO_DIR/remote.git" && git -C "$AM_DEMO_DIR/repo" push -qu origin demo`
Enter
Type@0ms `echo '// amended' >> "$AM_DEMO_DIR/repo/main.rs" && git -C "$AM_DEMO_DIR/repo" add main.rs && git -C "$AM_DEMO_DIR/repo" commit -q --amend -m 'init (amended)'`
Enter
Type@0ms `echo '// draft' > "$AM_DEMO_DIR/repo/draft.rs"`
Enter
Type@0ms `"$AM_DEMO_BIN/argstop" attest keygen --key-id demo --out-dir "$AM_DEMO_DIR" >/dev/null`
Enter
Type@0ms `"$AM_DEMO_BIN/argstop" shim install --dir "$AM_DEMO_DIR/shims" --target "$AM_DEMO_BIN/argstop-shim" --tools git >/dev/null`
Enter
Type@0ms `cat <<'EOF' > "$AM_DEMO_DIR/policy.sh"`
Enter
Type@0ms `#!/bin/sh`
Enter
Type@0ms `jq -e '.intent.reversible != "no"' >/dev/null`
Enter
Type@0ms `EOF`
Enter
Type@0ms `chmod +x "$AM_DEMO_DIR/policy.sh"`
Enter
Type@0ms `cat <<'EOF' > "$AM_DEMO_DIR/s4.cmd"`
Enter
Type@0ms `argstop broker --mode exec --policy-cmd ./policy.sh --socket am.sock --key-file demo.ed25519.key 2>&1 | jq --unbuffered -c 'select(.event=="approval_decision") | {command,effect,reversible,approved,signed}'`
Enter
Type@0ms `EOF`
Enter
Type@0ms `"$AM_DEMO_DIR/say" "STEP 1/4" "Safe reads run directly" "git status is read-only · passes through and never prompts the host broker."`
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
Type@0ms `tmux -L "$AM_DEMO_TMUX" split-window -v -t demo:0.0 -c "$AM_DEMO_DIR/repo"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" split-window -v -l 10 -t demo:0.1 -c "$AM_DEMO_DIR"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" respawn-pane -k -t demo:0.0 "python3 $AM_CAPTION_BAR $AM_DEMO_DIR/caption.json"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" resize-pane -t demo:0.0 -y 2`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" resize-pane -t demo:0.2 -y 10`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" respawn-pane -k -t demo:0.1 -c "$AM_DEMO_DIR/repo" "bash --norc --noprofile"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" respawn-pane -k -t demo:0.2 -c "$AM_DEMO_DIR" "bash --norc --noprofile"`
Enter
Sleep 250ms
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.1 -l "export PATH=$AM_DEMO_DIR/shims:$AM_DEMO_BIN:\$PATH ARGSTOP_APPROVAL_SOCK=$AM_DEMO_DIR/am.sock ARGSTOP_APPROVAL_VERIFY_KEY_FILE=$AM_DEMO_DIR/demo.ed25519.pub PS1='\[\033[1;32m\]agent$\[\033[0m\] '" && tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.1 Enter`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 -l "export PATH=$AM_DEMO_BIN:\$PATH PS1='\[\033[1;36m\]broker$\[\033[0m\] '" && tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 Enter`
Enter
Sleep 200ms
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 -l "clear && printf '\033[90mListening on am.sock · waiting for gated commands (key stays here)...\033[0m\n' && argstop broker --mode interactive --quiet --socket am.sock --key-file demo.ed25519.key" && tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 Enter`
Enter
Type@0ms `for _ in $(seq 1 50); do [ -S "$AM_DEMO_DIR/am.sock" ] && break; sleep 0.1; done`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.0 -T "ARGSTOP · Local CLI protection"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.1 -T "AGENT SHELL (public key only)"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.2 -T "HOST BROKER (outside agent · Ed25519 private key)"`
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

# Stage 1a: Safe read passes transparently
Sleep 2000ms
Type "git status --short"
Enter
Sleep 2200ms

# Stage 1b: Smuggled flag fails closed
Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 1/4" "Smuggled flags fail closed" "Unsafe -c core.sshCommand is blocked before git runs (exit 126). Broker stays quiet."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" attach -t demo`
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

# Stage 2a: Destructive force push pauses for host broker
Hide
Ctrl+B
Type@0ms "d"
Sleep 150ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 2/4" "Force push pauses for approval" "Agent runs git push --force. Request goes out-of-band to the host broker below."`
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
Type "git push --force origin HEAD"
Enter
Sleep 2400ms

# Stage 2b: Human denies in host broker pane
Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 2/4" "Human denies on the host" "Operator enters n in the broker pane. Agent cannot approve its own command."`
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
Type@0ms `"$AM_DEMO_DIR/say" "STEP 2/4" "Denied command exits 126" "Nothing was pushed to origin. Agent receives a neutral permission error."`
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

# Stage 3a: Destructive force push triggers fresh request
Hide
Ctrl+B
Type@0ms "d"
Sleep 150ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 3/4" "Same push, approved on host" "Agent retries git push --force. Host broker opens a fresh approval prompt."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 C-c`
Enter
Sleep 250ms
Type@0ms `rm -f "$AM_DEMO_DIR/am.sock"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 -l "clear && printf '\033[90mListening on am.sock · waiting for gated commands...\033[0m\n' && argstop broker --mode interactive --quiet --socket am.sock --key-file demo.ed25519.key" && tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 Enter`
Enter
Type@0ms `for _ in $(seq 1 50); do [ -S "$AM_DEMO_DIR/am.sock" ] && break; sleep 0.1; done`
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
Type "git push --force origin HEAD"
Enter
Sleep 2400ms

# Stage 3b: Human approves -> Ed25519 grant
Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 3/4" "Host signs Ed25519 grant" "Operator enters y. Broker signs a single-use ApprovalGrant v1 for this exact argv."`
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
Type@0ms `"$AM_DEMO_DIR/say" "STEP 3/4" "Grant verified, push succeeds" "Shim checks the signature against the public key and executes the push (exit 0)."`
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

# Stage 4a: Unattended policy broker denies irreversible reset
Hide
Ctrl+B
Type@0ms "d"
Sleep 150ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 4/4" "Unattended policy broker" "No human prompt. policy.sh denies reversible == \"no\" and signs everything else."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 C-c`
Enter
Sleep 250ms
Type@0ms `rm -f "$AM_DEMO_DIR/am.sock"`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 "clear" Enter`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 -l "$(cat $AM_DEMO_DIR/s4.cmd)" && tmux -L "$AM_DEMO_TMUX" send-keys -t demo:0.2 Enter`
Enter
Type@0ms `for _ in $(seq 1 50); do [ -S "$AM_DEMO_DIR/am.sock" ] && break; sleep 0.1; done`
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
Type "git reset --hard HEAD"
Enter
Sleep 2200ms
Type `echo "exit=$?"`
Enter
Sleep 2200ms

# Stage 4b: Partial delete approved and signed automatically
Hide
Ctrl+B
Type@0ms "d"
Sleep 120ms
Type@0ms `"$AM_DEMO_DIR/say" "STEP 4/4" "Partial delete auto-approved" "git rm is reversible: partial · policy approves it and broker signs the grant."`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" select-pane -t demo:0.1`
Enter
Type@0ms `tmux -L "$AM_DEMO_TMUX" attach -t demo`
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
Type@0ms `tmux -L "$AM_DEMO_TMUX" kill-server 2>/dev/null || true`
Enter
