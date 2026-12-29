# 3-node Cela 2.0 demo GIF (install, S3 + LiteLLM secrets, HTTP agent, isolation, failover).
#
# Prerequisites:
#   - v0.1.0-alpha.3 (or later) released so install.sh installs a matching binary.
#   - Root SSH access to 192.168.7.69 (cela-1), 192.168.7.74 (cela-2), 192.168.7.75 (cela-3).
#   - An existing MinIO bucket named `cela-demo` reachable from all 3 VMs at http://192.168.7.100:9000.
#   - ~/.config/cela-demo/ (0700) containing:
#       s3.txt      (0600): 2 lines — S3 access key, then secret key
#       litellm.txt (0600): 1 line  — Bearer sk-...
#   - Port 127.0.0.1:8088 free on this Mac.
#   - Run `./demo/reset.sh` before each take (WARNING: wipes all Cela data on cela-1/2/3).
#
# Rehearsing without a published release:
#   Set CELA_BASE_URL in the hidden setup line to a local HTTP server with the binaries and SHA256SUMS.
#
# Render: vhs demo/demo.tape   (override output with: vhs -o /tmp/take1.gif demo/demo.tape)
# After rendering, confirm no credential values appear in /tmp/cela-demo/out/demo.txt.
Output "/tmp/cela-demo/out/demo.gif"
Output "/tmp/cela-demo/out/demo.txt"

Set Shell "bash"
Set Width 1200
Set Height 700
Set FontSize 16
Set Padding 12
Set Framerate 25
Set TypingSpeed 10ms
Set Theme "Catppuccin Mocha"
Set WaitTimeout 15m

Hide
Type `cp demo/chat-agent.yaml ~/.config/cela-demo/ && cd ~/.config/cela-demo && export HOME=/tmp/cela-demo/home PATH=/tmp/cela-demo/home/.local/bin:$PATH && set -o history && HISTSIZE=100 && _p="" && PROMPT_COMMAND='h=$(history 1); case "$h" in *" # "*|*" clear"|"$_p") PS1="$ ";; *) PS1="\n$ ";; esac; _p="$h"' && clear` Enter
Sleep 300ms
Show

# Beat 1: Install CLI and initialize a 3-node cluster.
Type "curl -fsSL https://raw.githubusercontent.com/gscode1/cela2/main/install.sh | sh" Sleep 300ms Enter
Hide
Wait+Screen@2m /Installed cela/
Sleep 1s
Show
Sleep 1500ms

Type@40ms "clear" Enter
Sleep 300ms
Type@6ms "# Bootstrap a 3-node cluster (no Kubernetes, embedded etcd)" Sleep 200ms Enter
Type "cela init root@192.168.7.69 root@192.168.7.74 root@192.168.7.75" Sleep 300ms Enter
Sleep 1500ms
Hide
Wait+Screen@15m /next: configure S3/
Sleep 1s
Show
Sleep 2500ms

Type@40ms "cela nodes" Sleep 300ms Enter
Hide
Wait+Screen@30s /cela-3 +control/
Show
Sleep 2500ms

# Beat 2: Configure S3 state storage and the LiteLLM secret (read from 0600 files, never echoed).
Type@6ms "# Set S3 state storage and an API secret (injected by proxy, never in VM)" Sleep 200ms Enter
Type "cela s3 set --endpoint http://192.168.7.100:9000 --bucket cela-demo < s3.txt" Sleep 300ms Enter
Hide
Wait+Screen@30s /s3 configured/
Show
Sleep 2s

Type "cela secret set litellm --host litellm.gskode.com --header Authorization < litellm.txt" Sleep 300ms Enter
Hide
Wait+Screen@30s /secret saved/
Show
Sleep 2s

# Beat 3: Show the sandbox spec header and deploy the HTTP agent.
Type@6ms "# Deploy a stateful HTTP agent (only litellm.gskode.com is granted)" Sleep 200ms Enter
Type@40ms "head -12 chat-agent.yaml" Sleep 300ms Enter
Sleep 2500ms

Type@40ms "cela apply chat-agent.yaml" Sleep 300ms Enter
Hide
Wait+Screen@5m /chat-agent +running +node=/
Show
Sleep 2s

# Beat 4: Forward locally, query the agent, prove the key is absent, and verify egress blocking.
Type@6ms "# Forward locally and query the agent (proxy injects the real key)" Sleep 200ms Enter
Type "cela port-forward chat-agent --listen 127.0.0.1:8088 &" Sleep 300ms Enter
Hide
Wait+Screen@15s /forwarding http:/
Sleep 200ms
Enter
Show
Sleep 600ms

Type `curl -s localhost:8088/chat -d "My cat is called Pixel."` Sleep 300ms Enter
Hide
Wait+Screen@90s /turn 1:/
Show
Sleep 2500ms

Type@6ms "# Confirm the real key is absent inside the microVM" Sleep 200ms Enter
Type "cela exec chat-agent env | grep LITELLM" Sleep 300ms Enter
Hide
Wait+Screen@30s /injected-by-cela/
Show
Sleep 2s

Type@6ms "# Ungranted egress is blocked by default" Sleep 200ms Enter
Type@40ms "curl -s localhost:8088/leak" Sleep 300ms Enter
Hide
Wait+Screen@30s /blocked:/
Show
Sleep 1500ms

Type@40ms "cela events | grep egress" Sleep 300ms Enter
Hide
Wait+Screen@30s /egress\.blocked/
Show
Sleep 2500ms

# Beat 5: Kill and stop the owner node; verify failover and restored conversation memory.
Hide
Type `OWNER=$(cela list | awk '$1=="chat-agent"{print $3}') && OWNER_IP=$(cela nodes | awk -v o="$OWNER" '$1==o{for(i=1;i<=NF;i++) if($i~/^https:\/\//){gsub(/^https:\/\/|:8443$/,"",$i); print $i}}') && clear` Enter
Show

Type@40ms "cela list" Sleep 300ms Enter
Sleep 1500ms

Type@6ms "# Hard-kill the owner node — sandbox fails over with /state intact" Sleep 200ms Enter
Type "ssh root@$OWNER_IP 'systemctl kill -s SIGKILL cela cela-sandbox; systemctl stop cela cela-sandbox'" Sleep 300ms Enter
Sleep 1s
Hide
Type `until cela list | awk -v o="$OWNER" '$1=="chat-agent" && $2=="running" && $3!=o {f=1} END {exit !f}' && curl -sf localhost:8088/ >/dev/null; do sleep 1; done; printf 'mov%s\n' ed` Enter
Wait+Screen@120s /moved/
Type "clear" Enter
Sleep 300ms
Show

Type@6ms "# Resumed on a healthy node with conversation state restored from S3" Sleep 200ms Enter
Type@40ms "cela list" Sleep 300ms Enter
Sleep 1500ms

Type `curl -s localhost:8088/chat -d "What is my cat called?"` Sleep 300ms Enter
Hide
Wait+Screen@90s /turn 2:.*Pixel/
Show
Sleep 4s

Hide
Type "kill %1 2>/dev/null || true" Enter
