# The README demo. Render with demo/render.sh (vhs v0.12.1); the theme and
# shared settings come from demo/style/. Set lines go first: vhs ignores a
# Set that comes after any other command.
Require cargo
Require python3
Require curl

# Build and start visado and the stand-in PDP out of sight. The marker is
# split with quotes so it only appears in the command's output, never in the
# typed line, or Wait would match the moment it was typed. A failed setup
# never prints it, so the render fails.
Hide
Type `source demo/setup.sh && echo "SETUP""_OK"`
Enter
Wait+Screen@900s /SETUP_OK/
Type "clear"
Enter
Sleep 300ms
Show

# agent-b calls the read_file tool with a chain that hands on exactly what
# agent-a was granted. visado verifies the chain, the PDP allows, and the
# request goes on with a Transaction Token.
Type "agent-b read_file /data/report.pdf"
Sleep 600ms
Enter
Wait
Sleep 5s

# A prompt-injected agent-a delegates more than it holds. agent-a signs the
# child token with its own key, so only the chain check can catch it.
Type "agent-b --widened read_file /etc/passwd"
Sleep 600ms
Enter
Wait
Sleep 3s
Type "agent-b --widened delete_file /data/report.pdf"
Sleep 600ms
Enter
Wait
Sleep 4s

Hide
Type "demo_cleanup"
Enter
