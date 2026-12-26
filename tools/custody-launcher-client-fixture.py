"""Fixed synthetic native-launcher child. No caller-selected code or key."""
import os
import socket
import sys

if len(sys.argv)!=2 or os.getuid()!=os.geteuid() or not os.geteuid():
    sys.exit(61)
# These are inserted by Darwin/CPython under an empty spawn environment.
# They confer no authority and are not forwarded to an arbitrary payload.
if set(os.environ)-{"LC_CTYPE","__CF_USER_TEXT_ENCODING"}:
    sys.exit(62)
try:
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as channel:
        channel.settimeout(2)
        channel.connect(sys.argv[1])
        channel.sendall(b"Q")
        if channel.recv(1)!=b"R":
            sys.exit(64)
except OSError:
    sys.exit(63)
