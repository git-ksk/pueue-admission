"""Test-only cross-wheel AEAD compatibility using no real key or payload."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from resource_payload_fixture import Binding,Payload,Store,_derive,PayloadUnavailable
import cryptography

mode,root,direction,version=sys.argv[1:]
assert cryptography.__version__==version
token={"old-new":"a"*32,"new-old":"b"*32}[direction]
bound=Binding("c"*32,token,"1","2026-12-25T00:00:00+00:00","d"*64)
store=Store(Path(root),_derive(b"fixture-only-not-a-live-key....."[:32],b"envelope"))
payload=Payload((b"/usr/bin/true",b"",b"synthetic\xff","日本語".encode()),b"/fixture",{b"test":b"\xff\n"},b"synthetic")
if mode=="seal":store.seal(bound,payload)
elif mode=="claim":
    assert store.inspect(bound)==payload and store.claim(bound)==payload
    try:store.claim(bound)
    except PayloadUnavailable:pass
    else:raise RuntimeError("cross-wheel claim replayed")
else:raise ValueError("unknown fixture mode")
print("Cross-wheel fixture",mode,direction,version,"PASS")
