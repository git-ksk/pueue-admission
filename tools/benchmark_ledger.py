"""Synthetic history benchmark; never touches live state."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import tempfile
import time
import uuid
from resource_ledger import Ledger, canonical, digest, Held

def uid():
    return str(uuid.uuid4())

with tempfile.TemporaryDirectory(prefix='ledger-benchmark-') as tmp:
    ledger = Ledger.initialize(Path(tmp)/'isolated',uid())
    count = 0
    for target in (1000,10000,100000):
        with ledger.connection() as conn:
            conn.execute('BEGIN IMMEDIATE')
            for _ in range(target-count):
                rid,op = uid(),uid()
                fp = digest([rid])
                payload = {'fingerprint':fp}
                conn.execute('INSERT INTO accepted VALUES (?,?)',(rid,fp))
                conn.execute('INSERT INTO events VALUES (?,?,?,?,?,?)',(op,rid,0,'accepted',canonical(payload),digest([op,rid,0,'accepted',payload])))
                conn.execute('INSERT INTO projection VALUES (?,0,?)',(rid,op))
            conn.execute('COMMIT')
        count = target
        start = time.monotonic()
        try:
            ledger.status(rid)
            result = 'verified'
        except Held as exc:
            result = str(exc)
        print(f'count={count} status_seconds={time.monotonic()-start:.3f} bytes={ledger.db.stat().st_size} result={result}',flush=True)
