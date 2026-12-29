"""Synthetic registration-index byte boundaries, never live native state."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

import resource_admission as ad
import resource_park as park
import resource_runtime as rt


def history_at_size(target):
    """Exact default-encoder bytes; independent of implementation size math.

    Records model pre-existing accepted identities without creating tens of
    thousands of files or inventing a live queue. Vary valid request lengths
    on the last few records to fill any remaining byte difference.
    """
    def record(n):
        ident=str(1000000+n)
        return {"id":ident,"version":2,"phase":"dispatched","authorized":True,
                "token":f"{n+100:032x}","fingerprint":f"{n+100:064x}",
                "created":1700000000.0,"task_created_at":"2025-01-01T00:00:00+00:00",
                "request_id":f"{n+100:064x}","request_hash":f"{n+200:064x}"}
    r=record(0)
    # Include the comma-space; braces cancel the first member's separator.
    member=len(json.dumps(park.registration_index({r["id"]:r})).encode("ascii"))
    count=target//member
    records={r["id"]:r for n in range(count) for r in (record(n),)}
    actual=len(json.dumps(park.registration_index(records)).encode("ascii"))
    rem=target-actual
    for r in reversed(list(records.values())):
        if rem==0:break
        take=min(rem,64)
        r["request_id"]+="x"*take
        rem-=take
    assert rem==0
    assert len(json.dumps(park.registration_index(records)).encode("ascii"))==target
    return records


class RegistrationIndexTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.index=self.root/"index.json"
        self.pending=self.root/"intent.json"
        self.put({})
        for obj,attr,value in ((park,"INDEX",self.index),(park,"REGISTRATION",self.pending),
                               (rt,"INSTALLED",True)):
            p=patch.object(obj,attr,value);p.start();self.addCleanup(p.stop)

    def put(self,data):
        self.index.write_text(json.dumps(data));self.index.chmod(0o600)

    def test_exact_legacy_and_new_boundaries(self):
        for bound in (1024*1024,4*1024*1024):
            for delta in (-1,0,1):
                with self.subTest(bound=bound,delta=delta):
                    records=history_at_size(bound+delta)
                    expected=park.registration_index(records)
                    # Different dict order, same valid typed semantics.
                    self.put(dict(reversed(list(expected.items()))))
                    self.assertEqual(self.index.stat().st_size,bound+delta)
                    with patch.object(park,"_read_records",return_value=records):
                        self.assertEqual(park.read(),records)
                    self.assertEqual(park._read_index(expected,recovery=True),expected)
                    if bound==1024*1024:
                        park._check_index_capacity(records,"a"*64)
                    else:
                        with self.assertRaisesRegex(rt.Deferred,"capacity"):
                            park._check_index_capacity(records,"a"*64)

    def test_prospective_capacity_exact_and_crossing(self):
        bound=4*1024*1024
        key="9"*20
        singleton={key:["f"*32,"f"*64,"x"*128,"f"*64,-1.7976931348623157e+308]}
        added=len(json.dumps(singleton).encode("ascii"))
        for delta in (-1,0,1):
            with self.subTest(delta=delta):
                records=history_at_size(bound-added+delta)
                if delta<=0:park._check_index_capacity(records,"x"*128)
                else:
                    transport=Mock();transport.ctx=object()
                    with patch.object(rt,"ensure_current_config"),patch.object(rt,"SOURCE_DELIVERY",transport),patch.object(ad,"group_ok",return_value=True):
                        with self.assertRaisesRegex(rt.Deferred,"capacity"):
                            park.register_locked("unit","fixture",512,15.0,["/bin/true"],
                                self.root,{},records,request_id="x"*128)
                    transport.new_token.assert_not_called()
                    transport.add_parked.assert_not_called()
                    self.assertFalse(self.pending.exists())

    def test_full_registry_same_id_lookup_beats_capacity(self):
        records=history_at_size(4*1024*1024+1)
        ident=next(iter(records));row=records[ident]
        transport=Mock();transport.request_hash.return_value=row["request_hash"]
        with patch.object(rt,"ensure_current_config"),patch.object(rt,"SOURCE_DELIVERY",transport),patch.object(ad,"group_ok",return_value=True),patch.object(park.dispatch,"fingerprint",return_value=row["fingerprint"]):
            self.assertEqual(park.register_locked("unit","fixture",512,15.0,["/bin/true"],
                self.root,{"tasks":{ident:{"id":int(ident)}}},records,
                request_id=row["request_id"]),ident)
            with self.assertRaisesRegex(rt.Deferred,"different arguments"):
                transport.request_hash.return_value="0"*64
                park.register_locked("unit","fixture",512,15.0,["/bin/true"],
                    self.root,{"tasks":{ident:{"id":int(ident)}}},records,
                    request_id=row["request_id"])
        transport.add_parked.assert_not_called();self.assertFalse(self.pending.exists())

    def test_malformed_and_unrelated_history_never_repaired(self):
        records=history_at_size(1024*1024-1)
        expected=park.registration_index(records);ident=next(iter(expected))
        bad=[
            json.dumps(expected).replace('"'+ident+'": [','"'+ident+'": null,"'+ident+'": [',1),
            json.dumps({**expected,ident:[*expected[ident][:4],True]}),
            json.dumps({**expected,ident:[*expected[ident][:4],float("inf")]}),
            json.dumps({**expected,ident:[*expected[ident][:4],1700000000]}),
            json.dumps({**expected,"0"+ident:expected[ident]}),
            json.dumps({**expected,"９":expected[ident]}),
            json.dumps({**expected,ident:[*expected[ident][:2],None,expected[ident][3],expected[ident][4]]}),
            json.dumps({**expected,"999999999999999999999":expected[ident]}),
            json.dumps({k:v for k,v in expected.items() if k!=ident}),
        ]
        with patch.object(park,"_read_records",return_value=records):
            for raw in bad:
                self.index.write_text(raw)
                with self.assertRaises(rt.Deferred):park.read()
                self.assertEqual(self.index.read_text(),raw)
        larger=history_at_size(4*1024*1024+1)
        self.put(park.registration_index(larger))
        original=self.index.read_bytes()
        with patch.object(park,"_read_records",return_value={}):
            with self.assertRaises(rt.Deferred):park.read()
        self.assertEqual(self.index.read_bytes(),original)
        # Padding cannot increase the bound derived from validated history.
        self.index.write_bytes(original+b" ")
        with patch.object(park,"_read_records",return_value=larger):
            with self.assertRaises(rt.Deferred):park.read()
        self.assertEqual(self.index.read_bytes(),original+b" ")


if __name__=="__main__":unittest.main()
