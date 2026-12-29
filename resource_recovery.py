"""Fail-closed, cooperative orphan recovery. Never signals or replays a process."""
import argparse, datetime, json, os, re, stat, time, subprocess
import resource_runtime as rt
import resource_admission as ad
import resource_waiting as waiting
import resource_owned_helper as helper_protocol
from resource_platform import MacOSPlatform

HOST = MacOSPlatform(disk_path=rt.CONFIG.paths.disk_volume)

NAME = re.compile(r'^resource-v2-([0-9a-f]{32})-lease\.json$')
MAX_LEASE_BYTES = 1024 * 1024
NATIVE_TIMESTAMP = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
                              r'(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})')

def _timestamp(value):
    if type(value) is not str or not NATIVE_TIMESTAMP.fullmatch(value):return False
    try:datetime.datetime.fromisoformat(value)
    except ValueError:return False
    return True

def _terminal(status):
    # Pueue 4.0.5 TaskStatus/TaskResult. FailedToSpawn and DependencyFailed
    # do not corroborate an already-started supervisor's lease.
    if type(status) is not dict or set(status)!={"Done"}:return None
    done=status["Done"]
    if type(done) is not dict or set(done)!={"enqueued_at","start","end","result"}:
        return None
    if not all(_timestamp(done[k]) for k in ("enqueued_at","start","end")):return None
    result=done["result"]
    if type(result) is str and result in {"Success","Killed","Errored"}:return done
    if type(result) is dict and set(result)=={"Failed"}:
        code=result["Failed"]
        if type(code) is int and -(2**31)<=code<2**31 and code!=0:return done
    return None

def snapshot():
    """Reject incomplete/malformed process listings; never infer absence from a failed sample."""
    return HOST.process_rows()

def _hold(reason, **details):
    return {'status':'held','reason':reason,**details}

def _assessment(path, raw, s, rows):
    m=NAME.fullmatch(path.name)
    if not m:return _hold('unrecognized_lease')
    try:
        d=waiting._strict_json(raw if isinstance(raw,bytes) else raw.encode())
    except (ValueError,RecursionError):
        return _hold('invalid_lease_record')
    if not isinstance(d,dict) or d.get('phase') not in ('running','stopping','unresolved'):return _hold('launch_identity_uncertain')
    i=str(d.get('task'))
    if re.fullmatch(r'(?:0|[1-9][0-9]{0,19})',i) is None:
        return _hold('native_identity_unconfirmed')
    tasks=s['tasks']
    t=tasks.get(i)
    if (not t or type(t.get('id')) is not int or str(t['id'])!=i
            or not _timestamp(d.get('created_at')) or rt.identity(t)!=d['created_at']):
        return _hold('native_identity_unconfirmed')
    token=m[1]; matches=[]; unmanaged=False
    for key,task in tasks.items():
        info=ad.task_info(task)
        if info and info[1]==token:matches.append(key)
        if not info and (rt.active(task) or 'Queued' in task['status']):unmanaged=True
    if matches!=[i]:return _hold('native_identity_unconfirmed')
    done=_terminal(t.get('status'))
    if not done:return _hold('native_task_not_confirmed_terminal')
    if unmanaged:return _hold('unmanaged_work_present')
    supervisor=d.get('supervisor');pgid=d.get('pgid')
    if type(supervisor) is not int or type(pgid) is not int or min(supervisor,pgid)<=1 or supervisor==pgid:
        return _hold('invalid_process_evidence')
    if not isinstance(d.get('supervisor_birth'),str) or not d['supervisor_birth'] or not isinstance(d.get('leader_birth'),str) or not d['leader_birth']:
        return _hold('invalid_process_evidence')
    native=(done['enqueued_at'],done['start'])
    exit_code=None
    legacy_phase=None
    try:
        if 'launch_id' in d:
            receipt=waiting.read_waiting_for_outcome(path.parent,token)
            launch=waiting.verified_launch(path.parent,receipt,task=i,created=d['created_at'],
                                           token=token,kind=ad.task_info(t)[0],native=native)
            if (d['launch_id']!=launch['launch_id'] or supervisor!=launch['owner_pid']
                    or d['supervisor_birth']!=launch['supervisor_birth']):
                return _hold('launch_identity_uncertain')
            exit_code=waiting.recovery_exit(path.parent,launch,pgid)
        else:
            # An incomplete modern lease must never use the legacy path.
            root=path.parent/'resource-outcomes'
            if any(rt.exists_strict(root/(token+suffix)) for suffix in
                   ('-launch.json','-pending.json','-exit.json')):
                return _hold('launch_identity_uncertain')
            if rt.exists_strict(path.parent/'resource-waiting'/(token+'.json')):
                receipt=waiting.read_waiting_for_outcome(path.parent,token)
                if not waiting.valid_legacy_wait(receipt,task=i,created=d['created_at'],token=token,
                                                 kind=ad.task_info(t)[0],supervisor=supervisor):
                    return _hold('launch_identity_uncertain')
                legacy_phase=receipt['phase']
    except (OSError,ValueError,KeyError,TypeError,RecursionError,rt.Deferred):
        return _hold('launch_identity_uncertain')
    helper=None
    try:
        has_helper=helper_protocol.has_evidence(path.parent,token)
        if has_helper or 'owned_helper_protocol' in d:
            if (not has_helper or type(d.get('owned_helper_protocol')) is not int
                    or d['owned_helper_protocol'] not in (helper_protocol.PROTOCOL,helper_protocol.COOPERATIVE_PROTOCOL)
                    or 'launch_id' not in d):
                return _hold('owned_helper_confirmation_pending')
            if d.get('cooperative_scope_uncertain') is not None:
                return _hold('owned_helper_confirmation_pending')
            helper=helper_protocol.recovery_evidence(path.parent,launch,d['owned_helper_protocol'])
    except (OSError,ValueError,TypeError,KeyError,RecursionError,rt.Deferred):
        return _hold('owned_helper_confirmation_pending')
    births={supervisor:d['supervisor_birth'],pgid:d['leader_birth']}
    if helper is not None:
        helper_births=[(helper['guardian_pid'],helper['guardian_birth']),
                       (helper['child_pid'],helper['child_birth'])]
        if helper['protocol']==helper_protocol.COOPERATIVE_PROTOCOL:
            helper_births.append((helper['worker_pid'],helper['worker_birth']))
        for pid,birth in helper_births:
            if pid in births:return _hold('invalid_process_evidence')
            births[pid]=birth
    for key in ('observed','remaining','known'):
        observed=d.get(key,{})
        if not isinstance(observed,dict):return _hold('invalid_process_evidence')
        for k,v in observed.items():
            if not isinstance(k,str) or not k.isascii() or not k.isdecimal() or int(k)<=1 or not isinstance(v,str) or not v:
                return _hold('invalid_process_evidence')
            pid=int(k)
            if pid in births and births[pid]!=v:return _hold('conflicting_process_evidence')
            births[pid]=v
    # Recorded or transitively observed group membership is sufficient to
    # HOLD, never to prove ownership or authorize a signal.
    ids=set(births)
    groups=set(ids)
    recorded=d.get('known_groups',[])
    if not isinstance(recorded,list) or any(type(g) is not int or g<=1 for g in recorded):
        return _hold('invalid_process_evidence')
    groups.update(recorded)
    if not rows:return _hold('process_snapshot_unavailable')
    reused=sorted(pid for pid in births if pid in rows and rows[pid][2]!=births[pid])
    detached=sorted(pid for pid in births if pid not in (supervisor,pgid) and pid in rows
                    and rows[pid][1]!=pgid and rows[pid][2]==births[pid]
                    and not rows[pid][3].startswith('Z'))
    residual=sorted(pid for pid,row in rows.items() if pid in ids or row[0] in ids or row[1] in groups)
    if residual:
        return _hold('residual_process_evidence',task=str(i),reused_pids=reused,
                     observed_detached_pids=detached,residual_pids=residual)
    evidence={'task':str(i),'token':m[1],'created_at':d['created_at'],'result':done['result'],'end':done['end'],
              'enqueued_at':native[0],'start':native[1],'launch_id':d.get('launch_id'),
              'exit_code':exit_code,'legacy_phase':legacy_phase,
              'ids_checked':sorted(ids),'pgid':pgid,'groups_checked':sorted(groups)}
    if helper is not None:evidence['owned_helper']=helper
    return {'status':'candidate','reason':'needs_two_locked_samples','evidence':evidence}

def check(path, raw, s, rows):
    return _assessment(path, raw, s, rows).get('evidence')

def _read_lease(path):
    # Sample one owner-only regular file, not an unchecked symlink or FIFO.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or st.st_mode&0o077:
            raise ValueError('unsafe lease record')
        raw=f.read(MAX_LEASE_BYTES+1)
        if len(raw)>MAX_LEASE_BYTES:raise ValueError('lease record too large')
        return st,raw

def _recovery_journal(token):
    # The normal and final launch checks already fence any such filename.
    return rt.emergency_path('v2-'+token+'-recovery')

def _journal_exists(token):
    return (rt.exists_strict(_recovery_journal(token)) or rt.exists_strict(rt.emergency_path('v2-'+token))
            or rt.exists_strict(rt.cleanup_path('v2-'+token)))

def inspect(token):
    """One bounded read-only observation; never authorization or proof of absence."""
    if re.fullmatch(r'[0-9a-f]{32}',token) is None:raise ValueError('invalid lease token')
    path=rt.lease_path('v2-'+token)
    try:
        if _journal_exists(token):return _hold('emergency_or_recovery_journal_present')
        _,raw=_read_lease(path)
        rt.activate_protected_fixture_observer()
        result=_assessment(path,raw,rt.state(),snapshot())
        # A journal appearing after the sample is still a hold.
        if _journal_exists(token):return _hold('emergency_or_recovery_journal_present')
        if result['status']=='candidate':
            return {'status':'observed','reason':result['reason'],'task':result['evidence']['task']}
        return result
    except (rt.Deferred,OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError):
        return _hold('evidence_unavailable')

def _archive_locked(path, token, archive, evidence, checks):
    """Fence first, then publish durable audit and archive; no fault authorizes a launch."""
    pending=_recovery_journal(token)
    fd=os.open(pending,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as stream:
        json.dump({'phase':'archiving','source':path.name,'archive':archive.name,'evidence':evidence.name},stream)
        stream.flush()
        os.fsync(stream.fileno())
    rt.sync_directory(rt.S)
    rt.write_lease(evidence,{'checks':checks,'archive':str(archive),
                   'checked_at':datetime.datetime.now().astimezone().isoformat(),
                   'contract':'cooperative foreground; no processes signalled; no replay'})
    rt.sync_directory(rt.S)
    os.rename(path,archive)
    rt.sync_directory(rt.S)
    # The proven archive and audit are already durable. An interruption or
    # failure to sync removal can only restore a conservative hold on reboot.
    pending.unlink()
    try:rt.sync_directory(rt.S)
    except OSError:pass

def _state_sample(gate):
    # Reuse the protected transport's existing read-only observation view
    # for exactly one fresh native snapshot. Never retain custody/verified
    # history across the second sample, process inspection, or archive.
    transport=rt.SOURCE_DELIVERY
    scope=getattr(transport,'dispatch_read_scope',None)
    if scope is None:
        if rt.INSTALLED and transport is not None:
            raise rt.Deferred('protected recovery observation unavailable')
        return rt.state()
    if gate is None or gate.fd is None:
        raise rt.Deferred('protected recovery gate unavailable')
    try:
        with scope(gate):
            return rt.state()
    except (RuntimeError,OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,subprocess.SubprocessError):
        # Scope entry/exit can fail before or after rt.state() normalizes
        # protected read errors. Preserve the same deny-only observation
        # contract; the dispatcher deadline is deliberately not caught.
        raise rt.Deferred('protected queue observation unavailable') from None


def recover_locked(gate=None):
    """Caller holds the global gate; protected observations require that live gate.
    Per-job lock acquired nonblocking; no lock inversion wait.
    """
    recovered=[]
    for name in sorted(rt.lease_names(v2_only=True)):
        path=rt.S/name
        m=NAME.fullmatch(path.name)
        if not m:continue
        token=m[1]
        try:
            with rt.lock(rt.S/('resource-v2-'+token+'.lock')):
                if _journal_exists(token):continue
                st,raw=_read_lease(path)
                first=check(path,raw,_state_sample(gate),snapshot())
                if not first:continue
                time.sleep(.25)
                second=check(path,raw,_state_sample(gate),snapshot())
                current,check_bytes=_read_lease(path)
                if first!=second or check_bytes!=raw or (current.st_dev,current.st_ino)!=(st.st_dev,st.st_ino) or _journal_exists(token):continue
                stamp=datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')
                archive=rt.S/('resource-v2-lease-recovered-'+first['task']+'-'+token+'-'+stamp+'.json')
                evidence=archive.with_name(archive.stem+'-evidence.json')
                if rt.exists_strict(archive) or rt.exists_strict(evidence):continue
                _archive_locked(path,token,archive,evidence,[first,second])
                recovered.append(first['task'])
                print('RECOVERED orphan lease task='+first['task'],flush=True)
        except (rt.Deferred,OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError):
            # The lease or durable recovery journal remains. No retry, cleanup,
            # signal, mutation of unrelated tasks, or replay permission follows.
            continue
    return recovered

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inspect',required=True,metavar='TOKEN',help='read-only observation of one v2 orphan')
    args=parser.parse_args()
    try:print(json.dumps(inspect(args.inspect),sort_keys=True))
    except ValueError:parser.error('expected a 32-character lowercase hex token')

if __name__=='__main__':main()
