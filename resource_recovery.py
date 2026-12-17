"""Fail-closed, cooperative orphan recovery. Never signals or replays a process."""
import datetime, json, os, re, stat, time, subprocess
import resource_runtime as rt
import resource_admission as ad

NAME = re.compile(r'^resource-v2-([0-9a-f]{32})-lease\.json$')
def snapshot():
    """Reject incomplete/malformed process listings; never infer absence from a failed sample."""
    rows={}
    for line in subprocess.check_output(['/bin/ps','-axo','pid=,ppid=,pgid=,state=,lstart='],text=True,timeout=5).splitlines():
        parts=line.strip().split(maxsplit=4)
        if len(parts)!=5 or not all(x.isdecimal() for x in parts[:3]) or not parts[3] or not parts[4]:
            raise ValueError('incomplete process listing')
        pid,ppid,pgid=map(int,parts[:3])
        if pid in rows:raise ValueError('duplicate process identity')
        rows[pid]=(ppid,pgid,parts[4],parts[3])
    if os.getpid() not in rows:raise ValueError('own process missing from listing')
    return rows

def check(path, raw, s, rows):
    m=NAME.fullmatch(path.name)
    if not m:return None
    d=json.loads(raw)
    if d.get('phase') not in ('running','stopping','unresolved'):return None
    i=d.get('task'); t=s['tasks'].get(str(i)); info=ad.task_info(t) if t else None
    if not info or info[1]!=m[1] or not d.get('created_at') or rt.identity(t)!=d['created_at']:return None
    done=t.get('status',{}).get('Done')
    if not isinstance(done,dict) or not done.get('end') or 'result' not in done:return None
    # Never recover in the presence of an untracked/legacy running job.
    if any(rt.active(x) and not ad.task_info(x) for x in s['tasks'].values()):return None
    if any('Queued' in x['status'] and not ad.task_info(x) for x in s['tasks'].values()):return None
    supervisor=d.get('supervisor'); pgid=d.get('pgid')
    if type(supervisor) is not int or type(pgid) is not int or min(supervisor,pgid)<=1:return None
    if not isinstance(d.get('supervisor_birth'),str) or not d['supervisor_birth'] or not isinstance(d.get('leader_birth'),str) or not d['leader_birth']:return None
    ids={supervisor,pgid}
    for key in ('observed','remaining','known'):
        observed=d.get(key,{})
        if not isinstance(observed,dict):return None
        for k,v in observed.items():
            if not isinstance(k,str) or not k.isdecimal() or int(k)<=1 or not isinstance(v,str) or not v:return None
            ids.add(int(k))
    # Check original and observed process-group identities, including a former
    # descendant that became a group leader and exited before recovery.
    groups=set(ids)
    recorded=d.get('known_groups',[])
    if not isinstance(recorded,list) or any(type(g) is not int or g<=1 for g in recorded):return None
    groups.update(recorded)
    if any(pid in ids or row[0] in ids or row[1] in groups for pid,row in rows.items()):return None
    if not rows:return None
    return {'task':str(i),'token':m[1],'created_at':d['created_at'],'result':done['result'],'end':done['end'],'ids_checked':sorted(ids),'pgid':pgid,'groups_checked':sorted(groups)}

def recover_locked():
    """Caller holds the global gate. Per-job lock acquired nonblocking; no lock inversion wait."""
    recovered=[]
    for name in sorted(rt.lease_names(v2_only=True)):
        path=rt.S/name
        m=NAME.fullmatch(path.name)
        if not m:continue
        try:
            with rt.lock(rt.S/('resource-v2-'+m[1]+'.lock')):
                st=path.lstat()
                if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1:continue
                raw=path.read_bytes()
                first=check(path,raw,rt.state(),snapshot())
                if not first:continue
                time.sleep(.25)
                second=check(path,raw,rt.state(),snapshot())
                if first!=second or path.read_bytes()!=raw or path.lstat().st_ino!=st.st_ino:continue
                # Archive original first, with unique name; audit evidence precedes rename.
                stamp=datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')
                archive=rt.S/('resource-v2-lease-recovered-'+first['task']+'-'+m[1]+'-'+stamp+'.json')
                evidence=archive.with_name(archive.stem+'-evidence.json')
                if rt.exists_strict(archive) or rt.exists_strict(evidence):continue
                rt.write_lease(evidence,{'checks':[first,second],'archive':str(archive),'checked_at':datetime.datetime.now().astimezone().isoformat(),'contract':'cooperative foreground; no processes signalled; no replay'})
                os.rename(path,archive)
                recovered.append(first['task'])
                print('RECOVERED orphan lease task='+first['task'],flush=True)
        except (rt.Deferred,OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError):
            # Unknown/unreadable records stay fenced. The ordinary admission still rejects them.
            continue
    return recovered
