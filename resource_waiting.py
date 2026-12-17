"""Observational pre-launch receipts. Never an authorization to restart/replay."""
import os, pathlib, time, re, stat, json
import resource_runtime as rt
GEN='20261217-hardening1'
def identity(k,t,kind,token):
    if not re.fullmatch('[0-9a-f]{32}',token) or not str(k).isdigit() or not rt.identity(t):raise rt.Deferred('invalid wait identity')
    return {'task':str(k),'created_at':rt.identity(t),'kind':kind,'token':token,'generation':GEN,'first_wait':time.time(),'owner_pid':os.getpid()}
def mark(rec,phase,reason,result=None):
    # No command, path, environment or credential data. Reason strings come from policy, not payload.
    root=rt.S/'resource-waiting';root.mkdir(mode=0o700,exist_ok=True);st=root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:raise rt.Deferred('unsafe waiting receipt directory')
    if phase not in ('waiting','launch-boundary','terminal'):raise ValueError('invalid wait phase')
    p=root/(rec['token']+'.json')
    if rt.exists_strict(p):
        st=p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or st.st_mode&0o077:raise rt.Deferred('unsafe waiting receipt')
        old=json.loads(p.read_text())
        if any(old.get(k)!=rec[k] for k in ('task','created_at','token','generation','kind','owner_pid')):raise rt.Deferred('waiting receipt identity mismatch')
        if old.get('phase') not in (('waiting',) if phase!='terminal' else ('launch-boundary',)):raise rt.Deferred('previous launch boundary requires reconciliation')
        rec['first_wait']=old['first_wait']
    if phase=='terminal' and not rt.exists_strict(p):raise rt.Deferred('missing launch boundary')
    rt.write_lease(p,{**rec,'phase':phase,'reason':reason,'updated':time.time(),'result':result,'auto_replay':False})
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def previous(rec):
    root=rt.S/'resource-waiting'
    if not rt.exists_strict(root):return False
    st=root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:raise rt.Deferred('unsafe waiting receipt directory')
    p=root/(rec['token']+'.json')
    if not rt.exists_strict(p):return False
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or st.st_mode&0o077:raise rt.Deferred('unsafe previous wait receipt')
    old=json.loads(p.read_text())
    if any(old.get(k)!=rec[k] for k in ('task','created_at','token','generation','kind')) or old.get('phase')!='waiting' or old.get('owner_pid')!=os.getpid():raise rt.Deferred('previous attempt requires reconciliation')
    rec['first_wait']=old['first_wait'];return True
