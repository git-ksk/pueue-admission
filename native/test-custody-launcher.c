/* Fixture only. A native launcher starts one pinned Python test entrypoint.
 * A fresh post-exec connect supplies the actual kernel child audit token;
 * an inherited socketpair alone would identify its creator instead.
 * This program has no Keychain API, key fd or arbitrary launch operation.
 */
#define _DARWIN_C_SOURCE
#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <bsm/libbsm.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include PUEUE_FIXTURE_PINS
static const char python[]=FIXTURE_PYTHON;
static const char runtime[]=FIXTURE_RUNTIME;
static const char script[]=FIXTURE_SCRIPT;
static const char *pin_failure="unknown";
static bool sha_match(const char *path,const char *expected){
    pin_failure="open";
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)return false;
    struct stat before,after,seen;
    CC_SHA256_CTX ctx;uint8_t data[32768],hash[32];char text[65];ssize_t n;
    bool ok=fstat(fd,&before)==0 && S_ISREG(before.st_mode) && before.st_size>0 && before.st_size<=64*1024*1024;
    pin_failure="file";
    if(ok && (before.st_uid!=0&&before.st_uid!=geteuid())){pin_failure="owner";ok=false;}
    if(ok && (before.st_mode&022)){pin_failure="mode";ok=false;}
    CC_SHA256_Init(&ctx);
    if(ok){pin_failure="read";while((n=read(fd,data,sizeof(data)))>0)CC_SHA256_Update(&ctx,data,(CC_LONG)n);ok=n==0;}
    CC_SHA256_Final(hash,&ctx);
    if(ok){pin_failure="inode";ok=fstat(fd,&after)==0 && lstat(path,&seen)==0 &&
        before.st_dev==after.st_dev && before.st_ino==after.st_ino && before.st_size==after.st_size &&
        before.st_mtimespec.tv_sec==after.st_mtimespec.tv_sec && before.st_mtimespec.tv_nsec==after.st_mtimespec.tv_nsec &&
        before.st_ctimespec.tv_sec==after.st_ctimespec.tv_sec && before.st_ctimespec.tv_nsec==after.st_ctimespec.tv_nsec &&
        before.st_dev==seen.st_dev && before.st_ino==seen.st_ino;}
    close(fd);
    for(size_t i=0;i<sizeof(hash);i++)snprintf(text+2*i,3,"%02x",hash[i]);
    if(!ok)return false;
    pin_failure="hash";
    return !strcmp(text,expected);
}
static uint64_t birth(pid_t child){
    struct proc_bsdinfo b;
    if(proc_pidinfo(child,PROC_PIDTBSDINFO,0,&b,sizeof(b))!=(int)sizeof(b) ||
       b.pbi_pid!=(uint32_t)child || b.pbi_ppid!=(uint32_t)getpid() || b.pbi_uid!=geteuid() ||
       b.pbi_ruid!=getuid() || !b.pbi_start_tvsec || b.pbi_start_tvusec>=1000000 ||
       b.pbi_start_tvsec>UINT64_MAX/1000000-1)return 0;
    return b.pbi_start_tvsec*UINT64_C(1000000)+b.pbi_start_tvusec;
}
static bool verify_peer(int fd,pid_t child,uint64_t began,SecRequirementRef requirement){
    audit_token_t token;socklen_t n=sizeof(token);uid_t uid;gid_t gid;
    char image[PROC_PIDPATHINFO_MAXSIZE]={0};
    if(!began || birth(child)!=began || proc_pidpath(child,image,sizeof(image))<=0 || strcmp(image,runtime) || getpeereid(fd,&uid,&gid)!=0 || uid!=geteuid() ||
       getsockopt(fd,SOL_LOCAL,LOCAL_PEERTOKEN,&token,&n)!=0 || n!=sizeof(token) ||
       audit_token_to_pid(token)!=child || audit_token_to_euid(token)!=geteuid())return false;
    CFDataRef data=CFDataCreate(NULL,(const UInt8 *)&token,sizeof(token));
    const void *keys[]={kSecGuestAttributeAudit},*values[]={data};
    CFDictionaryRef attrs=data?CFDictionaryCreate(NULL,keys,values,1,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks):NULL;
    SecCodeRef guest=NULL;
    bool ok=attrs && SecCodeCopyGuestWithAttributes(NULL,attrs,kSecCSDefaultFlags,&guest)==errSecSuccess &&
        SecCodeCheckValidity(guest,kSecCSDefaultFlags,requirement)==errSecSuccess &&
        birth(child)==began && sha_match(python,FIXTURE_PYTHON_SHA) && sha_match(runtime,FIXTURE_RUNTIME_SHA) &&
        sha_match(script,FIXTURE_SCRIPT_SHA);
    if(guest)CFRelease(guest);
    if(attrs)CFRelease(attrs);
    if(data)CFRelease(data);
    return ok;
}
int main(int argc,char **argv){
    (void)argv;
    const char *stage="initial-pins";
    if(argc!=1 || getuid()!=geteuid() || !geteuid()){puts("NATIVE_FIXED_LAUNCH_FIXTURE_HOLD initial-pins identity");return 75;}
    if(!sha_match(python,FIXTURE_PYTHON_SHA)){printf("NATIVE_FIXED_LAUNCH_FIXTURE_HOLD initial-pins launcher-%s\n",pin_failure);return 75;}
    if(!sha_match(runtime,FIXTURE_RUNTIME_SHA)){printf("NATIVE_FIXED_LAUNCH_FIXTURE_HOLD initial-pins runtime-%s\n",pin_failure);return 75;}
    if(!sha_match(script,FIXTURE_SCRIPT_SHA)){printf("NATIVE_FIXED_LAUNCH_FIXTURE_HOLD initial-pins script-%s\n",pin_failure);return 75;}
    CFURLRef url=CFURLCreateFromFileSystemRepresentation(NULL,(const UInt8 *)runtime,strlen(runtime),false);
    SecStaticCodeRef code=NULL;SecRequirementRef requirement=NULL;
    if(!url || SecStaticCodeCreateWithPath(url,kSecCSDefaultFlags,&code)!=errSecSuccess ||
       SecStaticCodeCheckValidity(code,kSecCSDefaultFlags,NULL)!=errSecSuccess){
        if(code)CFRelease(code);
        if(url)CFRelease(url);
        puts("NATIVE_FIXED_LAUNCH_FIXTURE_HOLD static-code");return 75;
    }
    if(SecCodeCopyDesignatedRequirement(code,kSecCSDefaultFlags,&requirement)!=errSecSuccess || !requirement){
        CFRelease(code);CFRelease(url);
        puts("NATIVE_FIXED_LAUNCH_FIXTURE_HOLD static-requirement");return 75;
    }
    CFRelease(code);CFRelease(url);
    umask(077);char dir[]="/private/tmp/pueue-launch-fixture.XXXXXX";
    bool created=mkdtemp(dir)!=NULL,bound=false;
    int listener=-1,peer=-1,rc=75;
    pid_t child=-1;uint64_t began=0;
    struct sockaddr_un addr={.sun_family=AF_UNIX};
    int count=snprintf(addr.sun_path,sizeof(addr.sun_path),"%s/c",dir);
    stage="listen";
    if(!created||count<0||(size_t)count>=sizeof(addr.sun_path))goto done;
    addr.sun_len=SUN_LEN(&addr);
    listener=socket(AF_UNIX,SOCK_STREAM,0);
    if(listener<0||fcntl(listener,F_SETFD,FD_CLOEXEC)!=0||bind(listener,(const struct sockaddr *)&addr,addr.sun_len)!=0)goto done;
    bound=true;
    if(listen(listener,1)!=0)goto done;
    stage="spawn";
    posix_spawnattr_t attr;
    if(posix_spawnattr_init(&attr)!=0)goto done;
    posix_spawn_file_actions_t actions;
    if(posix_spawn_file_actions_init(&actions)!=0){posix_spawnattr_destroy(&attr);goto done;}
    int e=posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT);
    if(!e)e=posix_spawn_file_actions_addopen(&actions,0,"/dev/null",O_RDONLY,0);
    if(!e)e=posix_spawn_file_actions_addopen(&actions,1,"/dev/null",O_WRONLY,0);
    if(!e)e=posix_spawn_file_actions_addopen(&actions,2,"/dev/null",O_WRONLY,0);
#if defined(FIXTURE_REFERENCE) && defined(FIXTURE_PYCACHE)
    char *const av[]={(char *)python,"-I","-B","-S","-X","pycache_prefix=" FIXTURE_PYCACHE,(char *)script,addr.sun_path,FIXTURE_REFERENCE,NULL};
#else
    char *const av[]={(char *)python,"-I","-B","-S",(char *)script,addr.sun_path,NULL};
#endif
    char *const env[]={NULL};
    if(!e)e=posix_spawn(&child,python,&actions,&attr,av,env);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    if(e){child=-1;goto done;}
    stage="child-birth";
    began=birth(child);
    if(!began)goto done;
    stage="child-connect";
    struct pollfd p={.fd=listener,.events=POLLIN};
#ifdef FIXTURE_REFERENCE
    if(poll(&p,1,45000)!=1)goto done;
#else
    if(poll(&p,1,5000)!=1)goto done;
#endif
    stage="peer-attestation";
    peer=accept(listener,NULL,NULL);
    struct timeval timeout={.tv_sec=2,.tv_usec=0};
    int enabled=1;
    if(peer<0||fcntl(peer,F_SETFD,FD_CLOEXEC)!=0 ||
       setsockopt(peer,SOL_SOCKET,SO_NOSIGPIPE,&enabled,sizeof(enabled))!=0 ||
       setsockopt(peer,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))!=0 ||
       setsockopt(peer,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))!=0 ||
       !verify_peer(peer,child,began,requirement))goto done;
    stage="child-challenge";
    uint8_t message=0;
    if(recv(peer,&message,1,0)!=1 || message!=0x51 || !verify_peer(peer,child,began,requirement))goto done;
    message=0x52;
    if(send(peer,&message,1,0)!=1)goto done;
    stage="child-reap";
    for(unsigned i=0;i<100;i++){
        int status=0;pid_t reaped=waitpid(child,&status,WNOHANG);
        if(reaped==child){child=-1;if(WIFEXITED(status)&&WEXITSTATUS(status)==0)rc=0;break;}
        if(reaped<0&&errno!=EINTR)break;
        usleep(20000);
    }
done:
    if(peer>=0)close(peer);
    if(listener>=0)close(listener);
    if(child>1){/* Unreaped exact spawned child; its PID cannot be reused. */
        int s=0;pid_t reaped=waitpid(child,&s,WNOHANG);
        if(reaped==child && WIFEXITED(s)){
            switch(WEXITSTATUS(s)){
                case 61:stage="child-argument-hold";break;
                case 62:stage="child-environment-hold";break;
                case 63:stage="child-socket-hold";break;
                case 64:stage="child-response-hold";break;
                case 65:stage="loaded-image-or-fd-hold";break;
            }
        }else if(reaped==0){kill(child,SIGKILL);while(waitpid(child,&s,0)<0&&errno==EINTR){}}
        rc=75;
    }
    if(bound&&unlink(addr.sun_path)!=0)rc=75;
    if(created&&rmdir(dir)!=0)rc=75;
    CFRelease(requirement);
    if(!rc)puts("NATIVE_FIXED_LAUNCH_FIXTURE_PASS");
    else printf("NATIVE_FIXED_LAUNCH_FIXTURE_HOLD %s\n",stage);
    return rc;
}
