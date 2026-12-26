/* Fixture only, never packaged. In-memory synthetic records arrive over the
 * same private socket as the frozen RAK3 protocol. No Security.framework
 * Keychain calls. The socketpair identifies its creator (the parent), not
 * an independently connected child; no signed-host authority is inferred.
 */
#define _DARWIN_C_SOURCE
#include "keychain-custody-wire.h"
#include <CommonCrypto/CommonHMAC.h>
#include <bsm/libbsm.h>
#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
static void wipe(void *ptr,size_t n){volatile uint8_t *p=ptr;while(n--) *p++=0;}
static bool peer(pid_t parent){
    audit_token_t token;socklen_t tn=sizeof(token);uid_t uid;gid_t gid;
    return parent>1 && getppid()==parent && getuid()==geteuid() && geteuid()!=0
        && getpeereid(0,&uid,&gid)==0 && uid==geteuid()
        && getsockopt(0,SOL_LOCAL,LOCAL_PEERTOKEN,&token,&tn)==0 && tn==sizeof(token)
        && audit_token_to_pid(token)==parent && audit_token_to_euid(token)==geteuid();
}
static bool io_exact(void *data,size_t n,bool write_data){
    uint8_t *p=data;
    while(n){ssize_t got=write_data?send(0,p,n,0):recv(0,p,n,0);
        if(got<0 && errno==EINTR) continue;
        if(got<=0) return false;
        p+=(size_t)got;n-=(size_t)got;}
    return true;
}
int main(int argc,char **argv){
    (void)argv;
    uint8_t prefix[24]={0},id[49]={0},ep[5+2*MATERIAL+32]={0},request[REQUEST]={0},response[RESPONSE]={0},tag[32]={0};
    const uint8_t domain[]="pueue-admission/keychain-epochs/v1";
    uint32_t count=0,floor=0,size=0;
    pid_t parent=getppid();
    struct timeval timeout={.tv_sec=4,.tv_usec=0};
    int enabled=1,rc=HOLD;
    if(argc!=1 || !peer(parent) ||
       setsockopt(0,SOL_SOCKET,SO_NOSIGPIPE,&enabled,sizeof(enabled))!=0 ||
       setsockopt(0,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))!=0 ||
       setsockopt(0,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))!=0 ||
       !io_exact(prefix,sizeof(prefix),false)) goto done;
    floor=load32(prefix+16);size=load32(prefix+20);
    if(all_zero(prefix,16) || floor<1 || floor>2 || size>sizeof(ep) || size<85 ||
       !io_exact(id,sizeof(id),false) || !io_exact(ep,size,false) ||
       !custody_shape(id,sizeof(id),ep,size,floor,&count)) goto done;
    uint8_t uid[4];store32(uid,(uint32_t)geteuid());
    CCHmacContext mac;CCHmacInit(&mac,kCCHmacAlgSHA256,id+17,32);
    CCHmacUpdate(&mac,domain,sizeof(domain));CCHmacUpdate(&mac,uid,sizeof(uid));
    CCHmacUpdate(&mac,prefix,16);CCHmacUpdate(&mac,id+1,16);CCHmacUpdate(&mac,ep,size-32);
    CCHmacFinal(&mac,tag);wipe(&mac,sizeof(mac));
    for(;;){
        if(!peer(parent)) goto done;
        struct pollfd p={.fd=0,.events=POLLIN};int ready=poll(&p,1,1000);
        if(ready<0&&errno==EINTR) continue;
        if(ready<0) goto done;
        if(!ready) continue;
        /* EOF is ordinary parent cleanup; no incomplete frame is accepted. */
        ssize_t peek=recv(0,request,1,MSG_PEEK);
        if(peek==0){rc=0;goto done;}
        if(peek!=1 || !io_exact(request,sizeof(request),false) || !peer(parent)) goto done;
        memset(response,0,sizeof(response));memcpy(response,magic,4);response[4]=CUSTODY_WIRE_VERSION;
        memcpy(response+8,request+48,16);
        if(!custody_select(request,sizeof(request),(uint32_t)geteuid(),prefix,id,sizeof(id),ep,size,floor,tag,response,sizeof(response))) goto done;
        if(!peer(parent)||!io_exact(response,sizeof(response),true)) goto done;
        wipe(request,sizeof(request));wipe(response,sizeof(response));
    }
done:
    wipe(prefix,sizeof(prefix));wipe(id,sizeof(id));wipe(ep,sizeof(ep));wipe(request,sizeof(request));wipe(response,sizeof(response));wipe(tag,sizeof(tag));
    return rc;
}
