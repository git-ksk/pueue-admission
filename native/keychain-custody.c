/*
 * Source-only adapter. There is NO platform access, including when this
 * branch is built with non-production deployment pins. No CLI operations.
 */
#if !defined(__APPLE__) || !defined(PUEUE_CUSTODY_ACTIVATION_HEADER)
int main(void) { return 75; }
#else
#define _DARWIN_C_SOURCE
#include PUEUE_CUSTODY_ACTIVATION_HEADER
#include "keychain-custody-wire.h"
#include <CoreFoundation/CoreFoundation.h>
#include <CommonCrypto/CommonHMAC.h>
#include <Security/Security.h>
#include <Security/SecCode.h>
#include <Security/SecRequirement.h>
#include <bsm/libbsm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if !defined(LOCAL_PEERTOKEN) || !defined(PUEUE_CUSTODY_OWNER_UID) || \
    !defined(PUEUE_CUSTODY_DEPLOYMENT) || !defined(PUEUE_CUSTODY_KEYCHAIN_PATH) || \
    !defined(PUEUE_CUSTODY_HOST_REQUIREMENT) || !defined(PUEUE_CUSTODY_HELPER_REQUIREMENT)
#error Missing supported peer-token API or deployment pins
#endif

enum { CHANNEL=3 };
static const uint8_t deployment[16]=PUEUE_CUSTODY_DEPLOYMENT;
static const uint8_t domain[]="pueue-admission/keychain-epochs/v1";
static const char chain_path[]=PUEUE_CUSTODY_KEYCHAIN_PATH;
static const char service_prefix[]="pueue-admission.custody-v1";

static void wipe(void *ptr,size_t n) {
    volatile uint8_t *p=ptr;
    while(n--) *p++=0;
}
static bool check_code(SecCodeRef code,CFStringRef pin) {
    SecRequirementRef requirement=NULL;
    bool ok=code && pin && SecRequirementCreateWithString(pin,kSecCSDefaultFlags,&requirement)==errSecSuccess
        && SecCodeCheckValidity(code,kSecCSDefaultFlags,requirement)==errSecSuccess;
    if(requirement) CFRelease(requirement);
    return ok;
}
/* Bind the peer's kernel audit token, effective UID and *current* parent to
 * fixed dynamic signing requirements. Neither process path nor PID alone
 * authenticates a peer. Check both before fetch and before any response. */
static bool authenticate(void) {
    int type=0;
    struct sockaddr_un addr={0};
    socklen_t n=sizeof(type),an=sizeof(addr);
    audit_token_t token;
    socklen_t tn=sizeof(token);
    uid_t peer; gid_t group;
    if(getuid()!=geteuid() || geteuid()!=PUEUE_CUSTODY_OWNER_UID || !geteuid()
       || all_zero(deployment,sizeof(deployment))
       || getsockopt(CHANNEL,SOL_SOCKET,SO_TYPE,&type,&n)!=0 || type!=SOCK_STREAM
       || getpeername(CHANNEL,(struct sockaddr *)&addr,&an)!=0
       || an<offsetof(struct sockaddr_un,sun_path) || addr.sun_family!=AF_UNIX || getpeereid(CHANNEL,&peer,&group)!=0 || peer!=geteuid()
       || getsockopt(CHANNEL,SOL_LOCAL,LOCAL_PEERTOKEN,&token,&tn)!=0 || tn!=sizeof(token)
       || audit_token_to_euid(token)!=geteuid() || getppid()<=1 || audit_token_to_pid(token)!=getppid())
        return false;
    SecCodeRef self=NULL,guest=NULL;
    CFDataRef audit=CFDataCreate(NULL,(const UInt8 *)&token,sizeof(token));
    CFDictionaryRef dict=NULL;
    const void *names[]={kSecGuestAttributeAudit},*values[]={audit};
    if(audit) dict=CFDictionaryCreate(NULL,names,values,1,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    bool ok=dict && SecCodeCopySelf(kSecCSDefaultFlags,&self)==errSecSuccess
        && check_code(self,CFSTR(PUEUE_CUSTODY_HELPER_REQUIREMENT))
        && SecCodeCopyGuestWithAttributes(NULL,dict,kSecCSDefaultFlags,&guest)==errSecSuccess
        && check_code(guest,CFSTR(PUEUE_CUSTODY_HOST_REQUIREMENT));
    if(guest) CFRelease(guest);
    if(self) CFRelease(self);
    if(dict) CFRelease(dict);
    if(audit) CFRelease(audit);
    return ok;
}
static bool transfer(void *buf,size_t size,bool write_data) {
    uint8_t *p=buf;
    while(size) {
        ssize_t got=write_data?send(CHANNEL,p,size,0):recv(CHANNEL,p,size,0);
        if(got<0 && errno==EINTR) continue;
        if(got<=0) return false;
        p+=(size_t)got; size-=(size_t)got;
    }
    return true;
}
static bool chain_open(SecKeychainRef *chain) {
    char path[PATH_MAX]={0};
    UInt32 len=sizeof(path);
    SecKeychainStatus status=0;
    struct stat file;
    return chain_path[0]=='/' && lstat(chain_path,&file)==0 && S_ISREG(file.st_mode)
        && file.st_uid==geteuid() && file.st_nlink==1 && (file.st_mode&077)==0
        && SecKeychainOpen(chain_path,chain)==errSecSuccess
        && SecKeychainGetPath(*chain,&len,path)==errSecSuccess && len<sizeof(path)
        && !strcmp(path,chain_path)
        && SecKeychainGetStatus(*chain,&status)==errSecSuccess && (status&kSecUnlockStateStatus)!=0;
}
/*
 * Do not mistake SecTrustedApplicationCopyData for an ACL subject:
 * Apple returns the display path, not the stored signing requirement.
 * There is no approved exact ACL verifier for this reader yet. The
 * phase gate below stops entry before any Keychain API call, and the
 * item gate separately stops reads. No private Security SPI fallback.
 */
static bool exact_acl_authority_available(void) {
    return false;
}
static bool item_access(SecKeychainItemRef item) {
    (void)item;
    return false;
}
static bool items(SecKeychainRef chain,CFTypeRef *result,SecKeychainItemRef *identity,SecKeychainItemRef *epochs) {
    char service[96];
    int count=snprintf(service,sizeof(service),"%s.%u.",service_prefix,(unsigned)geteuid());
    if(count<0 || (size_t)count+2*sizeof(deployment)>=sizeof(service)) return false;
    static const char hex[]="0123456789abcdef";
    size_t pos=(size_t)count;
    for(size_t i=0;i<sizeof(deployment);i++) {
        service[pos++]=hex[deployment[i]>>4];service[pos++]=hex[deployment[i]&15];
    }
    service[pos]=0;
    CFStringRef service_id=CFStringCreateWithCString(NULL,service,kCFStringEncodingASCII);
    const void *keychains[]={chain};
    CFArrayRef search=CFArrayCreate(NULL,keychains,1,&kCFTypeArrayCallBacks);
    const void *ks[]={kSecClass,kSecAttrService,kSecMatchSearchList,kSecMatchLimit,
        kSecReturnAttributes,kSecReturnRef,kSecUseDataProtectionKeychain,kSecAttrSynchronizable};
    const void *vs[]={kSecClassGenericPassword,service_id,search,kSecMatchLimitAll,
        kCFBooleanTrue,kCFBooleanTrue,kCFBooleanFalse,kCFBooleanFalse};
    CFDictionaryRef filter=NULL;
    if(service_id && search) filter=CFDictionaryCreate(NULL,ks,vs,8,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    bool ok=filter && SecItemCopyMatching(filter,result)==errSecSuccess && *result
        && CFGetTypeID(*result)==CFArrayGetTypeID() && CFArrayGetCount(*result)==2;
    if(ok) for(CFIndex i=0;i<2;i++) {
        CFTypeRef row=CFArrayGetValueAtIndex(*result,i);
        if(!row || CFGetTypeID(row)!=CFDictionaryGetTypeID()) {ok=false;break;}
        CFTypeRef account=CFDictionaryGetValue(row,kSecAttrAccount), item=CFDictionaryGetValue(row,kSecValueRef);
        CFTypeRef item_service=CFDictionaryGetValue(row,kSecAttrService);
        if(!account || CFGetTypeID(account)!=CFStringGetTypeID() || !item || CFGetTypeID(item)!=SecKeychainItemGetTypeID()
           || !item_service || !CFEqual(item_service,service_id)) {ok=false;break;}
        if(CFEqual(account,CFSTR("identity")) && !*identity) *identity=(SecKeychainItemRef)item;
        else if(CFEqual(account,CFSTR("epochs")) && !*epochs) *epochs=(SecKeychainItemRef)item;
        else {ok=false;break;}
    }
    if(filter) CFRelease(filter);
    if(search) CFRelease(search);
    if(service_id) CFRelease(service_id);
    return ok && *identity && *epochs;
}
static bool fetch(SecKeychainItemRef item,void **raw,UInt32 *size) {
    return item_access(item) && SecKeychainItemCopyAttributesAndData(item,NULL,NULL,NULL,size,raw)==errSecSuccess && *raw;
}
static void release_secret(void *data,UInt32 size) {
    if(data) {
        wipe(data,size);
        SecKeychainItemFreeAttributesAndData(NULL,data);
    }
}
static bool select_material(const uint8_t *request,uint8_t *response) {
    struct stat before,after;
    SecKeychainRef chain=NULL;
    CFTypeRef set=NULL;
    SecKeychainItemRef identity=NULL,epochs=NULL;
    UInt32 isize=0,esize=0;
    void *idata=NULL,*edata=NULL;
    uint8_t tag[32]={0};
    bool ok=false;
    uint32_t count=0,min_epoch=0;
    /* Until a separately attested monotonic epoch floor is available, no
     * signed item can by itself establish that this is the latest set. */
    if(min_epoch==0 || lstat(chain_path,&before)!=0 || !chain_open(&chain)
       || !items(chain,&set,&identity,&epochs) || !fetch(identity,&idata,&isize)
       || !fetch(epochs,&edata,&esize) || !custody_shape(idata,isize,edata,esize,min_epoch,&count)) goto done;
    const uint8_t *id=idata,*history=edata;
    CCHmacContext mac;
    CCHmacInit(&mac,kCCHmacAlgSHA256,id+17,32);
    CCHmacUpdate(&mac,domain,sizeof(domain));
    CCHmacUpdate(&mac,request+8,20); /* authenticated fixed UID and deployment */
    CCHmacUpdate(&mac,id+1,16);
    CCHmacUpdate(&mac,history,esize-32);
    CCHmacFinal(&mac,tag);
    wipe(&mac,sizeof(mac));
    SecKeychainStatus status=0;
    if(SecKeychainGetStatus(chain,&status)!=errSecSuccess || (status&kSecUnlockStateStatus)==0
       || lstat(chain_path,&after)!=0 || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino
       || before.st_uid!=after.st_uid || before.st_mode!=after.st_mode) goto done;
    ok=custody_select(request,REQUEST,PUEUE_CUSTODY_OWNER_UID,deployment,id,isize,
                      history,esize,min_epoch,tag,response,RESPONSE);
done:
    wipe(tag,sizeof(tag));
    release_secret(edata,esize);
    release_secret(idata,isize);
    if(set) CFRelease(set);
    if(chain) CFRelease(chain);
    return ok;
}
int main(int argc,char **argv) {
    (void)argv;
    int enabled=1;
    struct timeval timeout={.tv_sec=4,.tv_usec=0};
    Boolean interaction=true;
    if(argc!=1 || !exact_acl_authority_available() || !authenticate()
       || setsockopt(CHANNEL,SOL_SOCKET,SO_NOSIGPIPE,&enabled,sizeof(enabled))!=0
       || setsockopt(CHANNEL,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))!=0
       || setsockopt(CHANNEL,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))!=0
       || SecKeychainSetUserInteractionAllowed(false)!=errSecSuccess
       || SecKeychainGetUserInteractionAllowed(&interaction)!=errSecSuccess || interaction) return HOLD;
    uint8_t request[REQUEST],response[RESPONSE];
    while(authenticate() && transfer(request,sizeof(request),false)) {
        if(!custody_request(request,sizeof(request),PUEUE_CUSTODY_OWNER_UID,deployment) || !authenticate()) break;
        memset(response,0,sizeof(response));
        memcpy(response,magic,4);response[4]=CUSTODY_WIRE_VERSION;
        memcpy(response+8,request+48,16);
        bool ok=select_material(request,response);
        if(!ok) {wipe(response+24,RESPONSE-24);response[5]=1;}
        bool sent=authenticate() && transfer(response,sizeof(response),true);
        wipe(response,sizeof(response));
        if(!ok || !sent) break;
    }
    wipe(request,sizeof(request));
    return HOLD;
}
#endif
