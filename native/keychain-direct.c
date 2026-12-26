/*
 * Direct file-based Keychain candidate. Build-time owner/deployment/path
 * pins are supplied by a later owner-authorized installation. No CLI
 * path or item choice; no ambient search list or interactive prompts.
 * Without pins, this binary is deliberately inert.
 */
#if !defined(__APPLE__) || !defined(PUEUE_DIRECT_CUSTODY_HEADER)
int main(void) { return 75; }
#else
#define _DARWIN_C_SOURCE
#include PUEUE_DIRECT_CUSTODY_HEADER
#include "keychain-custody-wire.h"
#include <CoreFoundation/CoreFoundation.h>
#include <CommonCrypto/CommonHMAC.h>
#include <Security/Security.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>

enum { CREATE=4, ROTATE=5, ID_SIZE=1+MATERIAL,
       HISTORY_MAX=5+EPOCH_LIMIT*MATERIAL+32, BLOB_MAX=ID_SIZE+HISTORY_MAX };
static const uint8_t deployment[16]=PUEUE_DIRECT_DEPLOYMENT;
static const char chain_path[]=PUEUE_DIRECT_KEYCHAIN_PATH;
static const char lock_path[]=PUEUE_DIRECT_LOCK_PATH;
static const char enrollment[]="PUEUE-ADMISSION-ENROLL-V1";
static const uint8_t domain[]="pueue-admission/keychain-epochs/v1";

static void wipe(void *buf,size_t n) {
    volatile uint8_t *p=buf;
    while(n--) *p++=0;
}
static bool transfer(int fd,void *buf,size_t size,bool out) {
    uint8_t *p=buf;
    while(size) {
        ssize_t n=out?write(fd,p,size):read(fd,p,size);
        if(n<0 && errno==EINTR) continue;
        if(n<=0) return false;
        p+=n;size-=(size_t)n;
    }
    return true;
}
static bool exact_file(const char *path,struct stat *st) {
    char resolved[PATH_MAX];
    return path[0]=='/' && realpath(path,resolved) && !strcmp(path,resolved)
        && lstat(path,st)==0 && S_ISREG(st->st_mode) && st->st_uid==geteuid()
        && (st->st_mode&077)==0 && st->st_nlink==1;
}
static bool same_file(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino && a->st_uid==b->st_uid
        && a->st_mode==b->st_mode && a->st_nlink==b->st_nlink;
}
static bool pipe_fd(int fd) {
    struct stat st;
    return fstat(fd,&st)==0 && S_ISFIFO(st.st_mode);
}
static bool chain_open(SecKeychainRef *chain,struct stat *before) {
    char actual[PATH_MAX]={0};UInt32 len=sizeof(actual);SecKeychainStatus status=0;
    return exact_file(chain_path,before) && SecKeychainOpen(chain_path,chain)==errSecSuccess
        && SecKeychainGetPath(*chain,&len,actual)==errSecSuccess && len<sizeof(actual)
        && !strcmp(actual,chain_path) && SecKeychainGetStatus(*chain,&status)==errSecSuccess
        && (status&kSecUnlockStateStatus)!=0;
}
static bool chain_current(SecKeychainRef chain,const struct stat *before) {
    struct stat after;SecKeychainStatus status=0;
    return exact_file(chain_path,&after) && same_file(before,&after)
        && SecKeychainGetStatus(chain,&status)==errSecSuccess && (status&kSecUnlockStateStatus)!=0;
}
static bool service_name(char *service,size_t limit) {
    int n=snprintf(service,limit,"pueue-admission.direct-v1.%u.",(unsigned)geteuid());
    const char *hex="0123456789abcdef";
    if(n<0 || (size_t)n+2*sizeof(deployment)>=limit)return false;
    size_t pos=(size_t)n;
    for(size_t i=0;i<sizeof(deployment);i++) {
        service[pos++]=hex[deployment[i]>>4];service[pos++]=hex[deployment[i]&15];
    }
    service[pos]=0;return true;
}
/* Exact item, explicitly selected Keychain, duplicate/ambiguous results fail. */
static OSStatus find_item(SecKeychainRef chain,const char *service,SecKeychainItemRef *item) {
    CFStringRef id=CFStringCreateWithCString(NULL,service,kCFStringEncodingASCII);
    const void *search_values[]={chain};
    CFArrayRef search=CFArrayCreate(NULL,search_values,1,&kCFTypeArrayCallBacks);
    const void *keys[]={kSecClass,kSecAttrService,kSecAttrAccount,kSecMatchSearchList,
        kSecMatchLimit,kSecReturnRef,kSecUseDataProtectionKeychain,kSecAttrSynchronizable};
    const void *values[]={kSecClassGenericPassword,id,CFSTR("material-v1"),search,
        kSecMatchLimitAll,kCFBooleanTrue,kCFBooleanFalse,kCFBooleanFalse};
    CFDictionaryRef query=id&&search?CFDictionaryCreate(NULL,keys,values,8,
        &kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks):NULL;
    CFTypeRef result=NULL;
    OSStatus rc=query?SecItemCopyMatching(query,&result):errSecParam;
    if(rc==errSecSuccess) {
        if(!result || CFGetTypeID(result)!=CFArrayGetTypeID() || CFArrayGetCount(result)!=1
            || CFGetTypeID(CFArrayGetValueAtIndex(result,0))!=SecKeychainItemGetTypeID())rc=errSecParam;
        else *item=(SecKeychainItemRef)CFRetain(CFArrayGetValueAtIndex(result,0));
    }
    if(rc==errSecSuccess) {
        SecKeychainRef actual=NULL;char path[PATH_MAX]={0};UInt32 len=sizeof(path);
        if(SecKeychainItemCopyKeychain(*item,&actual)!=errSecSuccess || !actual
            || SecKeychainGetPath(actual,&len,path)!=errSecSuccess || len>=sizeof(path)
            || strcmp(path,chain_path))rc=errSecParam;
        if(actual)CFRelease(actual);
    }
    if(result)CFRelease(result);
    if(query)CFRelease(query);
    if(search)CFRelease(search);
    if(id)CFRelease(id);
    return rc;
}
/* A legitimate Keychain database write may replace its file. Mutation
 * acknowledgement requires the exact new bytes from the same explicit
 * dedicated path and item, not the old database inode. */
static bool verify_new_blob(const char *service,const uint8_t *blob,size_t size) {
    struct stat initial;
    SecKeychainRef chain=NULL;
    SecKeychainItemRef item=NULL;
    void *raw=NULL;UInt32 n=0;
    bool ok=chain_open(&chain,&initial) && find_item(chain,service,&item)==errSecSuccess && item
        && SecKeychainItemCopyAttributesAndData(item,NULL,NULL,NULL,&n,&raw)==errSecSuccess
        && raw && n==size && equal(raw,blob,size) && chain_current(chain,&initial);
    if(raw) {wipe(raw,n);SecKeychainItemFreeAttributesAndData(NULL,raw);}
    if(item)CFRelease(item);
    if(chain)CFRelease(chain);
    return ok;
}
static void epoch_tag(const uint8_t *req,const uint8_t *blob,size_t size,uint8_t tag[32]) {
    CCHmacContext mac;
    CCHmacInit(&mac,kCCHmacAlgSHA256,blob+17,32);
    CCHmacUpdate(&mac,domain,sizeof(domain));
    CCHmacUpdate(&mac,req+8,20);
    CCHmacUpdate(&mac,blob+1,16);
    CCHmacUpdate(&mac,blob+ID_SIZE,size-ID_SIZE-32);
    CCHmacFinal(&mac,tag);wipe(&mac,sizeof(mac));
}
static bool fresh(uint8_t *material) {
    return SecRandomCopyBytes(kSecRandomDefault,MATERIAL,material)==errSecSuccess
        && !all_zero(material,16) && !all_zero(material+16,32);
}
/* Existing custody wire/layout/HMAC is reused. For explicit mutation
 * operations the validation/response request is CURRENT, not a new protocol. */
static bool valid_request(const uint8_t *req,uint8_t normalized[REQUEST]) {
    memcpy(normalized,req,REQUEST);
    if(req[5]==ROTATE) {
        normalized[5]=DECRYPT;
        if(!custody_request(normalized,REQUEST,PUEUE_DIRECT_OWNER_UID,deployment))return false;
        normalized[5]=CURRENT;memset(normalized+28,0,20);
    } else if(req[5]==CREATE)normalized[5]=CURRENT;
    return custody_request(normalized,REQUEST,PUEUE_DIRECT_OWNER_UID,deployment);
}
static bool operate(const uint8_t *req,const uint8_t *normalized,uint8_t *response) {
    uint8_t blob[BLOB_MAX]={0},tag[32]={0};
    uint32_t count=0;size_t size=0;bool ok=false;
    struct stat file,lockbefore,lockopen;
    int lockfd=-1;
    char service[96]={0};
    SecKeychainRef chain=NULL;
    SecKeychainItemRef item=NULL;
    UInt32 raw_size=0;void *raw=NULL;
    if(!exact_file(lock_path,&lockbefore) ||
       (lockfd=open(lock_path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK))<0 ||
       fstat(lockfd,&lockopen)!=0 || !same_file(&lockbefore,&lockopen) ||
       flock(lockfd,(req[5]==CREATE||req[5]==ROTATE?LOCK_EX:LOCK_SH)|LOCK_NB)!=0 ||
       !chain_open(&chain,&file) || !service_name(service,sizeof(service)))goto done;
    OSStatus found=find_item(chain,service,&item);
    if(req[5]==CREATE) {
        // Owner must enroll the exact non-secret placeholder manually.
        // Never add a Keychain item: default-chain fallback is forbidden.
        if(found!=errSecSuccess || !item ||
            SecKeychainItemCopyAttributesAndData(item,NULL,NULL,NULL,&raw_size,&raw)!=errSecSuccess
            || !raw || raw_size!=sizeof(enrollment)-1 || !equal(raw,enrollment,raw_size))goto done;
        blob[0]=1;blob[ID_SIZE]=1;count=1;
        if(!fresh(blob+1) || !fresh(blob+ID_SIZE+5))goto done;
        store32(blob+ID_SIZE+1,count);size=ID_SIZE+5+count*MATERIAL+32;
        epoch_tag(normalized,blob,size,tag);memcpy(blob+size-32,tag,32);
        if(!custody_select(normalized,REQUEST,PUEUE_DIRECT_OWNER_UID,deployment,blob,ID_SIZE,
             blob+ID_SIZE,size-ID_SIZE,1,tag,response,RESPONSE) || !chain_current(chain,&file))goto done;
        if(SecKeychainItemModifyAttributesAndData(item,NULL,(UInt32)size,blob)!=errSecSuccess)goto done;
    } else {
        if(found!=errSecSuccess || !item ||
            SecKeychainItemCopyAttributesAndData(item,NULL,NULL,NULL,&raw_size,&raw)!=errSecSuccess
            || !raw || raw_size>ID_SIZE+HISTORY_MAX || raw_size<ID_SIZE+5+MATERIAL+32)goto done;
        size=raw_size;memcpy(blob,raw,size);
        if(!custody_shape(blob,ID_SIZE,blob+ID_SIZE,size-ID_SIZE,1,&count))goto done;
        epoch_tag(normalized,blob,size,tag);
        if(!custody_select(normalized,REQUEST,PUEUE_DIRECT_OWNER_UID,deployment,blob,ID_SIZE,
             blob+ID_SIZE,size-ID_SIZE,1,tag,response,RESPONSE))goto done;
        if(req[5]==ROTATE) {
            /* CAS under the exclusive owner lock. No same-reference
             * duplicate rotation even after lost acknowledgement. */
            if(count>=EPOCH_LIMIT || load32(req+44)!=count
                || !equal(req+28,blob+ID_SIZE+5+(count-1)*MATERIAL,16)
                || !fresh(blob+size-32))goto done;
            count++;store32(blob+ID_SIZE+1,count);size+=MATERIAL;
            epoch_tag(normalized,blob,size,tag);memcpy(blob+size-32,tag,32);
            if(!custody_select(normalized,REQUEST,PUEUE_DIRECT_OWNER_UID,deployment,blob,ID_SIZE,
                 blob+ID_SIZE,size-ID_SIZE,1,tag,response,RESPONSE) || !chain_current(chain,&file))goto done;
            if(SecKeychainItemModifyAttributesAndData(item,NULL,(UInt32)size,blob)!=errSecSuccess)goto done;
        }
    }
    ok=(req[5]==CREATE||req[5]==ROTATE)
        ? verify_new_blob(service,blob,size):chain_current(chain,&file);
done:
    if(raw) {
        wipe(raw,raw_size);
        SecKeychainItemFreeAttributesAndData(NULL,raw);
    }
    if(item)CFRelease(item);
    if(chain)CFRelease(chain);
    if(lockfd>=0)close(lockfd);
    wipe(blob,sizeof(blob));wipe(tag,sizeof(tag));
    return ok;
}
int main(int argc,char **argv) {
    (void)argv;
    Boolean interaction=true;
    SecCodeRef self=NULL;
    uint8_t req[REQUEST]={0},normalized[REQUEST]={0},response[RESPONSE]={0};
    uint8_t extra=0;
    bool signed_code=SecCodeCopySelf(kSecCSDefaultFlags,&self)==errSecSuccess && self
        && SecCodeCheckValidity(self,kSecCSStrictValidate,NULL)==errSecSuccess;
    if(self)CFRelease(self);
    if(argc!=1 || getuid()!=geteuid() || geteuid()!=PUEUE_DIRECT_OWNER_UID || !geteuid()
        || !signed_code || !pipe_fd(STDIN_FILENO) || !pipe_fd(STDOUT_FILENO)
        || SecKeychainSetUserInteractionAllowed(false)!=errSecSuccess
        || SecKeychainGetUserInteractionAllowed(&interaction)!=errSecSuccess || interaction
        || !transfer(STDIN_FILENO,req,sizeof(req),false) || read(STDIN_FILENO,&extra,1)!=0
        || !valid_request(req,normalized))goto hold;
    memcpy(response,magic,4);response[4]=CUSTODY_WIRE_VERSION;
    memcpy(response+8,req+48,16);
    if(!operate(req,normalized,response) || !transfer(STDOUT_FILENO,response,sizeof(response),true))goto hold;
    wipe(req,sizeof(req));wipe(normalized,sizeof(normalized));wipe(response,sizeof(response));
    return 0;
hold:
    wipe(req,sizeof(req));wipe(normalized,sizeof(normalized));wipe(response,sizeof(response));
    return HOLD;
}
#endif
