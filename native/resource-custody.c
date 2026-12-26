/* Source-only explicit enrollment. Default build has no Security.framework
 * dependency. Even SDK builds with arbitrary compile pins cannot pass the
 * independent maintenance/ACL/lineage gate. No installed command yet.
 */
#include <string.h>
#if !defined(__APPLE__) || !defined(PUEUE_LOGIN_ENROLLMENT_HEADER)
int main(int argc,char **argv) { (void)argc;(void)argv;return 75; }
#else
#include PUEUE_LOGIN_ENROLLMENT_HEADER
#include "login-keychain-contract.h"
#include <CommonCrypto/CommonHMAC.h>
#include <Security/SecRandom.h>
#include <unistd.h>
static const uint8_t deployment[16]=PUEUE_CUSTODY_DEPLOYMENT;
static const uint8_t domain[]="pueue-admission/keychain-epochs/v1";
static void wipe(void *ptr,size_t n){volatile uint8_t *p=ptr;while(n--) *p++=0;}

/* A future native maintenance authority must supply an independently
 * attested owner-selected existing login reference, exact native launcher
 * ACL and exclusive first-use registration fence. The independent durable
 * floor, fresh owner consent, installed manifest and no earlier lineage
 * must be verified BEFORE obtaining either reference. No compile flag,
 * env value, default selection or path can attest this. This source has no
 * implementation of that authority, so it performs no Keychain operation.
 */
static bool attest_first_use(SecKeychainRef *chain,SecAccessRef *access){
    *chain=NULL;*access=NULL;return false;
}
static bool valid_target(SecKeychainRef chain){
    SecKeychainStatus status=0;
    return chain && CFGetTypeID(chain)==SecKeychainGetTypeID() &&
        SecKeychainGetStatus(chain,&status)==errSecSuccess &&
        (status&kSecUnlockStateStatus)!=0 && (status&kSecWritePermStatus)!=0;
}
/* Any existing account in this application/deployment namespace, an
 * unexpected result shape, ambiguous lookup or access failure HOLD.
 */
static bool empty_namespace(SecKeychainRef chain){
    CFDictionaryRef q=login_query(chain,(uint32_t)geteuid(),deployment);
    CFTypeRef result=NULL;
    OSStatus status=q?SecItemCopyMatching(q,&result):errSecParam;
    bool empty=status==errSecItemNotFound && !result;
    if(result)CFRelease(result);
    if(q)CFRelease(q);
    return empty;
}
static int initialize(void){
    SecKeychainRef chain=NULL;SecAccessRef access=NULL;
    uint8_t identity[49]={0},epochs[85]={0},uid[4],tag[32]={0};
    CFDataRef identity_data=NULL,epochs_data=NULL;
    CFDictionaryRef identity_add=NULL,epochs_add=NULL;
    Boolean ui=true;int rc=HOLD;
    if(getuid()!=geteuid() || geteuid()!=PUEUE_CUSTODY_OWNER_UID || !geteuid() ||
       all_zero(deployment,16) || !attest_first_use(&chain,&access))goto done;
    if(!access || CFGetTypeID(access)!=SecAccessGetTypeID() ||
       SecKeychainSetUserInteractionAllowed(false)!=errSecSuccess ||
       SecKeychainGetUserInteractionAllowed(&ui)!=errSecSuccess || ui ||
       !valid_target(chain) || !empty_namespace(chain))goto done;
    identity[0]=1;epochs[0]=1;store32(epochs+1,1);
    if(SecRandomCopyBytes(kSecRandomDefault,MATERIAL,identity+1)!=errSecSuccess ||
       SecRandomCopyBytes(kSecRandomDefault,MATERIAL,epochs+5)!=errSecSuccess ||
       all_zero(identity+1,16)||all_zero(identity+17,32)||all_zero(epochs+5,16)||all_zero(epochs+21,32) ||
       equal(identity+1,epochs+5,16)||equal(identity+17,epochs+21,32))goto done;
    store32(uid,(uint32_t)geteuid());
    CCHmacContext mac;CCHmacInit(&mac,kCCHmacAlgSHA256,identity+17,32);
    CCHmacUpdate(&mac,domain,sizeof(domain));CCHmacUpdate(&mac,uid,4);
    CCHmacUpdate(&mac,deployment,16);CCHmacUpdate(&mac,identity+1,16);
    CCHmacUpdate(&mac,epochs,53);CCHmacFinal(&mac,tag);wipe(&mac,sizeof(mac));
    memcpy(epochs+53,tag,sizeof(tag));
    /* No-copy backing is wiped after releasing all retained CF objects.
     * Security.framework may hold internal copies; no memory-extraction
     * guarantee is claimed. No secret is serialized to a file/argv/env/log.
     */
    identity_data=CFDataCreateWithBytesNoCopy(NULL,identity,sizeof(identity),kCFAllocatorNull);
    epochs_data=CFDataCreateWithBytesNoCopy(NULL,epochs,sizeof(epochs),kCFAllocatorNull);
    identity_add=login_add(chain,access,(uint32_t)geteuid(),deployment,LOGIN_IDENTITY,identity_data);
    epochs_add=login_add(chain,access,(uint32_t)geteuid(),deployment,LOGIN_EPOCHS,epochs_data);
    if(!identity_add||!epochs_add||!empty_namespace(chain))goto done;
    if(SecItemAdd(identity_add,NULL)!=errSecSuccess)goto done;
    if(SecItemAdd(epochs_add,NULL)!=errSecSuccess)goto done;
    /* Neither inferred success nor a partial two-item insertion grants
     * authority. A separate durable attestation/recovery transaction must
     * verify both exact items and commit the enrollment witness. Never
     * automatically delete, overwrite, rotate, retire or retry either item.
     * Even if this unreachable candidate were completed, it still HOLDs.
     */
done:
    if(identity_add)CFRelease(identity_add);
    if(epochs_add)CFRelease(epochs_add);
    if(identity_data)CFRelease(identity_data);
    if(epochs_data)CFRelease(epochs_data);
    if(access)CFRelease(access);
    if(chain)CFRelease(chain);
    wipe(identity,sizeof(identity));wipe(epochs,sizeof(epochs));wipe(uid,sizeof(uid));wipe(tag,sizeof(tag));
    return rc;
}
int main(int argc,char **argv){
    if(argc!=2 || strcmp(argv[1],"init"))return HOLD;
    return initialize();
}
#endif
