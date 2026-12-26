#ifndef PUEUE_LOGIN_KEYCHAIN_CONTRACT_H
#define PUEUE_LOGIN_KEYCHAIN_CONTRACT_H
/* Pure query construction. No keychain lookup, creation, or ACL mutation. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include "keychain-custody-wire.h"

enum login_item {LOGIN_IDENTITY=1,LOGIN_EPOCHS=2};
static inline CFStringRef login_service(uint32_t owner,const uint8_t deployment[16]) {
    char s[96];
    if(!owner || !deployment || all_zero(deployment,16)) return NULL;
    int n=snprintf(s,sizeof(s),"pueue-admission.custody-v1.%u.",owner);
    if(n<0 || (size_t)n+32>=sizeof(s)) return NULL;
    const char hex[]="0123456789abcdef";
    for(unsigned i=0;i<16;i++){s[n++]=hex[deployment[i]>>4];s[n++]=hex[deployment[i]&15];}
    s[n]=0;
    return CFStringCreateWithCString(NULL,s,kCFStringEncodingASCII);
}
static inline CFStringRef login_account(enum login_item item) {
    if(item==LOGIN_IDENTITY) return CFSTR("identity");
    if(item==LOGIN_EPOCHS) return CFSTR("epochs");
    return NULL;
}
/* The caller must first independently attest the exact existing login
 * reference and its owner. A default, a path alone, a database inode, a
 * user-supplied application name or an arbitrary service are not authority. */
static inline CFDictionaryRef login_query(CFTypeRef chain,uint32_t owner,const uint8_t deployment[16]) {
    if(!chain) return NULL;
    CFStringRef service=login_service(owner,deployment);
    const void *refs[]={chain};
    CFArrayRef search=CFArrayCreate(NULL,refs,1,&kCFTypeArrayCallBacks);
    const void *keys[]={kSecClass,kSecAttrService,kSecMatchSearchList,kSecMatchLimit,
        kSecReturnAttributes,kSecReturnRef,kSecUseDataProtectionKeychain,kSecAttrSynchronizable};
    const void *values[]={kSecClassGenericPassword,service,search,kSecMatchLimitAll,
        kCFBooleanTrue,kCFBooleanTrue,kCFBooleanFalse,kCFBooleanFalse};
    CFDictionaryRef q=service&&search?CFDictionaryCreate(NULL,keys,values,8,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks):NULL;
    if(search) CFRelease(search);
    if(service) CFRelease(service);
    return q;
}
/* Explicit init only. The only values accepted are the fixed two formats.
 * This builder never calls SecItemAdd. An exact native-only access object
 * must already be attested by the enrollment authority. No update/replace. */
static inline CFDictionaryRef login_add(CFTypeRef chain,CFTypeRef access,uint32_t owner,
      const uint8_t deployment[16],enum login_item item,CFDataRef value) {
    CFStringRef account=login_account(item);
    if(!chain || !access || !account || !value || CFGetTypeID(value)!=CFDataGetTypeID()) return NULL;
    CFIndex n=CFDataGetLength(value);
    if((item==LOGIN_IDENTITY && n!=1+MATERIAL) || (item==LOGIN_EPOCHS && n!=5+MATERIAL+32)) return NULL;
    const UInt8 *data=CFDataGetBytePtr(value);
    if(!data || data[0]!=CUSTODY_WIRE_VERSION ||
       (item==LOGIN_IDENTITY && (all_zero(data+1,16)||all_zero(data+17,32))) ||
       (item==LOGIN_EPOCHS && (load32(data+1)!=1 || all_zero(data+5,16)||all_zero(data+21,32)||all_zero(data+53,32)))) return NULL;
    CFStringRef service=login_service(owner,deployment);
    const void *keys[]={kSecClass,kSecAttrService,kSecAttrAccount,kSecUseKeychain,kSecAttrAccess,
        kSecValueData,kSecUseDataProtectionKeychain,kSecAttrSynchronizable};
    const void *values[]={kSecClassGenericPassword,service,account,chain,access,value,kCFBooleanFalse,kCFBooleanFalse};
    CFDictionaryRef q=service?CFDictionaryCreate(NULL,keys,values,8,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks):NULL;
    if(service) CFRelease(service);
    return q;
}
#endif
