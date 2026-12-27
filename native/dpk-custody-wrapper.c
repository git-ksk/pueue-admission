/* Unprovisioned app-like wrapper. No Keychain function is called here.
 * In its ordinary build all inputs, including compile-time pins, HOLD.
 * The optional fixture build checks pure CF query flags only. */
#if defined(__APPLE__) && defined(PUEUE_DPK_QUERY_FIXTURE)
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <assert.h>
#include <stdio.h>

static CFDictionaryRef fixture_policy(void) {
    const void *keys[]={kSecClass,kSecUseDataProtectionKeychain,kSecAttrSynchronizable,
        kSecUseAuthenticationUI,kSecAttrAccessGroup};
    const void *values[]={kSecClassGenericPassword,kCFBooleanTrue,kCFBooleanFalse,
        kSecUseAuthenticationUIFail,CFSTR("FIXTURE001.invalid.pueueadmission.custody.unprovisioned.custody")};
    return CFDictionaryCreate(NULL,keys,values,5,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
}
int main(void) {
    CFDictionaryRef policy=fixture_policy();
    assert(policy && CFDictionaryGetCount(policy)==5);
    assert(CFEqual(CFDictionaryGetValue(policy,kSecClass),kSecClassGenericPassword));
    assert(CFDictionaryGetValue(policy,kSecUseDataProtectionKeychain)==kCFBooleanTrue);
    assert(CFDictionaryGetValue(policy,kSecAttrSynchronizable)==kCFBooleanFalse);
    assert(CFEqual(CFDictionaryGetValue(policy,kSecUseAuthenticationUI),kSecUseAuthenticationUIFail));
    assert(CFEqual(CFDictionaryGetValue(policy,kSecAttrAccessGroup),
                   CFSTR("FIXTURE001.invalid.pueueadmission.custody.unprovisioned.custody")));
    assert(!CFDictionaryContainsKey(policy,kSecValueData) && !CFDictionaryContainsKey(policy,kSecReturnData));
    assert(!CFDictionaryContainsKey(policy,kSecUseKeychain) && !CFDictionaryContainsKey(policy,kSecMatchSearchList));
    CFRelease(policy);
    puts("DPK_QUERY_FIXTURE_PASS: data protection, non-sync, UI denied, synthetic group; no Keychain operation");
    return 0;
}
#else
int main(void) { return 75; }
#endif
