/* Pure CF objects; both opaque references below are synthetic sentinels. */
#include <assert.h>
#include "login-keychain-contract.h"
int main(void) {
    uint8_t deployment[16];memset(deployment,0x61,16);
    CFTypeRef chain=CFSTR("fixture-exact-chain"),access=CFSTR("fixture-only-native-access");
    CFDictionaryRef q=login_query(chain,501,deployment);
    assert(q && CFDictionaryGetCount(q)==8);
    CFArrayRef list=CFDictionaryGetValue(q,kSecMatchSearchList);
    assert(list && CFArrayGetCount(list)==1 && CFEqual(CFArrayGetValueAtIndex(list,0),chain));
    assert(CFEqual(CFDictionaryGetValue(q,kSecAttrService),CFSTR("pueue-admission.custody-v1.501.61616161616161616161616161616161")));
    assert(CFDictionaryGetValue(q,kSecUseDataProtectionKeychain)==kCFBooleanFalse);
    assert(CFDictionaryGetValue(q,kSecAttrSynchronizable)==kCFBooleanFalse);
    assert(CFDictionaryGetValue(q,kSecReturnRef)==kCFBooleanTrue);
    assert(CFDictionaryGetValue(q,kSecReturnAttributes)==kCFBooleanTrue);
    assert(CFEqual(CFDictionaryGetValue(q,kSecMatchLimit),kSecMatchLimitAll));
    assert(!CFDictionaryContainsKey(q,kSecReturnData) && !CFDictionaryContainsKey(q,kSecAttrAccount));
    CFRelease(q);
    uint8_t id[49],ep[85];memset(id,1,sizeof(id));memset(ep,2,sizeof(ep));ep[0]=1;store32(ep+1,1);
    CFDataRef identity=CFDataCreate(NULL,id,sizeof(id)),epochs=CFDataCreate(NULL,ep,sizeof(ep));
    for(enum login_item a=LOGIN_IDENTITY;a<=LOGIN_EPOCHS;a++){
        CFDictionaryRef add=login_add(chain,access,501,deployment,a,a==LOGIN_IDENTITY?identity:epochs);
        assert(add && CFDictionaryGetCount(add)==8);
        assert(CFEqual(CFDictionaryGetValue(add,kSecUseKeychain),chain));
        assert(CFEqual(CFDictionaryGetValue(add,kSecAttrAccess),access));
        assert(CFEqual(CFDictionaryGetValue(add,kSecAttrAccount),login_account(a)));
        assert(CFDictionaryGetValue(add,kSecUseDataProtectionKeychain)==kCFBooleanFalse);
        assert(CFDictionaryGetValue(add,kSecAttrSynchronizable)==kCFBooleanFalse);
        assert(!CFDictionaryContainsKey(add,kSecMatchSearchList) && !CFDictionaryContainsKey(add,kSecReturnData));
        CFRelease(add);
    }
    assert(!login_add(chain,NULL,501,deployment,LOGIN_IDENTITY,identity));
    assert(!login_add(NULL,access,501,deployment,LOGIN_IDENTITY,identity));
    assert(!login_add(chain,access,501,deployment,LOGIN_EPOCHS,identity));
    assert(!login_add(chain,access,501,deployment,0,identity));
    assert(!login_query(chain,0,deployment));memset(deployment,0,16);
    assert(!login_query(chain,501,deployment));
    CFRelease(identity);CFRelease(epochs);
    puts("LOGIN_ITEM_QUERY_FIXTURE_PASS: exact explicit target, fixed two-item namespace, no secret lookup");
    return 0;
}
