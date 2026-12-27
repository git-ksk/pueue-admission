/* Synthetic frame tests for the parser shared with the disabled native reader.
 * No Security.framework, real keys, filesystem credential or manager calls.
 */
#include "keychain-custody-wire.h"

#include <assert.h>
#include <stdio.h>

enum { OWNER=501, TWO=5+2*MATERIAL+32 };
static uint8_t scope[16],request[REQUEST],identity[1+MATERIAL],epochs[TWO],response[RESPONSE],tag[32];

static void setup(unsigned op) {
    memset(scope,0x44,sizeof(scope));
    memset(request,0,sizeof(request));
    memcpy(request,magic,4);
    request[4]=CUSTODY_WIRE_VERSION; request[5]=(uint8_t)op;
    store32(request+8,OWNER);
    memcpy(request+12,scope,16); memset(request+48,0x51,16);
    identity[0]=CUSTODY_WIRE_VERSION; memset(identity+1,1,16); memset(identity+17,10,32);
    epochs[0]=CUSTODY_WIRE_VERSION; store32(epochs+1,2);
    memset(epochs+5,2,16); memset(epochs+21,20,32);
    memset(epochs+5+MATERIAL,3,16); memset(epochs+21+MATERIAL,30,32);
    memset(tag,0x37,sizeof(tag));
    memcpy(epochs+TWO-32,tag,32);
    memset(response,0,sizeof(response));
}

static bool select_at(uint32_t floor) {
    return custody_select(request,sizeof(request),OWNER,scope,identity,sizeof(identity),
                          epochs,sizeof(epochs),floor,tag,response,sizeof(response));
}

static void unchanged(void) {
    assert(all_zero(response,sizeof(response)));
}

int main(void) {
    setup(IDENTITY);
    assert(select_at(2) && load32(response+40)==1 && equal(response+24,identity+1,16)
           && equal(response+44,identity+17,32));
    setup(CURRENT);
    assert(select_at(2) && load32(response+40)==2 && equal(response+44,epochs+21+MATERIAL,32));
    setup(DECRYPT);memcpy(request+28,epochs+5,16);store32(request+44,1);
    assert(select_at(2) && load32(response+40)==1 && equal(response+44,epochs+21,32));

    setup(DECRYPT);memcpy(request+28,epochs+5,16);store32(request+44,2);
    assert(!select_at(2));unchanged();
    setup(DECRYPT);memcpy(request+28,epochs+5,16);store32(request+44,129);
    assert(!select_at(2));unchanged();
    setup(DECRYPT);memcpy(request+28,epochs+5,16);store32(request+44,UINT32_MAX);
    assert(!select_at(2));unchanged();
    setup(0xff);assert(!select_at(2));unchanged();
    setup(CURRENT);request[4]=2;assert(!select_at(2));unchanged();
    setup(CURRENT);request[6]=1;assert(!select_at(2));unchanged();
    setup(CURRENT);request[28]=1;assert(!select_at(2));unchanged();
    setup(CURRENT);request[12]^=1;assert(!select_at(2));unchanged();
    setup(CURRENT);store32(request+8,500);assert(!select_at(2));unchanged();

    setup(CURRENT);assert(!select_at(0));unchanged();
    setup(CURRENT);assert(!select_at(3));unchanged(); /* valid old set, separate higher floor */
    setup(CURRENT);store32(epochs+1,UINT32_MAX);assert(!select_at(2));unchanged();
    setup(CURRENT);store32(epochs+1,129);assert(!select_at(2));unchanged();
    setup(CURRENT);epochs[0]=2;assert(!select_at(2));unchanged();
    setup(CURRENT);tag[0]^=1;assert(!select_at(2));unchanged();
    setup(CURRENT);memcpy(epochs+5+MATERIAL,epochs+5,16);assert(!select_at(2));unchanged();
    setup(CURRENT);memcpy(epochs+21+MATERIAL,epochs+21,32);assert(!select_at(2));unchanged();
    setup(CURRENT);memcpy(epochs+21,identity+17,32);assert(!select_at(2));unchanged();

    setup(CURRENT);
    assert(!custody_select(request,sizeof(request)-1,OWNER,scope,identity,sizeof(identity),
                          epochs,sizeof(epochs),1,tag,response,sizeof(response)));unchanged();
    assert(!custody_select(request,sizeof(request),OWNER,scope,identity,sizeof(identity)-1,
                          epochs,sizeof(epochs),1,tag,response,sizeof(response)));unchanged();
    assert(!custody_select(request,sizeof(request),OWNER,scope,identity,sizeof(identity),
                          epochs,sizeof(epochs)-1,1,tag,response,sizeof(response)));unchanged();
    assert(!custody_select(request,sizeof(request),OWNER,scope,identity,sizeof(identity),
                          epochs,SIZE_MAX,1,tag,response,sizeof(response)));unchanged();
    assert(!custody_select(request,sizeof(request),OWNER,scope,identity,sizeof(identity),
                          epochs,sizeof(epochs),1,tag,response,sizeof(response)-1));unchanged();
    puts("CUSTODY_NATIVE_PARSER_PASS: 26 synthetic scope/version/epoch/floor cases");
    return 0;
}
