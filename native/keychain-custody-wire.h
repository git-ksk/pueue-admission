#ifndef PUEUE_KEYCHAIN_CUSTODY_WIRE_H
#define PUEUE_KEYCHAIN_CUSTODY_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum { CUSTODY_WIRE_VERSION=1, REQUEST=64, RESPONSE=76, MATERIAL=48,
       EPOCH_LIMIT=128, IDENTITY=1, CURRENT=2, DECRYPT=3, HOLD=75 };
static const uint8_t magic[4]={'R','A','K','3'};

static inline bool equal(const void *a,const void *b,size_t n) {
    const uint8_t *x=a,*y=b;
    volatile uint8_t diff=0;
    for(size_t i=0;i<n;i++) diff|=(uint8_t)(x[i]^y[i]);
    return diff==0;
}
static inline bool all_zero(const uint8_t *x,size_t n) {
    volatile uint8_t accum=0;
    for(size_t i=0;i<n;i++) accum|=x[i];
    return accum==0;
}
static inline uint32_t load32(const uint8_t *p) {
    return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3];
}
static inline void store32(uint8_t *p,uint32_t value) {
    p[0]=(uint8_t)(value>>24); p[1]=(uint8_t)(value>>16); p[2]=(uint8_t)(value>>8); p[3]=(uint8_t)value;
}
static inline bool custody_request(const uint8_t *request,size_t size,uint32_t owner,const uint8_t *deployment) {
    if(!request || size!=REQUEST || !owner || !deployment || all_zero(deployment,16)
       || !equal(request,magic,4) || request[4]!=CUSTODY_WIRE_VERSION || request[6] || request[7]
       || load32(request+8)!=owner || !equal(request+12,deployment,16)) return false;
    switch(request[5]) {
        case IDENTITY:
        case CURRENT:
            return all_zero(request+28,20);
        case DECRYPT:
            return !all_zero(request+28,16) && load32(request+44)>=1 && load32(request+44)<=EPOCH_LIMIT;
        default:
            return false;
    }
}
static inline bool custody_shape(const uint8_t *identity,size_t isize,const uint8_t *history,size_t hsize,
                                 uint32_t min_epoch,uint32_t *count_out) {
    if(!identity || !history || !count_out || isize!=1+MATERIAL || hsize<5+MATERIAL+32
       || hsize>5+EPOCH_LIMIT*MATERIAL+32 || min_epoch<1 || min_epoch>EPOCH_LIMIT
       || identity[0]!=CUSTODY_WIRE_VERSION || history[0]!=CUSTODY_WIRE_VERSION
       || all_zero(identity+1,16) || all_zero(identity+17,32)) return false;
    uint32_t count=load32(history+1);
    if(count<min_epoch || count>EPOCH_LIMIT || hsize!=5+count*MATERIAL+32) return false;
    *count_out=count;
    return true;
}
/* The authenticated caller produces expected_tag from the actual scope and
 * records using standard HMAC; the request never supplies it or the durable
 * epoch floor. Do not modify output until every check passes. */
static inline bool custody_select(const uint8_t *request,size_t rsize,uint32_t owner,const uint8_t *deployment,
        const uint8_t *identity,size_t isize,const uint8_t *history,size_t hsize,uint32_t min_epoch,
        const uint8_t *expected_tag,uint8_t *response,size_t outsize) {
    uint32_t count;
    if(!response || outsize!=RESPONSE || !expected_tag || !custody_request(request,rsize,owner,deployment)
       || !custody_shape(identity,isize,history,hsize,min_epoch,&count)
       || !equal(expected_tag,history+hsize-32,32)) return false;
    for(uint32_t i=0;i<count;i++) {
        const uint8_t *mat=history+5+i*MATERIAL;
        if(all_zero(mat,16) || all_zero(mat+16,32) || equal(mat,identity+1,16)
           || equal(mat+16,identity+17,32)) return false;
        for(uint32_t j=0;j<i;j++) {
            const uint8_t *prior=history+5+j*MATERIAL;
            if(equal(mat,prior,16) || equal(mat+16,prior+16,32)) return false;
        }
    }
    uint32_t version=1;
    const uint8_t *material=identity+1;
    if(request[5]!=IDENTITY) {
        version=request[5]==CURRENT?count:load32(request+44);
        if(version>count) return false;
        material=history+5+(version-1)*MATERIAL;
        if(request[5]==DECRYPT && !equal(material,request+28,16)) return false;
    }
    memcpy(response+24,material,16);
    store32(response+40,version);
    memcpy(response+44,material+16,32);
    return true;
}

#endif
