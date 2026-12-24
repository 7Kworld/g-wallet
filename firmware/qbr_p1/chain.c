#include "qr_core.h"
/* steps = PRF(session key, request hash, nonce, length, attempt); 20 equally likely targets: 3..12 clicks, right or left */
void qr_chain(const uint8_t key[32],const uint8_t req[32],const uint8_t nonce[16],uint8_t n,uint8_t attempt,int8_t *st){
  uint8_t in[8+32+16+3],o[32],ctr=0; int pos=32,i=0; const char *l="QBR-CHN1";
  for(int k=0;k<8;k++) in[k]=(uint8_t)l[k];
  for(int k=0;k<32;k++) in[8+k]=req[k];
  for(int k=0;k<16;k++) in[40+k]=nonce[k];
  in[56]=n; in[57]=attempt;
  while(i<n){
    if(pos==32){ in[58]=ctr++; qb_hmac(key,32,in,sizeof in,o); pos=0; }
    uint8_t b=o[pos++]; if(b>=240) continue;
    b%=20; int8_t v=(int8_t)(3+b%10); st[i++]=b>=10?v:(int8_t)-v;
  }
  qb_wipe(o,32);
}
