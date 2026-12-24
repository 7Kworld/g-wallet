#include "qr_core.h"
static const uint32_t K[64]={0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define R(x,n) (((x)>>(n))|((x)<<(32-(n))))
static void blk(qb_sha256_t *c,const uint8_t *p){
  uint32_t w[64],v[8]; int i;
  for(i=0;i<16;i++) w[i]=(uint32_t)p[4*i]<<24|(uint32_t)p[4*i+1]<<16|(uint32_t)p[4*i+2]<<8|p[4*i+3];
  for(;i<64;i++) w[i]=w[i-16]+w[i-7]+(R(w[i-15],7)^R(w[i-15],18)^(w[i-15]>>3))+(R(w[i-2],17)^R(w[i-2],19)^(w[i-2]>>10));
  for(i=0;i<8;i++) v[i]=c->h[i];
  for(i=0;i<64;i++){
    uint32_t a=v[7]+(R(v[4],6)^R(v[4],11)^R(v[4],25))+((v[4]&v[5])^(~v[4]&v[6]))+K[i]+w[i];
    uint32_t b=(R(v[0],2)^R(v[0],13)^R(v[0],22))+((v[0]&v[1])^(v[0]&v[2])^(v[1]&v[2]));
    v[7]=v[6];v[6]=v[5];v[5]=v[4];v[4]=v[3]+a;v[3]=v[2];v[2]=v[1];v[1]=v[0];v[0]=a+b;
  }
  for(i=0;i<8;i++) c->h[i]+=v[i];
}
void qb_sha256_init(qb_sha256_t *c){
  static const uint32_t h[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
  for(int i=0;i<8;i++) c->h[i]=h[i];
  c->len=0;c->n=0;
}
void qb_sha256_update(qb_sha256_t *c,const void *d,size_t n){
  const uint8_t *p=d; c->len+=n;
  while(n--){ c->buf[c->n++]=*p++; if(c->n==64){blk(c,c->buf);c->n=0;} }
}
void qb_sha256_final(qb_sha256_t *c,uint8_t o[32]){
  uint64_t b=c->len*8; uint8_t x=0x80; qb_sha256_update(c,&x,1); x=0;
  while(c->n!=56) qb_sha256_update(c,&x,1);
  for(int i=7;i>=0;i--){ x=(uint8_t)(b>>(8*i)); qb_sha256_update(c,&x,1); }
  for(int i=0;i<32;i++) o[i]=(uint8_t)(c->h[i/4]>>(24-8*(i%4)));
}
void qb_hmac(const uint8_t *k,size_t kn,const void *d,size_t n,uint8_t o[32]){
  uint8_t b[64]={0},t[32]; qb_sha256_t c; size_t i;
  if(kn>64){ qb_sha256_init(&c);qb_sha256_update(&c,k,kn);qb_sha256_final(&c,b); } else for(i=0;i<kn;i++) b[i]=k[i];
  for(i=0;i<64;i++) b[i]^=0x36;
  qb_sha256_init(&c);qb_sha256_update(&c,b,64);qb_sha256_update(&c,d,n);qb_sha256_final(&c,t);
  for(i=0;i<64;i++) b[i]^=0x36^0x5c;
  qb_sha256_init(&c);qb_sha256_update(&c,b,64);qb_sha256_update(&c,t,32);qb_sha256_final(&c,o);
  qb_wipe(b,64);qb_wipe(t,32);
}
int qb_ct_equal(const uint8_t *a,const uint8_t *b,size_t n){ uint8_t d=0; while(n--) d|=*a++^*b++; return d==0; }
void qb_wipe(void *p,size_t n){ volatile uint8_t *v=p; while(n--) *v++=0; }
