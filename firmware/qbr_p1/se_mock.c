#include "qr_core.h"
/* SOFTWARE MOCK of the secure element, MAC-and-destroy style: every try irreversibly consumes a slot
 * before the answer is known, so a power cut or a hacked host MCU cannot refund it.
 * Two banks: 0 = main wallet, 1 = duress wallet. Every try burns one slot in both banks.
 * Main PIN refills both. Duress PIN refills only its own bank, otherwise somebody who was given the
 * duress PIN could reset the counter and guess the main PIN for ever. Consequence: ten duress
 * unlocks in a row with no main unlock between them close the main wallet (restore from backup). */
static void derive(const uint8_t r[32],uint8_t a,uint8_t b,uint8_t o[32]){ uint8_t m[2]={a,b}; qb_hmac(r,32,m,2,o); }
static void xor32(uint8_t *o,const uint8_t *a,const uint8_t *b){ for(int i=0;i<32;i++) o[i]=a[i]^b[i]; }
static void refill(qb_se_t *s,int k,const uint8_t sec[32]){ for(uint8_t i=0;i<QB_PIN_TRIES;i++) derive(sec,'K',i,s->slot[k][i]); s->next[k]=0; }
void qb_se_enroll(qb_se_t *s,const uint8_t rnd[32],const uint8_t *pin,const uint8_t *duress){
  uint8_t sec[2][32],w[32]; s->wiped=0;
  for(uint8_t k=0;k<2;k++){
    derive(rnd,'S',k,sec[k]); qb_hmac(sec[k],32,"tag",3,s->tag[k]); refill(s,k,sec[k]);
    for(int i=0;i<QB_PIN_TRIES;i++){ qb_hmac(s->slot[k][i],32,k?duress:pin,QB_PIN_LEN,w); xor32(s->ct[k][i],sec[k],w); }
  }
  qb_hmac(sec[0],32,"link",4,w); xor32(s->link,sec[1],w);
  qb_wipe(sec,sizeof sec); qb_wipe(w,32);
}
int qb_se_left(const qb_se_t *s){ return s->wiped?0:QB_PIN_TRIES-s->next[1]; }
int qb_se_try(qb_se_t *s,const uint8_t *pin,uint8_t key[32]){
  uint8_t w[2][32],c[2][32],t[32],idx[2]; int r=-1,k;
  if(s->wiped) return -2;
  for(k=0;k<2;k++){ idx[k]=s->next[k]; if(idx[k]<QB_PIN_TRIES) s->next[k]++; }
  for(k=0;k<2;k++) if(idx[k]<QB_PIN_TRIES){ qb_hmac(s->slot[k][idx[k]],32,pin,QB_PIN_LEN,w[k]); qb_wipe(s->slot[k][idx[k]],32); }
  for(k=1;k>=0;k--) if(idx[k]<QB_PIN_TRIES){
    xor32(c[k],s->ct[k][idx[k]],w[k]); qb_hmac(c[k],32,"tag",3,t); if(qb_ct_equal(t,s->tag[k],32)) r=k;
  }
  if(r>=0){
    for(int j=0;j<32;j++) key[j]=c[r][j];
    refill(s,r,c[r]);
    if(r==0){ qb_hmac(c[0],32,"link",4,t); xor32(w[1],s->link,t); refill(s,1,w[1]); }
  } else if(s->next[1]>=QB_PIN_TRIES){ qb_wipe(s,sizeof *s); s->wiped=1; r=-2; }
  qb_wipe(w,sizeof w); qb_wipe(c,sizeof c); qb_wipe(t,32);
  return r;
}
