#include "qr_core.h"
/* read everything -> open (finger, or combination when needed) -> turning chain bound to this request -> hold the sensor 2 s */
static size_t slen(const char *s,size_t m){ size_t n=0; while(n<m&&s[n]) n++; return n; }
static void put(uint8_t *o,uint64_t v,int n){ for(int i=0;i<n;i++) o[i]=(uint8_t)(v>>(8*(n-1-i))); }
static void cp(uint8_t *o,const uint8_t *a,int n){ for(int i=0;i<n;i++) o[i]=a[i]; }
void qr_req_hash(const qr_req_t *r,uint8_t out[32]){
  uint8_t b[17],n; qb_sha256_t c; qb_sha256_init(&c); qb_sha256_update(&c,"QBR-REQ-v1",10);
  b[0]=r->kind; put(b+1,r->amount,8); put(b+9,r->fee,8); qb_sha256_update(&c,b,17);
  n=(uint8_t)slen(r->unit,sizeof r->unit); qb_sha256_update(&c,&n,1); qb_sha256_update(&c,r->unit,n);
  n=(uint8_t)slen(r->who,sizeof r->who); qb_sha256_update(&c,&n,1); qb_sha256_update(&c,r->who,n);
  qb_sha256_update(&c,r->digest,32); qb_sha256_update(&c,r->challenge,32); qb_sha256_final(&c,out);
}
int qr_policy_ok(const qr_policy_t *p){
  for(int i=0;i<QR_KINDS;i++) if(p->steps[i]<QR_STEPS_MIN||p->steps[i]>QR_STEPS_MAX) return 0;
  return p->attempts>=1&&p->attempts<=5&&p->finger_tries>=1&&p->finger_tries<=5&&p->rest_ms>=300&&p->rest_ms<=3000&&p->step_max_ms>=5000&&p->step_max_ms<=60000&&p->idle_ms>=10000&&p->arm_ms<=86400000u;
}
int qr_init(qr_t *s,const qr_policy_t *p,qb_se_t *se,const uint8_t dk[32],void (*rng)(uint8_t*,size_t)){
  if(!qr_policy_ok(p)) return -1;
  qb_wipe(s,sizeof *s); s->pol=*p; s->se=se; s->rng=rng; cp(s->devkey,dk,32); if(se->wiped) s->st=QR_WIPED; return 0;
}
static int live(const qr_t *s){ return s->st>=QR_REVIEW&&s->st<=QR_CONFIRM; }
static void clear(qr_t *s){ qb_wipe(s->pin,sizeof s->pin); qb_wipe(s->step,sizeof s->step); s->pin_n=0; s->val=0; s->at=0; s->pos=0; s->n=0; s->down=0; s->moved=0; }
static void forget(qr_t *s){ qb_wipe(s->key,32); s->armed=0; }
static void cancel(qr_t *s,uint8_t why){ clear(s); s->st=QR_CANCELLED; s->why=why; }
void qr_lock(qr_t *s){ forget(s); if(live(s)) cancel(s,QR_WHY_USER); }
void qr_fault(qr_t *s){ if(live(s)){ forget(s); cancel(s,QR_WHY_FAULT); } }
/* the number on the display starts at a random place every time: an onlooker who sees only the ring learns nothing */
static void newval(qr_t *s){ uint8_t b; do s->rng(&b,1); while(b>=240); s->val=(uint8_t)(b%QR_MARKS); }
static void chain(qr_t *s,uint32_t now){
  s->rng(s->nonce,16); s->n=s->pol.steps[s->rq.kind]; qr_chain(s->key,s->rh,s->nonce,s->n,s->attempt,s->step);
  s->pos=0; s->at=0; s->moved=0; s->t_step=s->t_game=now; s->st=QR_TURN;
}
static void secret(qr_t *s){ forget(s); s->pin_n=0; newval(s); s->st=QR_SECRET; }
int qr_needs_secret(const qr_t *s,uint32_t now){
  return !s->armed||now-s->t_arm>s->pol.arm_ms||s->bad_finger>=s->pol.finger_tries||(s->rq.kind==QR_PAY&&s->rq.amount+s->rq.fee>s->pol.secret_above);
}
int qr_begin(qr_t *s,const qr_req_t *r,uint32_t now){
  size_t n=slen(r->who,sizeof r->who),u=slen(r->unit,sizeof r->unit);
  qr_tick(s,now);
  if(s->st==QR_WIPED||live(s)) return -1;                                       /* a second request never replaces the shown one */
  if(r->kind>=QR_KINDS||n<3||n>=sizeof r->who||u>=sizeof r->unit) return -1;
  for(size_t i=0;i<n;i++) if(r->who[i]<'!'||r->who[i]>'~') return -1;          /* nothing the display cannot show exactly */
  for(size_t i=0;i<u;i++) if(r->unit[i]<'A'||r->unit[i]>'Z') return -1;
  if(r->kind==QR_PAY?(!r->amount||!u||r->amount>1000000000000000000ull||r->fee>1000000000000000000ull):(r->amount||r->fee||u)) return -1;
  clear(s); s->rq=*r; qr_req_hash(r,s->rh); s->page=0; s->attempt=0; s->why=0; s->via_secret=0; s->t_last=now;
  qb_wipe(s->proof,sizeof s->proof); qb_wipe(s->mac,32); qb_wipe(s->sig,32);
  s->pages=(uint8_t)((n+23)/24+(r->kind==QR_PAY?2:r->kind==QR_SIGN?2:1)); s->st=QR_REVIEW; return 0;
}
static void fail(qr_t *s,uint32_t now){ if(++s->attempt>=s->pol.attempts){ forget(s); cancel(s,QR_WHY_ATTEMPTS); } else chain(s,now); }
void qr_click(qr_t *s,int cw,uint32_t now){
  qr_tick(s,now); if(s->down) return;                                        /* a click while the finger is on the sensor is a slip */
  s->t_last=now;
  if(s->st==QR_REVIEW){ if(cw){ if(s->page+1<s->pages) s->page++; } else if(s->page) s->page--; }
  else if(s->st==QR_SECRET) s->val=(uint8_t)((s->val+(cw?QR_MARKS-1:1))%QR_MARKS);   /* like a safe dial: the scale turns with the ring, right = smaller */
  else if(s->st==QR_TURN){ if(s->at>-99&&s->at<99) s->at=(int16_t)(s->at+(cw?1:-1)); s->moved=1; s->t_click=now; }
  else if(s->st==QR_CONFIRM){ s->at=(int16_t)(s->at+(cw?1:-1)); if(s->at>QR_SLACK||s->at<-QR_SLACK) cancel(s,QR_WHY_USER); }
}
static void done(qr_t *s,int match,uint32_t now){
  uint8_t *p=s->proof; uint32_t age=(now-s->t_arm)/1000,el=s->elapsed/10; const char *l="QBR-PRF1";
  s->counter++;
  for(int i=0;i<8;i++) p[i]=(uint8_t)l[i];
  cp(p+8,s->rh,32); cp(p+40,s->nonce,16); p[56]=s->rq.kind; p[57]=(uint8_t)(QR_F_TOUCH|QR_F_SECRET|QR_F_CHAIN|(match?QR_F_FINGER:0)|(s->via_secret?QR_F_FRESH:0)); p[58]=s->n; p[59]=(uint8_t)(s->attempt+1);
  put(p+60,s->counter,4); put(p+64,el,4); put(p+68,age,4); for(int i=72;i<QR_PROOF_LEN;i++) p[i]=0;
  qb_hmac(s->devkey,32,p,QR_PROOF_LEN,s->mac);
  if(s->rq.kind!=QR_HUMAN){ uint8_t m[41]; const char *t="QBR-TEST."; for(int i=0;i<9;i++) m[i]=(uint8_t)t[i]; cp(m+9,s->rh,32); qb_hmac(s->key,32,m,41,s->sig); }
  clear(s); s->st=QR_DONE;
}
void qr_down(qr_t *s,uint32_t now){ qr_tick(s,now); if(live(s)){ s->down=1; s->t_down=now; s->t_last=now; } }
static void nomatch(qr_t *s){ if(++s->bad_finger>=s->pol.finger_tries){ forget(s); if(s->st==QR_CONFIRM) cancel(s,QR_WHY_FINGER); else secret(s); } }
void qr_up(qr_t *s,int match,uint32_t now){
  uint32_t held=now-s->t_down; if(!s->down) return;
  qr_tick(s,now); if(!s->down) return;
  s->down=0; s->t_last=now;
  if(s->st==QR_REVIEW){
    if(s->page+1!=s->pages) return;                                           /* everything has to be read first */
    if(qr_needs_secret(s,now)) secret(s); else if(match){ s->bad_finger=0; chain(s,now); } else nomatch(s);
  } else if(s->st==QR_SECRET){
    if(held>=1000){ if(s->pin_n) s->pin[--s->pin_n]=0; else cancel(s,QR_WHY_USER); newval(s); return; }      /* hold = take back the last number */
    s->pin[s->pin_n++]=s->val; newval(s);
    if(s->pin_n==QB_PIN_LEN){
      int r=qb_se_try(s->se,s->pin,s->key); qb_wipe(s->pin,sizeof s->pin); s->pin_n=0;
      if(r==-2){ clear(s); forget(s); s->st=QR_WIPED; } else if(r>=0){ s->wallet=(uint8_t)r; s->armed=1; s->bad_finger=0; s->via_secret=1; s->t_arm=now; chain(s,now); }
    }
  } else if(s->st==QR_TURN) cancel(s,QR_WHY_USER);
  else if(s->st==QR_CONFIRM){
    if(held<2000) return;
    if(match||s->via_secret) done(s,match,now); else nomatch(s);
  }
}
void qr_tick(qr_t *s,uint32_t now){
  if(live(s)&&now-s->t_last>s->pol.idle_ms){ forget(s); cancel(s,QR_WHY_TIMEOUT); return; }
  if(s->armed&&now-s->t_arm>s->pol.arm_ms&&(s->st<QR_TURN||s->st>QR_CONFIRM)) forget(s);
  if(s->st!=QR_TURN||s->down) return;
  if(s->moved&&now-s->t_click>=s->pol.rest_ms){                             /* the ring came to rest: that is the answer */
    if(s->at!=s->step[s->pos]){ fail(s,now); return; }
    s->at=0; s->moved=0; s->t_step=now;
    if(++s->pos==s->n){ s->elapsed=now-s->t_game; s->st=QR_CONFIRM; }
  } else if(!s->moved&&now-s->t_step>s->pol.step_max_ms) fail(s,now);
}
int qr_target(const qr_t *s){ return s->st==QR_TURN?s->step[s->pos]-s->at:0; }
int qr_verify(const uint8_t dk[32],const uint8_t p[QR_PROOF_LEN],const uint8_t mac[32],const uint8_t rh[32],uint32_t last,uint8_t min_steps,uint8_t need){
  uint8_t m[32]; qb_hmac(dk,32,p,QR_PROOF_LEN,m); const char *l="QBR-PRF1"; uint32_t c=(uint32_t)p[60]<<24|(uint32_t)p[61]<<16|(uint32_t)p[62]<<8|p[63];
  if(!qb_ct_equal(m,mac,32)) return -1;                       /* not a genuine device or altered */
  for(int i=0;i<8;i++) if(p[i]!=(uint8_t)l[i]) return -1;
  if(!qb_ct_equal(p+8,rh,32)) return -2;                      /* another request or an old challenge */
  if(c<=last) return -3;                                      /* replay */
  if((p[57]&need)!=need||p[58]<min_steps) return -4;          /* weaker confirmation than asked for */
  return 0;
}
/* ---------- display text ---------- */
typedef struct{char *o;size_t n,i;} w_t;
static void wc(w_t *w,char c){ if(w->i+1<w->n) w->o[w->i++]=c; }
static void ws(w_t *w,const char *s){ while(*s) wc(w,*s++); }
static void wn(w_t *w,uint64_t v,int min){ char b[21];int n=0; do{b[n++]=(char)('0'+v%10);v/=10;}while(v||n<min); while(n) wc(w,b[--n]); }
static void wam(w_t *w,uint64_t v,const char *u){ wn(w,v/100000000,1);wc(w,'.');wn(w,v%100000000,8);wc(w,' ');ws(w,u); }
void qr_page(const qr_t *s,char *out,size_t n){
  static const char *K[4]={"SIGN IN","SIGN","SEND","PRESENCE"}; w_t w={out,n,0}; if(!n) return;
  uint8_t wp=(uint8_t)((slen(s->rq.who,64)+23)/24); int t=qr_target(s);
  switch(s->st){
    case QR_REVIEW:{ uint8_t p=s->page,off=s->rq.kind==QR_PAY?1:0;
      if(off&&p==0){ ws(&w,"SEND\n");wam(&w,s->rq.amount,s->rq.unit); }
      else if(p>=off&&p<off+wp){ ws(&w,off?"TO":s->rq.kind==QR_LOGIN?"SIGN IN TO":s->rq.kind==QR_SIGN?"SIGN FILE":"PRESENCE FOR"); if(wp>1){ wc(&w,' ');wn(&w,(uint64_t)(p-off+1),1);wc(&w,'/');wn(&w,wp,1); }
        size_t a=(size_t)(p-off)*24; for(size_t i=0;i<24&&a+i<64&&s->rq.who[a+i];i++){ if(i%12==0) wc(&w,'\n'); wc(&w,s->rq.who[a+i]); } }
      else if(off){ ws(&w,"FEE\n");wam(&w,s->rq.fee,s->rq.unit);ws(&w,"\nTOTAL\n");wam(&w,s->rq.amount+s->rq.fee,s->rq.unit); }
      else if(s->rq.kind==QR_SIGN){ ws(&w,"FILE CODE"); for(int i=0;i<8;i++){ if(i%4==0) wc(&w,'\n'); else wc(&w,' '); wc(&w,"0123456789ABCDEF"[s->rq.digest[i]>>4]);wc(&w,"0123456789ABCDEF"[s->rq.digest[i]&15]); } }
      else ws(&w,"TOUCH SENSOR");
      break; }
    case QR_SECRET: ws(&w,"COMBINATION ");wn(&w,s->pin_n+1u,1);wc(&w,'/');wn(&w,QB_PIN_LEN,1);wc(&w,'\n');wn(&w,s->val,1);ws(&w,"\nTRIES ");wn(&w,(uint64_t)qb_se_left(s->se),1); break;
    case QR_TURN: ws(&w,K[s->rq.kind]);wc(&w,'\n'); if(t){ wn(&w,(uint64_t)(t<0?-t:t),1);ws(&w,t>0?" RIGHT":" LEFT"); } else ws(&w,"STOP"); ws(&w,"\nSTEP ");wn(&w,s->pos+1u,1);wc(&w,'/');wn(&w,s->n,1); break;
    case QR_CONFIRM: ws(&w,"HOLD SENSOR 2 S\n");ws(&w,K[s->rq.kind]); if(s->rq.kind==QR_PAY){ wc(&w,'\n');wam(&w,s->rq.amount,s->rq.unit); } break;
    case QR_DONE: ws(&w,"CONFIRMED\nTEST ONLY"); break;
    case QR_CANCELLED: ws(&w,"CANCELLED\n");ws(&w,s->why==QR_WHY_TIMEOUT?"TIMEOUT":s->why==QR_WHY_ATTEMPTS?"3 MISTAKES":s->why==QR_WHY_FAULT?"SENSOR":s->why==QR_WHY_FINGER?"FINGER":"BY YOU"); break;
    case QR_WIPED: ws(&w,"WIPED\nRESTORE FROM BACKUP"); break;
    default: ws(&w,s->armed?"READY":"LOCKED");
  }
  out[w.i]=0;
}
