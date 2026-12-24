#include "qr_core.h"
void qr_ring_init(qr_ring_t *r,int16_t a){ r->last=a; r->acc=0; r->fault=0; }
/* a click counts after 60% of the way, so noise at a detent never counts; half an electrical turn between samples is ambiguous = fault */
int qr_ring_feed(qr_ring_t *r,int16_t a){
  int32_t j=a-r->last; int n=0;
  if(a<0||a>=3600){ r->fault=1; return 0; }
  if(j>1800) j-=3600; else if(j<-1800) j+=3600;
  if(j>=1500||j<=-1500){ r->fault=1; return 0; }
  r->last=a; r->acc+=j;
  while(r->acc>=QR_CLICK*6/10){ r->acc-=QR_CLICK; n++; }
  while(r->acc<=-QR_CLICK*6/10){ r->acc+=QR_CLICK; n--; }
  return n;
}
