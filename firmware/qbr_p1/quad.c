#include "quad.h"
static uint8_t gray(uint8_t a, uint8_t b) { return (uint8_t)(a ? (b ? 2 : 1) : (b ? 3 : 0)); }   /* order 00 10 11 01 */
void quad_init(rquad_t *q, uint8_t a, uint8_t b) { q->last = gray(a, b); q->count = 0; q->lost = 0; }
void quad_feed(rquad_t *q, uint8_t a, uint8_t b) {
  uint8_t n = gray(a, b), d = (uint8_t)((n - q->last) & 3); q->last = n;
  if (d == 1) q->count++; else if (d == 3) q->count--; else if (d == 2) q->lost++;       /* two steps at once: direction unknown */
}
