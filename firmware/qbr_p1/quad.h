/* two latching Hall sensors, a quarter period apart: 40 states per turn of the ring, one per click */
#ifndef QUAD_H
#define QUAD_H
#include <stdint.h>
typedef struct { uint8_t last; int16_t count; uint16_t lost; } rquad_t;
void quad_init(rquad_t *q, uint8_t a, uint8_t b);
void quad_feed(rquad_t *q, uint8_t a, uint8_t b);   /* safe to call from an interrupt */
#endif
