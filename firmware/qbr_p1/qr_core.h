/* QB-R round key, one ring, firmware core. Portable C99, no heap, no OS. PROTOTYPE: test keys only.
 * sha256.c and se_mock.c are shared with QB-1 without changes. */
#ifndef QR_CORE_H
#define QR_CORE_H
#include <stdint.h>
#include <stddef.h>
typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; uint32_t n; } qb_sha256_t;
void qb_sha256_init(qb_sha256_t *c);
void qb_sha256_update(qb_sha256_t *c, const void *d, size_t n);
void qb_sha256_final(qb_sha256_t *c, uint8_t out[32]);
void qb_hmac(const uint8_t *key, size_t kn, const void *d, size_t n, uint8_t out[32]);
int  qb_ct_equal(const uint8_t *a, const uint8_t *b, size_t n);
void qb_wipe(void *p, size_t n);
/* secure element interface; se_mock.c is a software stand-in */
#define QB_PIN_LEN 4      /* four numbers of 0..39: 2,560,000 combinations */
#define QB_PIN_TRIES 10
typedef struct { uint8_t slot[2][QB_PIN_TRIES][32], ct[2][QB_PIN_TRIES][32], tag[2][32], link[32]; uint8_t next[2], wiped; } qb_se_t;
void qb_se_enroll(qb_se_t *s, const uint8_t rnd[32], const uint8_t *pin, const uint8_t *duress);
int  qb_se_try(qb_se_t *s, const uint8_t *pin, uint8_t key[32]); /* 0 main, 1 duress, -1 wrong, -2 wiped */
int  qb_se_left(const qb_se_t *s);

/* ---------- ring: 16 magnets (8 pole pairs), 40 clicks; the Hall sensor gives the electrical angle, 72 deg per click ---------- */
#define QR_MARKS 40
#define QR_CLICK 720
typedef struct { int16_t last; int32_t acc; uint8_t fault; } qr_ring_t;
void qr_ring_init(qr_ring_t *r, int16_t angle_x10);
int  qr_ring_feed(qr_ring_t *r, int16_t angle_x10);           /* settled clicks since the last call, clockwise positive */

/* ---------- chain "follow the light": every step = signed number of clicks, 3..12 right (+) or left (-) ---------- */
#define QR_STEPS_MIN 3
#define QR_STEPS_MAX 12
void qr_chain(const uint8_t key[32], const uint8_t req[32], const uint8_t nonce[16], uint8_t steps, uint8_t attempt, int8_t *out);

enum { QR_LOGIN, QR_SIGN, QR_PAY, QR_HUMAN, QR_KINDS };
typedef struct { uint8_t kind; uint64_t amount, fee; char unit[8]; char who[64]; uint8_t digest[32], challenge[32]; } qr_req_t;
void qr_req_hash(const qr_req_t *r, uint8_t out[32]);
enum { QR_IDLE, QR_REVIEW, QR_SECRET, QR_TURN, QR_CONFIRM, QR_DONE, QR_CANCELLED, QR_WIPED };
enum { QR_WHY_NONE, QR_WHY_USER, QR_WHY_TIMEOUT, QR_WHY_ATTEMPTS, QR_WHY_FAULT, QR_WHY_FINGER };
typedef struct { uint8_t steps[QR_KINDS]; uint8_t attempts, finger_tries; uint32_t rest_ms, step_max_ms, idle_ms, arm_ms; uint64_t secret_above; } qr_policy_t;
#define QR_F_TOUCH 1    /* physically operated */
#define QR_F_SECRET 2   /* the owner's combination was entered since power-up */
#define QR_F_CHAIN 4    /* turning chain bound to this request was completed */
#define QR_F_FINGER 8   /* the final hold matched an enrolled finger */
#define QR_F_FRESH 16   /* the combination was entered for this very request */
#define QR_PROOF_LEN 88
#define QR_SLACK 2      /* clicks tolerated while the hand moves to the sensor */
typedef struct {
  qr_policy_t pol; qb_se_t *se; void (*rng)(uint8_t *, size_t);
  uint8_t st, why, page, pages, wallet, armed, bad_finger, via_secret, down;
  uint32_t t_arm, t_last, t_step, t_click, t_game, t_down, counter, elapsed; uint8_t devkey[32], key[32];
  qr_req_t rq; uint8_t rh[32], nonce[16];
  uint8_t pin[QB_PIN_LEN], pin_n, val;
  int8_t step[QR_STEPS_MAX]; int16_t at; uint8_t pos, n, attempt, moved;
  uint8_t proof[QR_PROOF_LEN], mac[32], sig[32];
} qr_t;
int  qr_policy_ok(const qr_policy_t *p);
int  qr_init(qr_t *s, const qr_policy_t *p, qb_se_t *se, const uint8_t devkey[32], void (*rng)(uint8_t *, size_t));
int  qr_begin(qr_t *s, const qr_req_t *r, uint32_t now);      /* -1 = refused, nothing shown */
void qr_click(qr_t *s, int cw, uint32_t now);
void qr_down(qr_t *s, uint32_t now);                          /* finger lands on the sensor */
void qr_up(qr_t *s, int match, uint32_t now);                 /* finger leaves; match = the sensor recognised an enrolled finger */
void qr_tick(qr_t *s, uint32_t now);
void qr_fault(qr_t *s);
void qr_lock(qr_t *s);                                        /* power lost, long idle or owner's wish: forget the unlock */
int  qr_needs_secret(const qr_t *s, uint32_t now);
int  qr_target(const qr_t *s);                                /* clicks still to go, signed; 0 = on the mark */
void qr_page(const qr_t *s, char *out, size_t n);
int  qr_verify(const uint8_t devkey[32], const uint8_t proof[QR_PROOF_LEN], const uint8_t mac[32], const uint8_t req_hash[32], uint32_t last_counter, uint8_t min_steps, uint8_t need_flags);
#endif
