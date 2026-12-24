/* Round key, plastic version P1: Seeed XIAO nRF52840 + ready-made modules. TEST KEYS ONLY, never real funds or accounts.
 * Arduino IDE: board package "Seeed nRF52 Boards"; libraries "Adafruit GC9A01A" (with Adafruit GFX) and "DFRobot_ID809".
 * NOT YET RUN ON HARDWARE. Run on a computer against simulated parts only.
 * Serial monitor 115200: l sign in, s sign a file, p payment, h presence, e enrol a finger, x lock, t show sensors */
#include <Arduino.h>
#include <SPI.h>
#include <Adafruit_GFX.h>
#include <Adafruit_GC9A01A.h>
#include <DFRobot_ID809.h>
extern "C" {
#include "qr_core.h"
#include "quad.h"
}
enum { P_HA = 0, P_CS = 1, P_DC = 2, P_HB = 3 };   /* D4 D5 stay free for the secure chip (I2C); D6 D7 fingerprint; D8 SCK; D10 MOSI */
#define REVERSE 0                                    /* set to 1 if turning right counts down */
Adafruit_GC9A01A tft(P_CS, P_DC, -1);                /* display RST and BL go to 3V3 */
DFRobot_ID809 fp;
static qr_t S; static qb_se_t SE; static rquad_t Q; static uint8_t DK[32]; static bool fpOk = false; static int16_t seen = 0;

static void rng(uint8_t *p, size_t n) {              /* hardware noise source of the nRF52840 */
  NRF_RNG->CONFIG = 1; NRF_RNG->TASKS_START = 1;
  while (n--) { NRF_RNG->EVENTS_VALRDY = 0; while (!NRF_RNG->EVENTS_VALRDY) {} *p++ = (uint8_t)NRF_RNG->VALUE; }
  NRF_RNG->TASKS_STOP = 1;
}
static void ringISR() { quad_feed(&Q, digitalRead(P_HA), digitalRead(P_HB)); }
static uint16_t rgb(uint8_t r, uint8_t g, uint8_t b) { return tft.color565(r, g, b); }
static void centre(const char *s, int y, int size, uint16_t c) { tft.setTextSize(size); tft.setTextColor(c); tft.setCursor(120 - (int)strlen(s) * 3 * size, y); tft.print(s); }
static void marks(int from, int to, uint16_t col) {  /* 40 marks; from..to clicks are coloured */
  for (int i = 0; i < 40; i++) {
    int k = i > 20 ? i - 40 : i; bool on = from <= to ? (k >= from && k <= to && from != to) : (k <= from && k >= to);
    float a = i * 9 * DEG_TO_RAD - HALF_PI; int r = i % 5 ? 108 : 104; tft.drawLine(120 + r * cosf(a), 120 + r * sinf(a), 120 + 116 * cosf(a), 120 + 116 * sinf(a), on ? col : rgb(70, 74, 80));
  }
}
static void draw() {
  static char old[160]; static int oldT = 999; char b[160]; qr_page(&S, b, sizeof b); int t = qr_target(&S); if (!strcmp(b, old) && t == oldT) return;
  uint8_t st = b[0]; static uint8_t oldSt = 0; (void)st; if (S.st != QR_SECRET || oldSt != QR_SECRET) tft.fillScreen(0); else tft.fillRect(40, 60, 160, 120, 0);   /* no full redraw while dialling */
  oldSt = S.st; strcpy(old, b); oldT = t;
  uint16_t W = rgb(240, 240, 238), B = rgb(150, 196, 255), A = rgb(240, 190, 120), G = rgb(140, 224, 176), col = W;
  if (S.st == QR_TURN) { int full = S.step[S.pos]; col = full > 0 ? B : A; marks(S.at, full, t ? col : G); } else marks(0, 0, W);
  int n = 1; for (char *c = b; *c; c++) n += *c == '\n'; int y = 120 - n * 12; int i = 0;
  for (char *l = strtok(b, "\n"); l; l = strtok(NULL, "\n"), i++) { int big = S.st == QR_SECRET && i == 1 ? 6 : strlen(l) > 13 ? 1 : 2; centre(l, y - (big == 6 ? 8 : 0), big, S.st == QR_TURN && i == 1 ? (t ? col : G) : W); y += big == 6 ? 46 : 24; }
  if (S.st == QR_DONE) { Serial.print("PROOF "); for (int k = 0; k < QR_PROOF_LEN; k++) { if (S.proof[k] < 16) Serial.print('0'); Serial.print(S.proof[k], HEX); } Serial.println(); }
}
static void ask(uint8_t kind) {
  qr_req_t r; memset(&r, 0, sizeof r); r.kind = kind; strcpy(r.who, kind == QR_PAY ? "TEST-RECIPIENT-0001" : kind == QR_SIGN ? "file.pdf" : "example.com");
  if (kind == QR_PAY) { r.amount = 500000; r.fee = 900; strcpy(r.unit, "TEST"); } rng(r.challenge, 32); rng(r.digest, 32); Serial.println(qr_begin(&S, &r, millis()) ? "refused" : "on the display");
}
static void enrol() {
  if (!fpOk) { Serial.println("no fingerprint sensor"); return; }
  uint8_t id = fp.getEmptyID(); if (id == ERR_ID809) { Serial.println("sensor full"); return; }
  for (int i = 0; i < 3; i++) { Serial.println("touch the sensor"); if (fp.collectionFingerprint(10) == ERR_ID809) { Serial.println("not read, start again"); return; } Serial.println("lift"); while (fp.detectFinger()) delay(20); }
  Serial.println(fp.storeFingerprint(id) == ERR_ID809 ? "not stored" : "finger stored");
}
/* the finger is read once while it rests on the sensor; the core gets "landed" and "left" */
static void finger(uint32_t now) {
  static bool down = false; static int match = 0; static uint32_t last = 0; if (!fpOk || now - last < 40) return; last = now;
  bool f = fp.detectFinger();
  if (f && !down) { down = true; qr_down(&S, now); match = 0; if (S.st != QR_SECRET && fp.collectionFingerprint(1) != ERR_ID809) { uint8_t id = fp.search(); match = id != 0 && id != ERR_ID809; } }
  else if (!f && down) { down = false; qr_up(&S, match, now); }
}
void setup() {
  Serial.begin(115200); pinMode(P_HA, INPUT_PULLUP); pinMode(P_HB, INPUT_PULLUP);
  tft.begin(); tft.setRotation(0); tft.fillScreen(0);
  Serial1.begin(115200); fpOk = fp.begin(Serial1); if (!fpOk) Serial.println("fingerprint sensor not found: check TX, RX and power");
  quad_init(&Q, digitalRead(P_HA), digitalRead(P_HB)); attachInterrupt(digitalPinToInterrupt(P_HA), ringISR, CHANGE); attachInterrupt(digitalPinToInterrupt(P_HB), ringISR, CHANGE);
  static const uint8_t pin[4] = {27, 5, 33, 12}, duress[4] = {8, 31, 2, 19}; uint8_t seed[32]; rng(seed, 32); rng(DK, 32); qb_se_enroll(&SE, seed, pin, duress);
  qr_policy_t P = {{3, 5, 5, 3}, 3, 3, 900, 30000, 60000, 28800000, 1000000}; qr_init(&S, &P, &SE, DK, rng);
}
void loop() {
  uint32_t now = millis();
  if (Serial.available()) { int c = Serial.read(); if (c == 'l') ask(QR_LOGIN); if (c == 's') ask(QR_SIGN); if (c == 'p') ask(QR_PAY); if (c == 'h') ask(QR_HUMAN); if (c == 'e') enrol(); if (c == 'x') qr_lock(&S);
    if (c == 't') { Serial.print("hall "); Serial.print(digitalRead(P_HA)); Serial.print(digitalRead(P_HB)); Serial.print(" clicks "); Serial.print(Q.count); Serial.print(" lost "); Serial.println(Q.lost); } }
  noInterrupts(); int16_t c = Q.count; uint16_t lost = Q.lost; Q.lost = 0; interrupts();
  if (lost) qr_fault(&S);
  while (seen != c) { int up = (int16_t)(c - seen) > 0; seen += up ? 1 : -1; qr_click(&S, up != REVERSE, now); }
  finger(millis()); qr_tick(&S, millis()); draw(); delay(2);
}
