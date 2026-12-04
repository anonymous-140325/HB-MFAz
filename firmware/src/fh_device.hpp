// HB-MFAz device logic, platform independent (no heap, no STL, no libc). Compiled for the STM32 and, unchanged, for the laptop test.
//   capture():  reads the selected SRAM cells into W' (1275 bits, packed MSB first).  On the board this runs first thing after reset.
//   gen():      (P, K0) <- Gen(W) at enrollment, with randomness from noise_seed()   (Phase I)
//   rep():      K0 <- Rep(W', P): BCH(255,47) decode per block, same steps as fhm.fuzzy.rep (no tag), K0 = SHA-256(packbits(w))
//   k_auth():   the two-factor key schedule, K0 = K_PUF  (same bytes as fhm.crypto.auth_key):
//                 K_mix  = SHA-256(enc(["HB-MFAz/factor/v1", K_PSK, K_PUF]))
//                 PRK    = HKDF-Extract(salt = "HB-MFAz/salt/v1", K_mix)
//                 K_auth = HKDF-Expand(PRK, info = enc(["HB-MFAz/request-auth/v1", id_d]), 32)
//   a_bytes():  A = Encode(ID_C, n, ID_V)                                       (Phase II, session establishment)
//   q_bytes():  Q = Encode(ID_C, sid, op, res, ctx, e, n, R_j, ID_V)             (Phase III, protected request)
//   proof():    HMAC-SHA256(K_auth, domain || message): pi_A with "HB-MFAz/session/v1", pi_C with "HB-MFAz/transaction/v1"
//               (same canonical encoding as fhm.canon / fhm.protocol)
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "pufc/bch255.hpp"
#include "pufc/sha256.hpp"

namespace fh {

#ifndef FH_NBLK
#define FH_NBLK 5
#endif
#define FH_S_(x) #x
#define FH_XS(x) FH_S_(x)
static const int NBLK = FH_NBLK, N = 255, NCELLS = 255 * FH_NBLK, PBYTES = (255 * FH_NBLK + 7) / 8;

inline void wipe(void* p, size_t n) {
  volatile uint8_t* v = (volatile uint8_t*)p;
  while (n--) *v++ = 0;
}

inline void capture(const volatile uint8_t* sram, const uint32_t* cells, uint8_t* w ) {
  for (int i = 0; i < PBYTES; i++) w[i] = 0;
  for (int i = 0; i < NCELLS; i++) {
    uint32_t idx = cells[i];
    uint8_t bit = (uint8_t)((sram[idx >> 3] >> (7 - (idx & 7))) & 1u);
    w[i >> 3] |= (uint8_t)(bit << (7 - (i & 7)));
  }
}

inline int rep(const pufc::Bch255& bch, const uint8_t* w , const uint8_t* P , uint8_t K0[32],
               uint32_t (*clk)() = nullptr, uint32_t* cyc_decode = nullptr) {
  uint32_t c0 = clk ? clk() : 0;
  uint8_t rec[PBYTES];
  for (int i = 0; i < PBYTES; i++) rec[i] = 0;
  int corrected = 0;
  for (int b = 0; b < NBLK; b++) {
    const uint8_t* Pb = P + b * 32;
    uint8_t word[N];
    for (int i = 0; i < N; i++) {
      int pos = N - 1 - i, g = b * N + pos;
      word[i] = (uint8_t)(((w[g >> 3] >> (7 - (g & 7))) ^ (Pb[pos >> 3] >> (7 - (pos & 7)))) & 1u);
    }
    int n = bch.decode(word);
    if (n < 0) { if (clk && cyc_decode) *cyc_decode = clk() - c0; wipe(rec, sizeof rec); return -1; }
    corrected += n;
    for (int i = 0; i < N; i++) {
      int pos = N - 1 - i, g = b * N + pos;
      uint8_t bit = (uint8_t)((word[i] ^ (Pb[pos >> 3] >> (7 - (pos & 7)))) & 1u);
      if (bit) rec[g >> 3] |= (uint8_t)(0x80 >> (g & 7));
    }
    wipe(word, sizeof word);
  }
  if (clk && cyc_decode) *cyc_decode = clk() - c0;
  pufc::sha256(rec, PBYTES, K0);
  wipe(rec, sizeof rec);
  return corrected;
}

static const uint32_t NOISE_OFFSET = 0x4000u, NOISE_BYTES = 4096u;
static_assert(NOISE_OFFSET >= 7168u && NOISE_OFFSET + NOISE_BYTES <= 79872u, "noise window outside the unwritten SRAM region");

inline void noise_seed(const volatile uint8_t* sram, const uint32_t* cells , uint32_t salt, uint8_t seed[32]) {
  static const char DOMAIN[] = "HB-MFAz/seed/v1";
  pufc::Sha256 h;
  h.update((const uint8_t*)DOMAIN, sizeof DOMAIN - 1);
  uint8_t chunk[64];
  int c = 0;
  for (uint32_t off = 0; off < NOISE_BYTES; off += sizeof chunk) {
    uint32_t base = NOISE_OFFSET + off;
    for (uint32_t i = 0; i < sizeof chunk; i++) chunk[i] = sram[base + i];
    while (c < NCELLS && (cells[c] >> 3) < base) c++;
    while (c < NCELLS && (cells[c] >> 3) < base + sizeof chunk) {
      chunk[(cells[c] >> 3) - base] &= (uint8_t)~(0x80u >> (cells[c] & 7));
      c++;
    }
    h.update(chunk, sizeof chunk);
  }
  uint8_t s[4] = {(uint8_t)(salt >> 24), (uint8_t)(salt >> 16), (uint8_t)(salt >> 8), (uint8_t)salt};
  h.update(s, sizeof s);
  h.final(seed);
  wipe(chunk, sizeof chunk);
}

inline void gen(const pufc::Bch255& bch, const uint8_t* w , const uint8_t seed[32], uint8_t* P , uint8_t K0[32],
                uint32_t (*clk)() = nullptr, uint32_t* cyc_code = nullptr) {
  static const char DOMAIN[] = "HB-MFAz/gen/v1";
  uint32_t c0 = clk ? clk() : 0;
  for (int i = 0; i < PBYTES; i++) P[i] = 0;
  for (int b = 0; b < NBLK; b++) {
    uint8_t rnd[32], msg[N], cw[N];
    uint8_t idx = (uint8_t)b;
    pufc::Sha256 h;
    h.update((const uint8_t*)DOMAIN, sizeof DOMAIN - 1);
    h.update(seed, 32);
    h.update(&idx, 1);
    h.final(rnd);
    for (int i = 0; i < bch.k(); i++) msg[i] = (uint8_t)((rnd[i >> 3] >> (7 - (i & 7))) & 1u);
    bch.encode(msg, cw);
    uint8_t* Pb = P + b * 32;
    for (int i = 0; i < N; i++) {
      int pos = N - 1 - i, g = b * N + pos;
      uint8_t bit = (uint8_t)(((w[g >> 3] >> (7 - (g & 7))) ^ cw[i]) & 1u);
      if (bit) Pb[pos >> 3] |= (uint8_t)(0x80 >> (pos & 7));
    }
    wipe(rnd, sizeof rnd); wipe(msg, sizeof msg); wipe(cw, sizeof cw);
  }
  if (clk && cyc_code) *cyc_code = clk() - c0;
  pufc::sha256(w, PBYTES, K0);
}

struct Enc {
  uint8_t* b; size_t n, cap; bool ok;
  void put(uint8_t c) { if (n < cap) b[n++] = c; else ok = false; }
  void head(char tag, uint32_t len) { put((uint8_t)tag); put((uint8_t)(len >> 24)); put((uint8_t)(len >> 16)); put((uint8_t)(len >> 8)); put((uint8_t)len); }
  void str(const char* s) { uint32_t l = 0; while (s[l]) l++; head('s', l); for (uint32_t i = 0; i < l; i++) put((uint8_t)s[i]); }
  void bytes(const uint8_t* p, uint32_t l) { head('b', l); for (uint32_t i = 0; i < l; i++) put(p[i]); }
  void integer(uint32_t v) {
    char t[11]; int k = 0;
    do { t[k++] = (char)('0' + v % 10); v /= 10; } while (v);
    head('i', (uint32_t)k); while (k) put((uint8_t)t[--k]);
  }
  size_t list_begin() { head('l', 0); return n - 4; }
  void list_end(size_t at) { uint32_t l = (uint32_t)(n - (at + 4)); b[at] = (uint8_t)(l >> 24); b[at + 1] = (uint8_t)(l >> 16); b[at + 2] = (uint8_t)(l >> 8); b[at + 3] = (uint8_t)l; }
};

struct KdfCycles { uint32_t kmix, extract, expand; };

inline void k_mix(const uint8_t Kpsk[32], const uint8_t Kpuf[32], uint8_t out[32]) {
  uint8_t m[112];
  Enc e{m, 0, sizeof m, true};
  size_t at = e.list_begin(); e.str("HB-MFAz/factor/v1"); e.bytes(Kpsk, 32); e.bytes(Kpuf, 32); e.list_end(at);
  pufc::sha256(m, e.n, out);
  wipe(m, sizeof m);
}

inline void hkdf_extract(const uint8_t Kmix[32], uint8_t prk[32]) {
  static const char SALT[] = "HB-MFAz/salt/v1";
  pufc::hmac_sha256_2((const uint8_t*)SALT, sizeof SALT - 1, Kmix, 32, nullptr, 0, prk);
}

inline void hkdf_expand(const uint8_t prk[32], uint32_t id_d, uint8_t out[32]) {
  uint8_t info[64];
  Enc e{info, 0, sizeof info, true};
  size_t at = e.list_begin(); e.str("HB-MFAz/request-auth/v1"); e.integer(id_d); e.list_end(at);
  uint8_t one = 1;
  pufc::hmac_sha256_2(prk, 32, info, e.n, &one, 1, out);
}

inline void k_auth(const uint8_t Kpsk[32], const uint8_t Kpuf[32], uint32_t id_d, uint8_t out[32],
                   uint32_t (*clk)() = nullptr, KdfCycles* cyc = nullptr) {
  uint8_t mix[32], prk[32];
  uint32_t c0 = clk ? clk() : 0;
  k_mix(Kpsk, Kpuf, mix);
  uint32_t c1 = clk ? clk() : 0;
  hkdf_extract(mix, prk);
  uint32_t c2 = clk ? clk() : 0;
  hkdf_expand(prk, id_d, out);
  uint32_t c3 = clk ? clk() : 0;
  if (cyc) { cyc->kmix = c1 - c0; cyc->extract = c2 - c1; cyc->expand = c3 - c2; }
  wipe(mix, 32); wipe(prk, 32);
}

struct Ctx { const char* key; const char* val; };

struct Tuple { uint32_t e; uint8_t n[16]; uint8_t r_j[32]; char id_v[24]; };

inline size_t q_bytes(uint8_t* buf, size_t cap, uint32_t id_d, const uint8_t sid[16], const char* op, const char* res,
                      const Ctx* ctx, int nctx, const Tuple& t) {
  Enc e{buf, 0, cap, true};
  size_t at = e.list_begin();
  e.integer(id_d); e.bytes(sid, 16); e.str(op); e.str(res);
  e.head('d', 0); size_t dat = e.n - 4;
  for (int i = 0; i < nctx; i++) { e.str(ctx[i].key); e.str(ctx[i].val); }
  e.list_end(dat);
  e.integer(t.e); e.bytes(t.n, 16); e.bytes(t.r_j, 32); e.str(t.id_v);
  e.list_end(at);
  return e.ok ? e.n : 0;
}

inline size_t a_bytes(uint8_t* buf, size_t cap, uint32_t id_d, const uint8_t n[16], const char* id_v) {
  Enc e{buf, 0, cap, true};
  size_t at = e.list_begin();
  e.integer(id_d); e.bytes(n, 16); e.str(id_v);
  e.list_end(at);
  return e.ok ? e.n : 0;
}

static const char SESSION_DOMAIN[] = "HB-MFAz/session/v1";
static const char TRANSACTION_DOMAIN[] = "HB-MFAz/transaction/v1";

inline void proof(const uint8_t Kauth[32], const char* domain, const uint8_t* msg, size_t len, uint8_t out[32]) {
  uint8_t d[48];
  Enc e{d, 0, sizeof d, true};
  e.str(domain);
  pufc::hmac_sha256_2(Kauth, 32, d, e.n, msg, len, out);
}

}
