// The board application: boot report, enrollment, session establishment and the access-request exchange with the laptop relay. Shared by the STM32
// firmware (main.cpp) and the laptop build (host\host_main.cpp); each provides the plat_* functions below and the state in g_wcap / g_fresh.
//
// Text protocol over the USB serial line (115200 8N1). Lines starting with '#' are only log lines for people.
// Phase I, enrollment and registration (serial 'E'; Gen runs on the board; a local copy of the helper data is kept in its data EEPROM for the self-checks):
//   board -> relay : @ENROLL <id_d> <K_auth:64 hex> <P:320 hex>     sent over the provisioning cable (assumed secure); never logged
//   relay -> board : @ENR OK <e0>   |   @ENR REJECT <reason>        the verifier's answer (POST /register)
// Phase II, session establishment (serial 'S', or B1 long press while there is no session):
//   board -> relay : @AUTH <id_d>                                   "I want to authenticate"
//   relay -> board : @CHL <n:32 hex> <ID_v> <P:320 hex>             the challenge and the helper data P_FE (public) from GET /auth/<id_d>
//   board -> relay : @APROOF <pi_A:64 hex>                          HMAC(K_auth, "FH-MFAz/session/v1" || Encode(ID_D, n, ID_v))
//   relay -> board : @SES OK <sid:32 hex> <lifetime s>   |   @SES REJECT <reason>
// Phases III and IV, protected request (serial 'A', or B1 long press while there is a session):
//   board -> relay : @REQ <id_d> <op> <res> <sid:32 hex>            "I want to make an access request"      (op/res = the selected entry)
//   relay -> board : @TUP <e> <n:32 hex> <R_j:64 hex> <ID_v> <P:320 hex>   the verifier tuple and the helper data P_FE from GET /tuple/<id_d>
//   board -> relay : @PROOF <pi_D:64 hex>                           HMAC(K_auth, "FH-MFAz/transaction/v1" || Q), Q built on the board
//   relay -> board : @RES ACCEPT|REJECT <reason>                    the verifier's decision (POST /request)
//   board -> relay : @ERR <reason>                                  the board could not do it (e.g. no fresh power-up, no session)
// Log lines for the relay (it writes them to logs\): "@BOOT board= id_d= fresh= csr=" at every boot report, and "@TIMING <kind> hz= key=cycles ..."
// with kind boot (power-up self-test), enroll (Gen and key schedule on the board), registered (start to registered, stored), auth (session proof built on the board), session (start to session reference), req (one request
// built on the board) and verdict (press to verdict). All times are CPU cycles.
#pragma once
#include "fh_device.hpp"
#include "psk.h"
#include "puf_data.h"

static_assert(sizeof(kPsk) == 32, "psk.h must hold a 32-byte pre-shared key (run enrollment/provision.py again)");

static_assert(FH_N_CELLS == fh::NCELLS, "puf_data.h cell count != FH_NBLK of this build (run enrollment/provision.py again)");
static_assert(sizeof(kCells) / sizeof(kCells[0]) == (size_t)fh::NCELLS, "puf_data.h cell list has the wrong size");
static_assert(FH_HELPER_BYTES == fh::PBYTES, "puf_data.h helper size != PBYTES of this build (run enrollment/provision.py again)");

void plat_putc(char c);
int plat_getc(uint32_t timeout_ms);
uint32_t plat_cycles();
uint32_t plat_cpu_hz();
void plat_led(int mode);
void plat_nv_read(uint32_t offset, uint8_t* out, uint32_t len);
bool plat_nv_write(uint32_t offset, const uint8_t* data, uint32_t len);
const volatile uint8_t* plat_sram();
extern uint8_t g_wcap[fh::PBYTES];
extern bool g_fresh;
extern uint32_t g_cap_cycles;
extern uint32_t g_csr;

namespace app {

struct Choice { const char* op; const char* res; };
static const Choice CHOICES[] = { {"read", "res1"}, {"read", "res2"}, {"write", "res1"}, {"write", "res2"} };
static const int NCHOICES = 4;
static int g_sel = 0;
static const fh::Ctx* const CTX = nullptr;
static const int NCTX = 0;

static uint8_t g_sid[16];
static bool g_have_sid = false;
inline bool has_session() { return g_have_sid; }

inline void puts(const char* s) { while (*s) plat_putc(*s++); }
inline void put_dec(uint32_t v) { char t[11]; int k = 0; do { t[k++] = (char)('0' + v % 10); v /= 10; } while (v); while (k) plat_putc(t[--k]); }

inline void choose(int i) {
  if (i < 0 || i >= NCHOICES) return;
  g_sel = i;
  puts("# selected "); put_dec((uint32_t)(i + 1)); plat_putc('/'); put_dec((uint32_t)NCHOICES); plat_putc(' ');
  puts(CHOICES[i].op); plat_putc(' '); puts(CHOICES[i].res); puts("   (long press B1 or send 'A' to send it)\n");
  plat_led(10 + i + 1);
}
inline void choose_next() { choose((g_sel + 1) % NCHOICES); }
inline void put_hex(const uint8_t* p, int n) {
  static const char* H = "0123456789abcdef";
  for (int i = 0; i < n; i++) { plat_putc(H[p[i] >> 4]); plat_putc(H[p[i] & 15]); }
}
inline void put_ms(uint32_t cycles) {
  uint64_t c100 = (uint64_t)cycles * 100u / (plat_cpu_hz() / 1000u);
  put_dec((uint32_t)(c100 / 100)); plat_putc('.');
  uint32_t f = (uint32_t)(c100 % 100); plat_putc((char)('0' + f / 10)); plat_putc((char)('0' + f % 10));
}

inline void put_t(const char* label, uint32_t cycles) {
  puts("#   "); puts(label); put_ms(cycles); puts(" ms  ("); put_dec(cycles); puts(" cycles)\n");
}

inline void kv(const char* key, uint32_t v) { plat_putc(' '); puts(key); plat_putc('='); put_dec(v); }
inline void timing_begin(const char* kind) { puts("@TIMING "); puts(kind); kv("hz", plat_cpu_hz()); }

static pufc::Bch255 g_bch;
static bool g_bch_ok = false;
static uint32_t g_bch_init_cycles = 0;
inline bool bch_ready() {
  if (!g_bch_ok) { uint32_t t0 = plat_cycles(); g_bch_ok = g_bch.init(42); g_bch_init_cycles = plat_cycles() - t0; }
  return g_bch_ok;
}

static const uint32_t NV_MAGIC = 0x46484d31u;
static const int NV_BODY = 8 + fh::PBYTES, NV_BYTES = NV_BODY + 32;
static_assert(NV_BYTES % 4 == 0, "the record is written word by word");
static uint8_t g_helper[fh::PBYTES];
static bool g_enrolled = false;
static uint8_t g_ph[fh::PBYTES];
static char g_rx[512];

inline void nv_record(uint8_t* rec, const uint8_t* P) {
  const uint32_t head[2] = {NV_MAGIC, FH_DEVICE_ID};
  for (int i = 0; i < 8; i++) rec[i] = (uint8_t)(head[i / 4] >> (24 - 8 * (i % 4)));
  for (int i = 0; i < fh::PBYTES; i++) rec[8 + i] = P[i];
  pufc::sha256(rec, NV_BODY, rec + NV_BODY);
}

inline bool load_helper() {
  uint8_t stored[NV_BYTES], expect[NV_BYTES];
  plat_nv_read(0, stored, NV_BYTES);
  nv_record(expect, stored + 8);
  g_enrolled = true;
  for (int i = 0; i < NV_BYTES; i++) if (stored[i] != expect[i]) g_enrolled = false;
  if (g_enrolled) for (int i = 0; i < fh::PBYTES; i++) g_helper[i] = stored[8 + i];
  return g_enrolled;
}

inline void boot_report() {
  puts("\n# FH-MFAz board " FH_BOARD_NAME "  id_d="); put_dec(FH_DEVICE_ID);
  puts("  BCH(255,47) t=42, " FH_XS(FH_NBLK) " blocks, " FH_XS(FH_N_CELLS) " cells, helper " FH_XS(FH_HELPER_BYTES) " bytes\n");
  puts("# reset flags at the last boot (RCC_CSR 0x"); { uint8_t b[4] = {(uint8_t)(g_csr >> 24), (uint8_t)(g_csr >> 16), (uint8_t)(g_csr >> 8), (uint8_t)g_csr}; put_hex(b, 4); }
  puts("):");
  if (g_csr & (1u << 27)) puts(" POWER-ON");
  if (g_csr & (1u << 26)) puts(" RESET-PIN");
  if (g_csr & (1u << 28)) puts(" SOFTWARE");
  if (g_csr & (1u << 29)) puts(" IWDG");
  if (g_csr & (1u << 30)) puts(" WWDG");
  if (g_csr & (1u << 31)) puts(" LOW-POWER");
  if (g_csr & (1u << 25)) puts(" OPTION-BYTES");
  puts("\n");
  puts("@BOOT board=" FH_BOARD_NAME); kv("id_d", FH_DEVICE_ID); kv("fresh", g_fresh ? 1u : 0u); kv("csr", g_csr); plat_putc('\n');
  if (!g_fresh) {
    puts("# WARM RESET: the SRAM was not powered up fresh, so the cells are not a start-up pattern. No key recovery.\n"
         "# Unplug the USB cable, wait 10 s or more, plug it in again.\n");
    return;
  }
  puts("# power-on reset: the cells were captured from the fresh start-up pattern\n");
  if (!bch_ready()) { puts("# BCH init failed\n"); return; }
  if (!load_helper()) { puts("# NOT ENROLLED: no helper data stored on this board. Send 'E' to enroll it.\n"); return; }
  uint8_t K0[32], Ka[32];
  uint32_t t0 = plat_cycles(), dec = 0;
  int n = fh::rep(g_bch, g_wcap, g_helper, K0, plat_cycles, &dec);
  uint32_t t1 = plat_cycles();
  if (n < 0) {
    puts("# Rep FAILED: a block has more errors than t=42 (wrong or damaged board). Requests will be refused.\n");
    fh::wipe(K0, 32);
    return;
  }
  fh::KdfCycles kdf;
  fh::k_auth(kPsk, K0, FH_DEVICE_ID, Ka, plat_cycles, &kdf);
  uint32_t t2 = plat_cycles();
  uint8_t fp[32];
  pufc::sha256(Ka, 32, fp);
  puts("# Rep OK: corrected "); put_dec((uint32_t)n); puts(" of " FH_XS(FH_N_CELLS) " bits\n");
  puts("# timing on this chip, CPU "); put_dec(plat_cpu_hz() / 1000000u); puts(" MHz:\n");
  if (g_cap_cycles) put_t("read the " FH_XS(FH_N_CELLS) " cells         ", g_cap_cycles);
  put_t("BCH set-up (tables, once)   ", g_bch_init_cycles);
  put_t("BCH decode, " FH_XS(FH_NBLK) " blocks        ", dec);
  put_t("K0 = SHA-256 of the " FH_XS(FH_HELPER_BYTES) " B   ", (t1 - t0) - dec);
  put_t("Rep in total                ", t1 - t0);
  put_t("K_mix = H(PSK, PUF key)     ", kdf.kmix);
  put_t("PRK = HKDF-Extract(K_mix)   ", kdf.extract);
  put_t("K_auth = HKDF-Expand(PRK)   ", kdf.expand);
  put_t("key schedule in total       ", t2 - t1);
  puts("# K_auth fingerprint "); put_hex(fp, 4); puts("  (two factors: PSK + PUF key; the same value as at enrollment)\n");
  timing_begin("boot"); kv("corrected", (uint32_t)n); kv("capture", g_cap_cycles); kv("bch_init", g_bch_init_cycles);
  kv("bch_decode", dec); kv("sha256_k0", (t1 - t0) - dec); kv("rep", t1 - t0);
  kv("kmix", kdf.kmix); kv("hkdf_extract", kdf.extract); kv("hkdf_expand", kdf.expand); kv("key_schedule", t2 - t1); plat_putc('\n');
  fh::wipe(K0, 32); fh::wipe(Ka, 32);
}

inline bool read_line(char* buf, int cap, uint32_t timeout_ms) {
  for (;;) {
    int n = 0;
    for (;;) {
      int c = plat_getc(timeout_ms);
      if (c < 0) return false;
      if (c == '\n') break;
      if (c != '\r' && n < cap - 1) buf[n++] = (char)c;
    }
    buf[n] = 0;
    if (n && buf[0] == '@') return true;
  }
}

inline int hexv(char c) { return c >= '0' && c <= '9' ? c - '0' : (c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1); }
inline bool parse_hex(const char*& p, uint8_t* out, int n) {
  for (int i = 0; i < n; i++) {
    int a = hexv(p[0]);
    int b = a < 0 ? -1 : hexv(p[1]);
    if (b < 0) return false;
    out[i] = (uint8_t)(a * 16 + b);
    p += 2;
  }
  return true;
}
inline void skip_sp(const char*& p) { while (*p == ' ') p++; }

inline bool parse_tuple(const char* s, fh::Tuple& t, uint8_t* P) {
  const char* tag = "@TUP ";
  for (int i = 0; i < 5; i++) if (s[i] != tag[i]) return false;
  const char* p = s + 5;
  skip_sp(p);
  if (*p < '0' || *p > '9') return false;
  uint32_t e = 0;
  while (*p >= '0' && *p <= '9') e = e * 10 + (uint32_t)(*p++ - '0');
  t.e = e;
  skip_sp(p); if (!parse_hex(p, t.n, 16)) return false;
  skip_sp(p); if (!parse_hex(p, t.r_j, 32)) return false;
  skip_sp(p);
  int k = 0;
  while (*p > ' ' && k < (int)sizeof t.id_v - 1) t.id_v[k++] = *p++;
  t.id_v[k] = 0;
  if (k == 0) return false;
  skip_sp(p);
  return parse_hex(p, P, fh::PBYTES);
}

inline bool starts_with(const char* s, const char* tag) { while (*tag) if (*s++ != *tag++) return false; return true; }

struct Derived { uint32_t corrected, start, bch, sha, schedule; fh::KdfCycles kdf; };

inline bool derive_key(uint8_t Ka[32], Derived& d, const uint8_t* P) {
  uint8_t K0[32];
  uint32_t c0 = plat_cycles(), dec = 0;
  int n = fh::rep(g_bch, g_wcap, P, K0, plat_cycles, &dec);
  uint32_t c1 = plat_cycles();
  if (n < 0) { fh::wipe(K0, 32); return false; }
  fh::k_auth(kPsk, K0, FH_DEVICE_ID, Ka, plat_cycles, &d.kdf);
  uint32_t c2 = plat_cycles();
  fh::wipe(K0, 32);
  d.corrected = (uint32_t)n; d.start = c0; d.bch = dec; d.sha = (c1 - c0) - dec; d.schedule = c2 - c1;
  return true;
}

inline void report_rep_failed() {
  puts("@ERR rep-failed\n# Rep failed: this is not the enrolled board, or too noisy\n");
  plat_led(2);
}

inline void report_derived(const char* what, const Derived& d) {
  puts("# "); puts(what); puts(" built on the board (Rep corrected "); put_dec(d.corrected); puts(" bits), CPU ");
  put_dec(plat_cpu_hz() / 1000000u); puts(" MHz:\n");
  put_t("BCH decode, " FH_XS(FH_NBLK) " blocks        ", d.bch);
  put_t("K0 = SHA-256 of the " FH_XS(FH_HELPER_BYTES) " B   ", d.sha);
  put_t("K_auth from PSK + PUF key   ", d.schedule);
}

inline void timing_derived(const Derived& d) {
  kv("corrected", d.corrected); kv("bch_decode", d.bch); kv("sha256_k0", d.sha);
  kv("kmix", d.kdf.kmix); kv("hkdf_extract", d.kdf.extract); kv("hkdf_expand", d.kdf.expand); kv("key_schedule", d.schedule);
}

inline bool parse_challenge(const char* s, uint8_t n[16], char* id_v, int cap, uint8_t* P) {
  if (!starts_with(s, "@CHL ")) return false;
  const char* p = s + 5;
  skip_sp(p); if (!parse_hex(p, n, 16)) return false;
  skip_sp(p);
  int k = 0;
  while (*p > ' ' && k < cap - 1) id_v[k++] = *p++;
  id_v[k] = 0;
  if (k == 0) return false;
  skip_sp(p);
  return parse_hex(p, P, fh::PBYTES);
}

static uint32_t g_enroll_count = 0;

inline void enroll() {
  if (!g_fresh) { puts("@ERR no-fresh-power-up\n# refused: replug USB first (see the boot message)\n"); plat_led(2); return; }
  uint32_t tp = plat_cycles();
  if (!bch_ready()) { puts("@ERR bch-init\n"); return; }
  uint8_t seed[32], P[fh::PBYTES], K0[32], Ka[32], fp[32];
  uint32_t c0 = plat_cycles();
  fh::noise_seed(plat_sram(), kCells, c0 ^ (++g_enroll_count << 24), seed);
  uint32_t c1 = plat_cycles(), code = 0;
  fh::gen(g_bch, g_wcap, seed, P, K0, plat_cycles, &code);
  uint32_t c2 = plat_cycles();
  fh::KdfCycles kdf;
  fh::k_auth(kPsk, K0, FH_DEVICE_ID, Ka, plat_cycles, &kdf);
  uint32_t c3 = plat_cycles();
  fh::wipe(seed, 32); fh::wipe(K0, 32);
  pufc::sha256(Ka, 32, fp);
  uint32_t ts = plat_cycles();
  puts("@ENROLL "); put_dec(FH_DEVICE_ID); plat_putc(' '); put_hex(Ka, 32); plat_putc(' '); put_hex(P, fh::PBYTES); plat_putc('\n');
  fh::wipe(Ka, 32);
  char line[160];
  bool answered = read_line(line, sizeof line, 5000);
  uint32_t tr = plat_cycles();
  bool ok = answered && starts_with(line, "@ENR OK");
  bool stored = false;
  uint32_t tw0 = plat_cycles(), tw1 = tw0;
  if (ok) {
    uint8_t rec[NV_BYTES];
    nv_record(rec, P);
    g_have_sid = false;
    tw0 = plat_cycles();
    stored = plat_nv_write(0, rec, NV_BYTES);
    tw1 = plat_cycles();
    stored = load_helper() && stored;
  }
  uint32_t done = plat_cycles() - tp;
  puts("# enrollment built on the board, CPU "); put_dec(plat_cpu_hz() / 1000000u); puts(" MHz:\n");
  put_t("randomness from SRAM noise  ", c1 - c0);
  put_t("Gen: codewords and XOR      ", code);
  put_t("K0 = SHA-256 of the " FH_XS(FH_HELPER_BYTES) " B   ", (c2 - c1) - code);
  put_t("K_auth from PSK + PUF key   ", c3 - c2);
  put_t("whole enrollment on the board", c3 - c0);
  timing_begin("enroll"); kv("capture", g_cap_cycles); kv("bch_init", g_bch_init_cycles); kv("seed", c1 - c0); kv("gen_code", code);
  kv("sha256_k0", (c2 - c1) - code); kv("gen", c2 - c1); kv("kmix", kdf.kmix); kv("hkdf_extract", kdf.extract); kv("hkdf_expand", kdf.expand);
  kv("key_schedule", c3 - c2); kv("board_total", c3 - c0); plat_putc('\n');
  if (!answered) { puts("# no answer from the laptop relay within 5 s: nothing stored\n"); plat_led(2); return; }
  if (!ok) { puts("# verifier: "); puts(line + 1); puts("  (nothing stored)\n"); plat_led(2); return; }
  if (!stored) { puts("@ERR nv-write\n# the helper data could not be stored: enroll again\n"); plat_led(2); return; }
  put_t("registration (relay + server)", tr - ts);
  put_t("store helper data (EEPROM)  ", tw1 - tw0);
  put_t("start to enrolled           ", done);
  puts("# K_auth fingerprint "); put_hex(fp, 4); plat_putc('\n');
  timing_begin("registered"); kv("round_trip", tr - ts); kv("nv_write", tw1 - tw0); kv("press_to_enrolled", done); plat_putc('\n');
  uint8_t Kc[32], fc[32];
  Derived d;
  bool same = derive_key(Kc, d, g_helper);
  if (same) { pufc::sha256(Kc, 32, fc); for (int i = 0; i < 32; i++) if (fc[i] != fp[i]) same = false; }
  fh::wipe(Kc, 32);
  puts(same ? "# self-check OK: Rep with the stored helper data gives the same K_auth\n" : "@ERR self-check\n# self-check FAILED\n");
  puts("# enrolled and registered. The verifier now needs a new grant for this board.\n");
  plat_led(same ? 1 : 2);
}

inline void establish_session() {
  if (!g_fresh) { puts("@ERR no-fresh-power-up\n# refused: replug USB first (see the boot message)\n"); plat_led(2); return; }
  uint32_t tp = plat_cycles();
  puts("@AUTH "); put_dec(FH_DEVICE_ID); plat_putc('\n');
  char* line = g_rx;
  if (!read_line(line, sizeof g_rx, 5000)) { puts("# no answer from the laptop relay within 5 s (not connected?)\n"); plat_led(2); return; }
  uint8_t n[16];
  char id_v[24];
  if (!parse_challenge(line, n, id_v, sizeof id_v, g_ph)) { puts("@ERR bad-challenge\n"); plat_led(2); return; }
  if (!bch_ready()) { puts("@ERR bch-init\n"); return; }
  uint8_t Ka[32], a[96], pi[32];
  Derived d;
  if (!derive_key(Ka, d, g_ph)) { report_rep_failed(); return; }
  uint32_t c2 = plat_cycles();
  size_t an = fh::a_bytes(a, sizeof a, FH_DEVICE_ID, n, id_v);
  uint32_t c3 = plat_cycles();
  if (!an) { fh::wipe(Ka, 32); puts("@ERR a-too-long\n"); return; }
  fh::proof(Ka, fh::SESSION_DOMAIN, a, an, pi);
  uint32_t c4 = plat_cycles();
  fh::wipe(Ka, 32);
  puts("@APROOF "); put_hex(pi, 32); plat_putc('\n');
  bool answered = read_line(line, sizeof g_rx, 5000);
  uint32_t done = plat_cycles() - tp;
  report_derived("session proof", d);
  put_t("encode A                    ", c3 - c2);
  put_t("proof = HMAC(K_auth, A)     ", c4 - c3);
  put_t("whole session proof         ", c4 - d.start);
  timing_begin("auth"); timing_derived(d); kv("encode_a", c3 - c2); kv("hmac", c4 - c3); kv("board_total", c4 - d.start); plat_putc('\n');
  if (!answered) { puts("# no verdict from the relay within 5 s\n"); plat_led(2); return; }
  bool ok = false;
  if (starts_with(line, "@SES OK ")) {
    const char* p = line + 8;
    uint8_t sid[16];
    if (parse_hex(p, sid, 16)) { for (int i = 0; i < 16; i++) g_sid[i] = sid[i]; g_have_sid = ok = true; }
  }
  put_t("start to session (incl. relay + server)", done);
  timing_begin("session"); kv("press_to_session", done); plat_putc('\n');
  puts("# verifier: "); puts(line + 1); plat_putc('\n');
  plat_led(ok ? 1 : 2);
}

inline void request() {
  if (!g_fresh) { puts("@ERR no-fresh-power-up\n# refused: replug USB first (see the boot message)\n"); plat_led(2); return; }
  if (!g_have_sid) { puts("@ERR no-session\n# no session yet: send 'S' (or long press B1) to authenticate first\n"); plat_led(2); return; }
  uint32_t tp = plat_cycles();
  const char* OP = CHOICES[g_sel].op;
  const char* RES = CHOICES[g_sel].res;
  puts("@REQ "); put_dec(FH_DEVICE_ID); plat_putc(' '); puts(OP); plat_putc(' '); puts(RES); plat_putc(' '); put_hex(g_sid, 16); plat_putc('\n');
  char* line = g_rx;
  if (!read_line(line, sizeof g_rx, 5000)) { puts("# no answer from the laptop relay within 5 s (not connected?)\n"); plat_led(2); return; }
  fh::Tuple t;
  if (!parse_tuple(line, t, g_ph)) { puts("@ERR bad-tuple\n"); plat_led(2); return; }
  if (!bch_ready()) { puts("@ERR bch-init\n"); return; }
  uint8_t Ka[32], q[256], pi[32];
  Derived d;
  if (!derive_key(Ka, d, g_ph)) { report_rep_failed(); return; }
  uint32_t c2 = plat_cycles();
  size_t qn = fh::q_bytes(q, sizeof q, FH_DEVICE_ID, g_sid, OP, RES, CTX, NCTX, t);
  uint32_t c3 = plat_cycles();
  if (!qn) { fh::wipe(Ka, 32); puts("@ERR q-too-long\n"); return; }
  fh::proof(Ka, fh::TRANSACTION_DOMAIN, q, qn, pi);
  uint32_t c4 = plat_cycles();
  fh::wipe(Ka, 32);
  puts("@PROOF "); put_hex(pi, 32); plat_putc('\n');
  bool answered = read_line(line, sizeof g_rx, 5000);
  uint32_t done = plat_cycles() - tp;
  report_derived("request", d);
  put_t("encode Q                    ", c3 - c2);
  put_t("proof = HMAC(K_auth, Q)     ", c4 - c3);
  put_t("whole request on the board  ", c4 - d.start);
  timing_begin("req"); timing_derived(d); kv("encode_q", c3 - c2); kv("hmac", c4 - c3); kv("board_total", c4 - d.start); plat_putc('\n');
  if (!answered) { puts("# no verdict from the relay within 5 s\n"); plat_led(2); return; }
  put_t("press to verdict (incl. relay + server)", done);
  timing_begin("verdict"); kv("press_to_verdict", done); plat_putc('\n');
  bool acc = starts_with(line, "@RES A");
  puts("# verifier: "); puts(line + 1); plat_putc('\n');
  if (starts_with(line, "@RES REJECT SessionValid")) {
    g_have_sid = false;
    puts("# the session has ended: authenticate again ('S' or long press B1)\n");
  }
  plat_led(acc ? 1 : 2);
}

}
