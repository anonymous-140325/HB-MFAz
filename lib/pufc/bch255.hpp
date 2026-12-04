// Binary BCH(255, k) over GF(2^8): systematic encoder and Berlekamp-Massey decoder.
// No heap, no STL, no exceptions. The code is built from its design error-correcting capability t (t=42 -> k=47).
// Bits are stored one per byte (0 or 1). Layout of a codeword: index i = coefficient of x^i, parity in [0, N-K), message in [N-K, N).
// RAM of one object: about 800 bytes; stack use of decode(): about 600 bytes.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace pufc {

class Bch255 {
 public:
  static const int N = 255;
  static const int MAX_T = 63;

  Bch255() : t_(0), k_(0) {}

  bool init(int t) {
    if (t < 1 || t > MAX_T) return false;
    t_ = t;
    int x = 1;
    for (int i = 0; i < 255; i++) {
      exp_[i] = (uint8_t)x;
      log_[x] = (uint8_t)i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11D;
    }
    for (int i = 255; i < 512; i++) exp_[i] = exp_[i - 255];
    log_[0] = 0;

    uint8_t g[256], ng[256];
    for (int i = 0; i < 256; i++) g[i] = ng[i] = 0;
    g[0] = 1;
    int deg = 0;
    bool done[255];
    for (int i = 0; i < 255; i++) done[i] = false;
    for (int i = 1; i <= 2 * t; i++) {
      if (done[i % 255]) continue;
      int j = i % 255;
      do {
        done[j] = true;
        for (int a = 0; a <= deg + 1; a++) ng[a] = 0;
        for (int a = 0; a <= deg; a++) {
          ng[a + 1] ^= g[a];
          ng[a] ^= mul(g[a], exp_[j]);
        }
        deg++;
        for (int a = 0; a <= deg; a++) g[a] = ng[a];
        j = (j * 2) % 255;
      } while (j != i % 255);
    }
    if (deg >= N) return false;
    for (int a = 0; a <= deg; a++) gen_[a] = g[a] & 1;
    k_ = N - deg;
    return k_ >= 1;
  }

  int t() const { return t_; }
  int k() const { return k_; }

  void encode(const uint8_t* msg, uint8_t* cw) const {
    const int r = N - k_;
    uint8_t rem[256];
    for (int i = 0; i < r; i++) rem[i] = 0;
    for (int i = k_ - 1; i >= 0; i--) {
      uint8_t fb = (uint8_t)(msg[i] ^ rem[r - 1]);
      for (int j = r - 1; j > 0; j--) rem[j] = (uint8_t)(rem[j - 1] ^ (fb ? gen_[j] : 0));
      rem[0] = fb ? gen_[0] : 0;
    }
    for (int i = 0; i < r; i++) cw[i] = rem[i];
    for (int i = 0; i < k_; i++) cw[r + i] = msg[i];
  }

  int decode(uint8_t* word) const {
    uint8_t S[2 * MAX_T];
    bool any = false;
    for (int j = 1; j <= 2 * t_; j++) {
      uint8_t s = 0;
      for (int i = 0; i < N; i++)
        if (word[i]) s ^= exp_[(j * i) % 255];
      S[j - 1] = s;
      if (s) any = true;
    }
    if (!any) return 0;
    uint8_t C[2 * MAX_T + 2], B[2 * MAX_T + 2], T[2 * MAX_T + 2];
    const int SZ = 2 * t_ + 2;
    for (int i = 0; i < SZ; i++) C[i] = B[i] = T[i] = 0;
    C[0] = B[0] = 1;
    int L = 0, m = 1;
    uint8_t b = 1;
    for (int n = 0; n < 2 * t_; n++) {
      uint8_t d = S[n];
      for (int i = 1; i <= L; i++) d ^= mul(C[i], S[n - i]);
      if (d == 0) {
        m++;
        continue;
      }
      uint8_t coef = mul(d, inv(b));
      if (2 * L <= n) {
        for (int i = 0; i < SZ; i++) T[i] = C[i];
        for (int i = 0; i + m < SZ; i++) C[i + m] ^= mul(coef, B[i]);
        L = n + 1 - L;
        for (int i = 0; i < SZ; i++) B[i] = T[i];
        b = d;
        m = 1;
      } else {
        for (int i = 0; i + m < SZ; i++) C[i + m] ^= mul(coef, B[i]);
        m++;
      }
    }
    if (L > t_) return -1;
    uint8_t pos[MAX_T + 1];
    int found = 0;
    for (int i = 0; i < N; i++) {
      uint8_t v = 0;
      const int e = (255 - i) % 255;
      for (int a = 0; a <= L; a++)
        if (C[a]) v ^= exp_[(log_[C[a]] + e * a) % 255];
      if (v == 0) {
        if (found > MAX_T) return -1;
        pos[found++] = (uint8_t)i;
      }
    }
    if (found != L) return -1;
    for (int i = 0; i < found; i++) word[pos[i]] ^= 1;
    return L;
  }

 private:
  uint8_t mul(uint8_t a, uint8_t b) const { return (a && b) ? exp_[log_[a] + log_[b]] : 0; }
  uint8_t inv(uint8_t a) const { return exp_[255 - log_[a]]; }

  uint8_t exp_[512];
  uint8_t log_[256];
  uint8_t gen_[256];
  int t_, k_;
};

}
