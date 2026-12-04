// Laptop build of the board application: the SAME fh_device.hpp / fh_app.hpp as the STM32 firmware, with the SRAM replaced by a recorded
// 81920-byte start-up read (reads\<board>\read_NNN.bin) and the serial line replaced by stdin/stdout. relay/relay.py can run this
// program instead of a real board (--exe), so the whole path (capture -> Rep -> K_auth -> proof -> relay -> server) can be tested without hardware.
// Build with build_host.bat <board>.
//   host_main <sram.bin> [warm]      stdin: 'E' = enroll, 'S' = authenticate, 'A' = send a request, 'I' = boot report, 'Q' = quit.   'warm' simulates a warm reset.
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "fh_app.hpp"

uint8_t g_wcap[fh::PBYTES];
bool g_fresh = false;
uint32_t g_cap_cycles = 0;
uint32_t g_csr = 0x0C000000u;

void plat_putc(char c) { putchar(c); if (c == '\n') fflush(stdout); }
int plat_getc(uint32_t) { int c = getchar(); return c == EOF ? -1 : c; }
uint32_t plat_cycles() { return (uint32_t)(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count() / 62); }
uint32_t plat_cpu_hz() { return 16000000u; }
void plat_led(int mode) {
  if (mode >= 10) { app::puts("# LED: blinks "); app::put_dec((uint32_t)(mode - 10)); app::puts(" time(s) (selection)\n"); return; }
  app::puts(mode == 1 ? "# LED: on (accepted)\n" : mode == 2 ? "# LED: blinking (rejected / error)\n" : "# LED: off\n");
}

static uint8_t g_sram[81920];
static uint8_t g_nv[512];
const volatile uint8_t* plat_sram() { return g_sram; }
void plat_nv_read(uint32_t offset, uint8_t* out, uint32_t len) { memcpy(out, g_nv + offset, len); }
bool plat_nv_write(uint32_t offset, const uint8_t* data, uint32_t len) {
  if (offset + len > sizeof g_nv) return false;
  memcpy(g_nv + offset, data, len);
  return true;
}

int main(int argc, char** argv) {
  if (argc < 2) { fprintf(stderr, "usage: host_main sram.bin [warm]\n"); return 2; }
  FILE* f = fopen(argv[1], "rb");
  if (!f || fread(g_sram, 1, sizeof g_sram, f) != sizeof g_sram) { fprintf(stderr, "cannot read 81920 bytes from %s\n", argv[1]); return 2; }
  fclose(f);
  fh::capture(g_sram, kCells, g_wcap);
  g_fresh = !(argc > 2 && !strcmp(argv[2], "warm"));
  app::boot_report();
  int c;
  while ((c = getchar()) != EOF) {
    if (c == 'A') app::request();
    else if (c == 'S') app::establish_session();
    else if (c == 'E') app::enroll();
    else if (c == 'I') app::boot_report();
    else if (c >= '1' && c <= '4') app::choose(c - '1');
    else if (c == 'N') app::choose_next();
    else if (c == 'Q') break;
  }
  return 0;
}
