// STM32L152RE (NUCLEO-L152RE) platform part of the FH-MFAz board firmware. No HAL, no interrupts, polling only.
//   USART2 (PA2 TX / PA3 RX, the ST-LINK virtual COM port) 115200 8N1, HSI 16 MHz
//   B1 USER button on PC13, LED LD2 on PA5
// Start-up: ST startup_stm32l152retx.s -> SystemInit -> C++ constructors -> main. The PUF region (SRAM bytes 7168..79871) is not written by any of it:
// .data/.bss sit at the bottom (check.ld makes the build fail if they reach byte 7168), the stack at the top.
// main() reads the selected cells first thing, then clears the reset flags.
#include "stm32l152xe.h"

#include "fh_app.hpp"

uint8_t g_wcap[fh::PBYTES];
bool g_fresh = false;
uint32_t g_csr = 0;
uint32_t g_cap_cycles = 0;

static const uint32_t HZ = 16000000u;

uint32_t plat_cpu_hz() { return HZ; }
uint32_t plat_cycles() { return DWT->CYCCNT; }

void plat_putc(char c) {
  while (!(USART2->SR & USART_SR_TXE)) {}
  USART2->DR = (uint8_t)c;
}

int plat_getc(uint32_t timeout_ms) {
  uint32_t t0 = DWT->CYCCNT, span = timeout_ms * (HZ / 1000u);
  for (;;) {
    uint32_t sr = USART2->SR;
    if (sr & (USART_SR_RXNE | USART_SR_ORE)) {
      uint8_t d = (uint8_t)USART2->DR;
      if (sr & USART_SR_RXNE) return d;
    }
    if ((uint32_t)(DWT->CYCCNT - t0) >= span) return -1;
  }
}

static void delay_ms(uint32_t ms) { uint32_t t0 = DWT->CYCCNT; while ((uint32_t)(DWT->CYCCNT - t0) < ms * (HZ / 1000u)) {} }

void plat_led(int mode) {
  if (mode == 2) {
    for (int i = 0; i < 6; i++) { GPIOA->BSRR = 1u << 5; delay_ms(120); GPIOA->BSRR = 1u << (5 + 16); delay_ms(120); }
  } else if (mode == 1) {
    GPIOA->BSRR = 1u << 5; delay_ms(2000); GPIOA->BSRR = 1u << (5 + 16);
  } else if (mode >= 10) {
    GPIOA->BSRR = 1u << (5 + 16); delay_ms(250);
    for (int i = 0; i < mode - 10; i++) { GPIOA->BSRR = 1u << 5; delay_ms(150); GPIOA->BSRR = 1u << (5 + 16); delay_ms(250); }
  } else {
    GPIOA->BSRR = 1u << (5 + 16);
  }
}

const volatile uint8_t* plat_sram() { return (const volatile uint8_t*)0x20000000u; }

void plat_nv_read(uint32_t offset, uint8_t* out, uint32_t len) {
  const volatile uint8_t* src = (const volatile uint8_t*)(FLASH_EEPROM_BASE + offset);
  for (uint32_t i = 0; i < len; i++) out[i] = src[i];
}

bool plat_nv_write(uint32_t offset, const uint8_t* data, uint32_t len) {
  while (FLASH->SR & FLASH_SR_BSY) {}
  if (FLASH->PECR & FLASH_PECR_PELOCK) { FLASH->PEKEYR = 0x89ABCDEFu; FLASH->PEKEYR = 0x02030405u; }
  const uint32_t errors = FLASH_SR_WRPERR | FLASH_SR_PGAERR | FLASH_SR_SIZERR;
  FLASH->SR = errors;
  volatile uint32_t* dst = (volatile uint32_t*)(FLASH_EEPROM_BASE + offset);
  bool ok = true;
  for (uint32_t i = 0; i < len / 4; i++) {
    uint32_t w = (uint32_t)data[4 * i] | ((uint32_t)data[4 * i + 1] << 8) | ((uint32_t)data[4 * i + 2] << 16) | ((uint32_t)data[4 * i + 3] << 24);
    dst[i] = w;
    while (FLASH->SR & FLASH_SR_BSY) {}
    if ((FLASH->SR & errors) || dst[i] != w) { ok = false; break; }
  }
  FLASH->PECR |= FLASH_PECR_PELOCK;
  return ok;
}

static void hw_init() {
  RCC->CR |= RCC_CR_HSION;
  while (!(RCC->CR & RCC_CR_HSIRDY)) {}
  RCC->CFGR = (RCC->CFGR & ~RCC_CFGR_SW) | RCC_CFGR_SW_HSI;
  while ((RCC->CFGR & RCC_CFGR_SWS) != RCC_CFGR_SWS_HSI) {}
  RCC->AHBENR |= RCC_AHBENR_GPIOAEN | RCC_AHBENR_GPIOCEN;
  RCC->APB1ENR |= RCC_APB1ENR_USART2EN;
  GPIOA->MODER = (GPIOA->MODER & ~((3u << 4) | (3u << 6) | (3u << 10))) | (2u << 4) | (2u << 6) | (1u << 10);
  GPIOA->OSPEEDR |= (3u << 4);
  GPIOA->AFR[0] = (GPIOA->AFR[0] & ~((0xFu << 8) | (0xFu << 12))) | (7u << 8) | (7u << 12);
  GPIOC->MODER &= ~(3u << 26);
  USART2->BRR = (HZ + 115200u / 2) / 115200u;
  USART2->CR1 = USART_CR1_UE | USART_CR1_TE | USART_CR1_RE;
  CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
  DWT->CYCCNT = 0;
  DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
}

static int button() { return (GPIOC->IDR >> 13) & 1u; }

int main() {
  g_csr = RCC->CSR;
  g_fresh = (g_csr & RCC_CSR_PORRSTF) != 0;
  RCC->CSR |= RCC_CSR_RMVF;
  hw_init();
  uint32_t t0 = DWT->CYCCNT;
  fh::capture((const volatile uint8_t*)0x20000000u, kCells, g_wcap);
  g_cap_cycles = DWT->CYCCNT - t0;
  delay_ms(50);
  int idle = button();
  app::boot_report();
  app::puts("# B1 idle level "); app::put_dec((uint32_t)idle);
  app::puts("; B1 short press = choose the request (LD2 blinks its number), B1 long press = authenticate (no session yet), then send it; serial 'E' = enroll (Gen on the board), 'S' = authenticate, 'A' = send, '1'..'4' choose, 'I' = repeat this report\n");
  app::puts("# choices: 1 read res1 (default), 2 read res2, 3 write res1, 4 write res2\n");
  const uint32_t LONG_MS = 800;
  for (;;) {
    int c = plat_getc(0);
    if (c == 'A' || c == 'a') app::request();
    else if (c == 'S' || c == 's') app::establish_session();
    else if (c == 'E' || c == 'e') app::enroll();
    else if (c == 'I' || c == 'i') app::boot_report();
    else if (c >= '1' && c <= '4') app::choose(c - '1');
    else if (c == 'N' || c == 'n') app::choose_next();
    if (button() != idle) {
      delay_ms(30);
      if (button() != idle) {
        uint32_t t0 = DWT->CYCCNT;
        bool is_long = false;
        while (button() != idle) {
          if ((uint32_t)(DWT->CYCCNT - t0) >= LONG_MS * (HZ / 1000u)) { is_long = true; break; }
        }
        if (is_long) {
          GPIOA->BSRR = 1u << 5;
          if (app::has_session()) app::request(); else app::establish_session();
        }
        else app::choose_next();
        while (button() != idle) {}
        delay_ms(50);
      }
    }
  }
}
