/* loader_crash.h — the crash handler, and the backtrace it prints, shared with the engine's
 * own fatal-error report in loader_shims.c. Both are async-signal-safe. */
#ifndef LOADER_CRASH_H
#define LOADER_CRASH_H
#include <stdint.h>

void install_crash_handler(void);
int loader_in_mac_image(uint64_t addr);
/* "  <what> 0x... is dom6_mac + 0x..." when addr lies in the Mac image, else nothing. */
void loader_emit_where(const char *what, uint64_t addr);
/* Frame-pointer walk from fp, printed under "[STACK TRACE]"; sp bounds the walk. */
void loader_emit_backtrace(uint64_t fp, uint64_t sp);

#endif
