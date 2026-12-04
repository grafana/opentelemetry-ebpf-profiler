// The uprobe target: a C task that spins for 100 us, then calls hit().
// Build: gcc -O1 -fno-omit-frame-pointer -o target target.c
#include <time.h>

__attribute__((noinline)) void hit(void) { __asm__ volatile(""); }

static long long now_ns(void)
{
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000000LL + t.tv_nsec;
}

int main(void)
{
  for (;;) {
    long long end = now_ns() + 100000;
    while (now_ns() < end)
      ;
    hit();
  }
}
