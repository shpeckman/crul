/* Functions Crystal's runtime expects that glibc 2.17 lacks. */
#include <stddef.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

__attribute__((visibility("hidden")))
ssize_t getrandom(void *buffer, size_t size, unsigned int flags) {
  return syscall(SYS_getrandom, buffer, size, flags);
}
