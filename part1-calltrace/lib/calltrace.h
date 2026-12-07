#ifndef CALLTRACE_H
#define CALLTRACE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void ct_start(void);
void ct_stop(void);
int ct_callstack(char *buf, size_t len);

void *ct_alloc(size_t n);
void ct_free_impl(void *p);
void *ct_realloc(void *p, size_t n);

#ifdef CT_WRAP_MALLOC
#define malloc ct_alloc
#define free ct_free_impl
#define realloc ct_realloc
#endif

#ifdef __cplusplus
}
#endif

#endif
