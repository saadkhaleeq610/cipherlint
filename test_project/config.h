#ifndef CONFIG_H
#define CONFIG_H

// Header-propagated risk: this credential is consumed by every file that
// includes config.h.
#define API_KEY "AKIAIOSFODNN7EXAMPLE"  // @expect security:CWE-798

#define MAX_USERS 10

#endif
