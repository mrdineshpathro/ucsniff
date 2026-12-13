#ifndef SIPLOG_H
#define SIPLOG_H

#include <stdarg.h>

extern void siplogging(const char *, ...);
extern void siprtplogging(const char *, ...);

#define SIPLOG(x,...) siplogging(x,##__VA_ARGS__)
#define SIPRTPLOG(x,...) siprtplogging(x,##__VA_ARGS__)

void printtoSipLog(sipDB *, rtpSIP *, char *);

#endif 
