/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef IWM_VERSION_H
#define IWM_VERSION_H

/* Driver version major.minor.build.  The numbers are set in one place,
 * makefile.wat (IWM_VER_MAJOR / IWM_VER_MINOR / IWM_VER_BUILD), which passes
 * them to the compiler and writes the same version into the BLDLEVEL
 * description of IWM32.OS2 (tools\bldlevel.cmd).  A ring-0 build without
 * them is an error, so the log and BLDLEVEL cannot disagree; host builds
 * (unit tests) get 0.0.0.  The ring-3 programs (IWMFWLD.EXE, SSIDCONNECT.EXE)
 * use the same numbers when built by makefile.wat, which also writes their
 * BLDLEVEL; build-ring3.cmd passes none, so its programs report 0.0.0. */
#if defined(IWM_RING0) && \
    (!defined(IWM_VER_MAJOR) || !defined(IWM_VER_MINOR) || !defined(IWM_VER_BUILD))
#error IWM_VER_MAJOR, IWM_VER_MINOR and IWM_VER_BUILD come from makefile.wat
#endif
#ifndef IWM_VER_MAJOR
#define IWM_VER_MAJOR 0
#endif
#ifndef IWM_VER_MINOR
#define IWM_VER_MINOR 0
#endif
#ifndef IWM_VER_BUILD
#define IWM_VER_BUILD 0
#endif

#define IWM_VER_STR_(x) #x
#define IWM_VER_STR(x)  IWM_VER_STR_(x)
/* "1.0.133" */
#define IWM_VERSION IWM_VER_STR(IWM_VER_MAJOR) "." IWM_VER_STR(IWM_VER_MINOR) \
                    "." IWM_VER_STR(IWM_VER_BUILD)

#endif
