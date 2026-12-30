/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ssidprof.h - saved connections shared by SSIDCGUI.EXE and SSIDAUTO.EXE.
 *
 * One record per SSID in OS2.INI, application "SSIDConnectGUI.Profiles",
 * key = SSID.  Passwords are stored in clear text.
 *
 * Record versions:
 *   SCP1  SSIDCGUI 0.7 - 1.0 (PROF_V1 in ssidprof.c); read and converted,
 *         auto-connect on, priority 0.
 *   SCP2  this layout; adds auto-connect and priority.
 */
#ifndef SSIDPROF_H
#define SSIDPROF_H

#define SP_INI_APP    "SSIDConnectGUI"           /* settings          */
#define SP_APP        "SSIDConnectGUI.Profiles"  /* saved connections */
#define SP_MAGIC1     0x31504353UL               /* "SCP1"            */
#define SP_MAGIC2     0x32504353UL               /* "SCP2"            */

#define SP_PIPE       "\\PIPE\\SSIDAUTO"         /* SSIDAUTO control  */

/* security choices (same order as the SSIDCGUI Security list) */
#define SP_SEC_OPEN      0
#define SP_SEC_IWPA2     1
#define SP_SEC_IWPA3     2
#define SP_SEC_SUPP_AUTO 3

/* DHCP choice (same order as the SSIDCGUI Networks page DHCP list) */
#define SP_DHCP_DEFAULT  0          /* Settings page launcher */
#define SP_DHCP_DHCPSTRT 1
#define SP_DHCP_DHCLIENT 2
#define SP_DHCP_STATIC   3

#define SP_PRIO_MIN    0
#define SP_PRIO_MAX    99

typedef struct SSIDPROF {
    ULONG magic;                    /* SP_MAGIC2 */
    char  ssid[33];
    char  pass[65];
    char  bssid[18];
    char  ip[16], mask[16], gw[16];
    char  dns[64];
    LONG  sec;
    LONG  lock;                     /* connect only to bssid */
    LONG  sd;                       /* /SD */
    LONG  dhcp;                     /* SP_DHCP_* */
    LONG  autoconn;                 /* SSIDAUTO may use it */
    LONG  priority;                 /* higher wins, 0..99 */
    LONG  reserved[8];              /* zero */
} SSIDPROF;

/* settings that SSIDAUTO shares with SSIDCGUI (OS2.INI, SP_INI_APP) */
typedef struct SPCFG {
    char          prog[260];        /* Program */
    char          iface[16];        /* Interface */
    char          dev[64];          /* Device */
    unsigned long timeout;          /* Timeout */
    int           dhcp;             /* DHCP: 0 auto 1 dhclient 2 dhcpstrt 3 none */
} SPCFG;

int   sp_read(const char *ssid, SSIDPROF *p);
int   sp_write(const SSIDPROF *p);
int   sp_delete(const char *ssid);
char *sp_list(void);                /* malloc'd "a\0b\0\0", or NULL */
void  sp_wipe(SSIDPROF *p);

void  sp_cfg_load(SPCFG *c);

/* SSIDCONNECT arguments for a connect with p.  args receives the real
 * command line (with the password), shown the same with the password
 * masked.  Returns 0 and a reason in err when p cannot be used. */
int   sp_connect_args(const SSIDPROF *p, const SPCFG *c, char *args,
                      unsigned cap, char *shown, unsigned scap,
                      char *err, unsigned ecap);

int   sp_bad_text(const char *s);   /* '"' or trailing '\' */
int   sp_ipv4_ok(const char *s);
int   sp_dns_split(const char *text, char out[3][20]);   /* -1 = bad */

#endif
