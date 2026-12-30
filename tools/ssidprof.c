/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ssidprof.c - saved connections and shared settings for SSIDCGUI.EXE and
 * SSIDAUTO.EXE.  See ssidprof.h.
 */
#define INCL_DOS
#define INCL_WINSHELLDATA
#include <os2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ssidprof.h"

/* SSIDCGUI 0.7 - 1.0 record (must stay byte-identical to that layout) */
typedef struct PROF_V1 {
    ULONG magic;
    char  ssid[33];
    char  pass[65];
    char  bssid[18];
    char  ip[16], mask[16], gw[16];
    char  dns[64];
    LONG  sec;
    LONG  lock;
    LONG  sd;
    LONG  dhcp;
} PROF_V1;

static const char *g_dhcp_names[] = { "auto", "dhclient", "dhcpstrt", "none" };

void sp_wipe(SSIDPROF *p)
{
    memset(p, 0, sizeof(*p));
}

static void term(char *s, unsigned n)
{
    s[n - 1] = 0;
}

static LONG clamp(LONG v, LONG lo, LONG hi, LONG def)
{
    return v < lo || v > hi ? def : v;
}

int sp_read(const char *ssid, SSIDPROF *p)
{
    ULONG size = 0;
    char *buf;
    int   ok = 0;

    sp_wipe(p);
    if (!ssid || !*ssid)
        return 0;
    if (!PrfQueryProfileSize(HINI_USERPROFILE, SP_APP, (PSZ)ssid, &size) ||
        size == 0 || size > 4096)
        return 0;
    buf = (char *)malloc(size);
    if (!buf)
        return 0;
    if (PrfQueryProfileData(HINI_USERPROFILE, SP_APP, (PSZ)ssid, buf, &size)) {
        if (size == sizeof(SSIDPROF) &&
            ((SSIDPROF *)buf)->magic == SP_MAGIC2) {
            memcpy(p, buf, sizeof(*p));
            ok = 1;
        } else if (size == sizeof(PROF_V1) &&
                   ((PROF_V1 *)buf)->magic == SP_MAGIC1) {
            PROF_V1 *o = (PROF_V1 *)buf;
            memcpy(p->ssid, o->ssid, sizeof(p->ssid));
            memcpy(p->pass, o->pass, sizeof(p->pass));
            memcpy(p->bssid, o->bssid, sizeof(p->bssid));
            memcpy(p->ip, o->ip, sizeof(p->ip));
            memcpy(p->mask, o->mask, sizeof(p->mask));
            memcpy(p->gw, o->gw, sizeof(p->gw));
            memcpy(p->dns, o->dns, sizeof(p->dns));
            p->sec = o->sec;
            p->lock = o->lock;
            p->sd = o->sd;
            p->dhcp = o->dhcp;
            p->autoconn = 1;
            p->priority = 0;
            ok = 1;
        }
    }
    memset(buf, 0, size);
    free(buf);
    if (!ok) {
        sp_wipe(p);
        return 0;
    }
    p->magic = SP_MAGIC2;
    term(p->ssid, sizeof(p->ssid));
    term(p->pass, sizeof(p->pass));
    term(p->bssid, sizeof(p->bssid));
    term(p->ip, sizeof(p->ip));
    term(p->mask, sizeof(p->mask));
    term(p->gw, sizeof(p->gw));
    term(p->dns, sizeof(p->dns));
    p->sec = clamp(p->sec, 0, 3, SP_SEC_IWPA2);
    p->dhcp = clamp(p->dhcp, 0, 3, SP_DHCP_DEFAULT);
    p->lock = p->lock && p->bssid[0];
    p->sd = p->sd != 0;
    p->autoconn = p->autoconn != 0;
    p->priority = clamp(p->priority, SP_PRIO_MIN, SP_PRIO_MAX, 0);
    return 1;
}

int sp_write(const SSIDPROF *p)
{
    SSIDPROF w;
    int      ok;

    if (!p->ssid[0])
        return 0;
    w = *p;
    w.magic = SP_MAGIC2;
    memset(w.reserved, 0, sizeof(w.reserved));
    w.priority = clamp(w.priority, SP_PRIO_MIN, SP_PRIO_MAX, 0);
    ok = PrfWriteProfileData(HINI_USERPROFILE, SP_APP, w.ssid, &w,
                             sizeof(w)) != FALSE;
    sp_wipe(&w);
    return ok;
}

int sp_delete(const char *ssid)
{
    return PrfWriteProfileData(HINI_USERPROFILE, SP_APP, (PSZ)ssid, NULL,
                               0) != FALSE;
}

char *sp_list(void)
{
    ULONG size = 0;
    char *keys;

    if (!PrfQueryProfileSize(HINI_USERPROFILE, SP_APP, NULL, &size) ||
        size < 2)
        return NULL;
    keys = (char *)malloc(size + 2);
    if (!keys)
        return NULL;
    if (!PrfQueryProfileData(HINI_USERPROFILE, SP_APP, NULL, keys, &size)) {
        free(keys);
        return NULL;
    }
    keys[size] = 0;
    keys[size + 1] = 0;
    return keys;
}

static void ini_str(const char *key, char *buf, unsigned cap)
{
    char tmp[260];
    if (PrfQueryProfileString(HINI_USERPROFILE, SP_INI_APP, (PSZ)key, NULL,
                              tmp, sizeof(tmp)) > 0 && tmp[0]) {
        strncpy(buf, tmp, cap - 1);
        buf[cap - 1] = 0;
    }
}

void sp_cfg_load(SPCFG *c)
{
    char n[32];

    memset(c, 0, sizeof(*c));
    strcpy(c->prog, "ssidconnect.exe");
    strcpy(c->iface, "lan1");
    strcpy(c->dev, "\\DEV\\WRND32$");
    c->timeout = 30;
    ini_str("Program", c->prog, sizeof(c->prog));
    ini_str("Interface", c->iface, sizeof(c->iface));
    ini_str("Device", c->dev, sizeof(c->dev));
    n[0] = 0; ini_str("Timeout", n, sizeof(n));
    if (n[0]) c->timeout = strtoul(n, NULL, 10);
    if (c->timeout < 1 || c->timeout > 600) c->timeout = 30;
    n[0] = 0; ini_str("DHCP", n, sizeof(n));
    if (n[0]) c->dhcp = atoi(n);
    if (c->dhcp < 0 || c->dhcp > 3) c->dhcp = 0;
}

int sp_bad_text(const char *s)
{
    size_t n = strlen(s);
    return strchr(s, '"') != NULL || (n && s[n - 1] == '\\');
}

int sp_ipv4_ok(const char *s)
{
    unsigned a, b, c, d;
    char     extra;
    return sscanf(s, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) == 4 &&
           a < 256U && b < 256U && c < 256U && d < 256U;
}

int sp_dns_split(const char *text, char out[3][20])
{
    char buf[64], *p, *tok;
    int  n = 0;

    strncpy(buf, text, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    for (p = buf; *p; ++p)
        if (*p == ',' || *p == ';' || *p == '\t')
            *p = ' ';
    for (tok = strtok(buf, " "); tok; tok = strtok(NULL, " ")) {
        if (n >= 3 || strlen(tok) > 15 || !sp_ipv4_ok(tok))
            return -1;
        strcpy(out[n++], tok);
    }
    return n;
}

/* append " a" or " \"a\"" to both lines; 0 when it does not fit */
static int add(char *a, unsigned cap, char *s, unsigned scap,
               const char *v, int quote, int secret)
{
    const char *sv = secret ? "********" : v;
    if (strlen(a) + strlen(v) + 4 > cap || strlen(s) + strlen(sv) + 4 > scap)
        return 0;
    if (a[0]) strcat(a, " ");
    if (s[0]) strcat(s, " ");
    if (quote) { strcat(a, "\""); strcat(s, "\""); }
    strcat(a, v);
    strcat(s, sv);
    if (quote) { strcat(a, "\""); strcat(s, "\""); }
    return 1;
}

static int fail(char *err, unsigned ecap, const char *why)
{
    if (err && ecap) {
        strncpy(err, why, ecap - 1);
        err[ecap - 1] = 0;
    }
    return 0;
}

int sp_connect_args(const SSIDPROF *p, const SPCFG *c, char *args,
                    unsigned cap, char *shown, unsigned scap,
                    char *err, unsigned ecap)
{
    char   t[16];
    size_t pl = strlen(p->pass);
    int    ok = 1;

    args[0] = shown[0] = 0;
    if (!p->ssid[0] || strlen(p->ssid) > 32)
        return fail(err, ecap, "SSID must be 1 through 32 characters");
    if (sp_bad_text(p->ssid) || sp_bad_text(p->pass))
        return fail(err, ecap, "SSID or password contains '\"' or ends with '\\'");
    if (p->sec != SP_SEC_OPEN && !pl)
        return fail(err, ecap, "no password saved");
    if ((p->sec == SP_SEC_IWPA2 || p->sec == SP_SEC_SUPP_AUTO) &&
        (pl < 8 || pl > 64))
        return fail(err, ecap, "WPA/WPA2 passphrase must be 8 through 63 "
                               "characters (or 64 hex digits)");
    if (p->sec == SP_SEC_IWPA3 && pl > 64)
        return fail(err, ecap, "SAE password longer than 64 characters");
    if (p->dhcp == SP_DHCP_STATIC) {
        char dns[3][20];
        if (!sp_ipv4_ok(p->ip) || !sp_ipv4_ok(p->mask))
            return fail(err, ecap, "static IP address or netmask is invalid");
        if ((p->gw[0] && !sp_ipv4_ok(p->gw)) || sp_dns_split(p->dns, dns) < 0)
            return fail(err, ecap, "static gateway or name server is invalid");
    }

    if (stricmp(c->dev, "\\DEV\\WRND32$") != 0) {
        ok &= add(args, cap, shown, scap, "/DEV", 0, 0);
        ok &= add(args, cap, shown, scap, c->dev, 1, 0);
    }
    ok &= add(args, cap, shown, scap, "/SSID", 0, 0);
    ok &= add(args, cap, shown, scap, p->ssid, 1, 0);
    ok &= add(args, cap, shown, scap, "/INT", 0, 0);
    ok &= add(args, cap, shown, scap, c->iface, 0, 0);
    switch (p->sec) {
    case SP_SEC_IWPA2:
        ok &= add(args, cap, shown, scap, "/IWPA /PSK", 0, 0);
        ok &= add(args, cap, shown, scap, p->pass, 1, 1);
        break;
    case SP_SEC_IWPA3:
        ok &= add(args, cap, shown, scap, "/IWPA /SAE", 0, 0);
        ok &= add(args, cap, shown, scap, p->pass, 1, 1);
        break;
    case SP_SEC_SUPP_AUTO:
        ok &= add(args, cap, shown, scap, "/WPA auto /PSK", 0, 0);
        ok &= add(args, cap, shown, scap, p->pass, 1, 1);
        break;
    default:
        break;
    }
    if (p->lock && p->bssid[0]) {
        ok &= add(args, cap, shown, scap, "/BSSID", 0, 0);
        ok &= add(args, cap, shown, scap, p->bssid, 0, 0);
    }
    if (p->sd)
        ok &= add(args, cap, shown, scap, "/SD", 0, 0);
    sprintf(t, "%lu", c->timeout);
    ok &= add(args, cap, shown, scap, "/TIMEOUT", 0, 0);
    ok &= add(args, cap, shown, scap, t, 0, 0);
    if (p->dhcp == SP_DHCP_STATIC) {
        char dns[3][20];
        int  k, nd = sp_dns_split(p->dns, dns);
        ok &= add(args, cap, shown, scap, "/IP", 0, 0);
        ok &= add(args, cap, shown, scap, p->ip, 0, 0);
        ok &= add(args, cap, shown, scap, "/NETMASK", 0, 0);
        ok &= add(args, cap, shown, scap, p->mask, 0, 0);
        if (p->gw[0]) {
            ok &= add(args, cap, shown, scap, "/GATEWAY", 0, 0);
            ok &= add(args, cap, shown, scap, p->gw, 0, 0);
        }
        for (k = 0; k < nd; ++k) {
            ok &= add(args, cap, shown, scap, "/NAMESERVER", 0, 0);
            ok &= add(args, cap, shown, scap, dns[k], 0, 0);
        }
    } else {
        ok &= add(args, cap, shown, scap, "/DHCP", 0, 0);
        ok &= add(args, cap, shown, scap,
                  p->dhcp == SP_DHCP_DHCPSTRT ? "dhcpstrt" :
                  p->dhcp == SP_DHCP_DHCLIENT ? "dhclient" :
                  g_dhcp_names[c->dhcp], 0, 0);
    }
    if (!ok) {
        memset(args, 0, cap);
        return fail(err, ecap, "command line too long");
    }
    return 1;
}
