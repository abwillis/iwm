/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ssidauto.c - SSIDAUTO.EXE, background auto-connect for SSIDCONNECT.EXE.
 *
 * Runs without a window (start it with DETACH from STARTUP.CMD, after
 * TCP/IP is up).  While the link is down it scans with SSIDCONNECT /SCAN,
 * matches the networks found against the saved connections of SSIDCGUI
 * (OS2.INI, SSIDConnectGUI.Profiles) that have auto-connect on, and
 * connects to the one with the highest priority; on equal priority the
 * strongest signal wins.  A failed SSID is retried after 60 s, doubling up
 * to 10 minutes.  While the link is up nothing is done.
 *
 * Settings shared with SSIDCGUI (OS2.INI, SSIDConnectGUI):
 *   Program, Interface, Device, Timeout, DHCP  - as on the Settings page
 *   AutoConnect   "1"/"0"  master switch (default 1)
 *   AutoInterval  seconds between checks, 5..3600 (default 20)
 *
 * Control: named pipe \PIPE\SSIDAUTO, one command per call, one reply:
 *   STATUS | PAUSE | RESUME | SCAN | CONNECT <ssid> | DISCONNECT | QUIT
 * PAUSE stops auto-connect until RESUME (SSIDCGUI sends PAUSE on a manual
 * Disconnect or Radio off and RESUME on a manual Connect).
 *
 * Usage:
 *   ssidauto [/INTERVAL n] [/LOG file]     run (one instance)
 *   ssidauto /STATUS | /PAUSE | /RESUME | /SCAN | /STOP
 *   ssidauto /CONNECT ssid | /DISCONNECT
 *
 * Log: SSIDAUTO.LOG in the directory of SSIDAUTO.EXE (kept below 256 KB;
 * the previous one is SSIDAUTO.BAK).  Passwords are never logged.
 *
 * Build (Open Watcom):
 *   wcl386 -q -bt=os2 -bm -l=os2v2 -fe=build\ssidauto.exe
 *          tools\ssidauto.c tools\ssidprof.c
 */
#define INCL_DOS
#define INCL_DOSERRORS
#define INCL_WINSHELLDATA
#include <os2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <process.h>
#include "ssidprof.h"

#define AUTO_VERSION "1.0"

/* ---- state shared with the control thread (g_mtx) ---- */
static HMTX  g_mtx;
static HEV   g_wake;
static int   g_paused;
static int   g_quit;
static int   g_want_scan;
static int   g_want_disc;
static char  g_want_conn[33];
static char  g_state[200] = "Starting";
static char  g_cur_ssid[40];
static int   g_connected;

static unsigned long g_interval = 20;
static int           g_interval_fixed;      /* /INTERVAL given */
static char  g_exe_dir[CCHMAXPATH];
static char  g_log[CCHMAXPATH];
static SPCFG g_cfg;

/* ---- backoff per SSID ---- */
typedef struct FAIL { char ssid[33]; int n; time_t retry; } FAIL;
#define FAIL_MAX 32
static FAIL g_fail[FAIL_MAX];

/* ---- scan results ---- */
typedef struct NET {
    char ssid[40];
    char bssid[18];
    long rssi;
} NET;
#define NET_MAX 128
static NET g_nets[NET_MAX];
static int g_nnets;

/* ======================================================================
 * log
 * ====================================================================== */
static void alog(const char *fmt, ...)
{
    FILE      *f;
    va_list    ap;
    time_t     now = time(NULL);
    struct tm *tm = localtime(&now);
    FILESTATUS3 fs;

    if (!g_log[0])
        return;
    if (DosQueryPathInfo(g_log, FIL_STANDARD, &fs, sizeof(fs)) == 0 &&
        fs.cbFile > 256UL * 1024UL) {
        char bak[CCHMAXPATH];
        char *dot;
        strcpy(bak, g_log);
        dot = strrchr(bak, '.');
        if (dot && !strchr(dot, '\\'))
            strcpy(dot, ".BAK");
        else
            strcat(bak, ".BAK");
        DosDelete(bak);
        DosMove(g_log, bak);
    }
    f = fopen(g_log, "a");
    if (!f)
        return;
    fprintf(f, "%04d-%02d-%02d %02d:%02d:%02d ", tm->tm_year + 1900,
            tm->tm_mon + 1, tm->tm_mday, tm->tm_hour, tm->tm_min, tm->tm_sec);
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

static void set_state(const char *fmt, ...)
{
    char    buf[200];
    va_list ap;

    va_start(ap, fmt);
    vsprintf(buf, fmt, ap);
    va_end(ap);
    DosRequestMutexSem(g_mtx, SEM_INDEFINITE_WAIT);
    if (strcmp(buf, g_state) != 0) {
        strcpy(g_state, buf);
        DosReleaseMutexSem(g_mtx);
        alog("%s", buf);
        return;
    }
    DosReleaseMutexSem(g_mtx);
}

/* ======================================================================
 * running SSIDCONNECT.EXE (same method as SSIDCGUI: a private named pipe
 * polled while the child runs; EOF is not used because a DHCP client or
 * WPA_SUPPLICANT started by SSIDCONNECT may inherit the pipe)
 * ====================================================================== */
static int file_exists(const char *path)
{
    FILESTATUS3 fs;
    return DosQueryPathInfo((PSZ)path, FIL_STANDARD, &fs, sizeof(fs)) == 0 &&
           !(fs.attrFile & FILE_DIRECTORY);
}

static int resolve_program(char *out, ULONG cap)
{
    const char *p = g_cfg.prog;

    if (strchr(p, '\\') || strchr(p, '/') || strchr(p, ':')) {
        if (!file_exists(p))
            return 0;
        strncpy(out, p, cap - 1);
        out[cap - 1] = 0;
        return 1;
    }
    if (strlen(g_exe_dir) + 1 + strlen(p) < cap) {
        sprintf(out, "%s\\%s", g_exe_dir, p);
        if (file_exists(out))
            return 1;
    }
    return DosSearchPath(SEARCH_IGNORENETERRS | SEARCH_ENVIRONMENT |
                         SEARCH_CUR_DIRECTORY, "PATH", (PSZ)p, out, cap) == 0;
}

typedef struct OUTBUF { char *p; ULONG len, cap; } OUTBUF;

static void out_add(OUTBUF *o, const char *b, ULONG n)
{
    if (o->len + n + 1 > o->cap) {
        ULONG cap = (o->len + n + 1) * 2;
        char *q = (char *)realloc(o->p, cap);
        if (!q)
            return;
        o->p = q;
        o->cap = cap;
    }
    memcpy(o->p + o->len, b, n);
    o->len += n;
    o->p[o->len] = 0;
}

static ULONG drain(HPIPE hp, OUTBUF *o)
{
    char  buf[1024];
    ULONG got, total = 0;
    for (;;) {
        got = 0;
        if (DosRead(hp, buf, sizeof(buf), &got) != 0 || got == 0)
            break;
        out_add(o, buf, got);
        total += got;
    }
    return total;
}

static void noinherit(HFILE h)
{
    ULONG st = 0;
    if (DosQueryFHState(h, &st) == 0)
        DosSetFHState(h, (st & (OPEN_FLAGS_WRITE_THROUGH |
                                OPEN_FLAGS_FAIL_ON_ERROR)) |
                         OPEN_FLAGS_NOINHERIT);
}

/* run SSIDCONNECT with args; output in *o (caller frees o->p); returns
 * the exit code, or -1 when it could not be run */
static long run(const char *args, const char *shown, OUTBUF *o)
{
    static ULONG seq;
    char        exe[CCHMAXPATH], pipename[80], objbuf[CCHMAXPATH];
    char       *argbuf;
    HPIPE       hp;
    HFILE       hc, save1 = (HFILE)-1, save2 = (HFILE)-1, h1 = 1, h2 = 2;
    int         have1, have2;
    ULONG       action, n;
    RESULTCODES res;
    PID         pid, endpid;
    APIRET      rc;
    long        result = -1;
    PTIB        ptib;
    PPIB        ppib;

    memset(o, 0, sizeof(*o));
    if (!resolve_program(exe, sizeof(exe))) {
        alog("cannot find %s", g_cfg.prog);
        return -1;
    }
    alog("> %s %s", exe, shown);
    n = strlen(exe);
    argbuf = (char *)malloc(n + strlen(args) + 3);
    if (!argbuf)
        return -1;
    memcpy(argbuf, exe, n + 1);
    strcpy(argbuf + n + 1, args);
    argbuf[n + 1 + strlen(args) + 1] = 0;

    DosGetInfoBlocks(&ptib, &ppib);
    sprintf(pipename, "\\PIPE\\SSIDAUTO\\%lu\\%lu", ppib->pib_ulpid, ++seq);
    rc = DosCreateNPipe(pipename, &hp, NP_ACCESS_INBOUND | NP_NOINHERIT,
                        NP_NOWAIT | NP_TYPE_BYTE | NP_READMODE_BYTE | 1,
                        16384, 16384, 0);
    if (rc) {
        alog("DosCreateNPipe rc=%lu", rc);
        free(argbuf);
        return -1;
    }
    DosConnectNPipe(hp);
    rc = DosOpen(pipename, &hc, &action, 0, FILE_NORMAL,
                 OPEN_ACTION_OPEN_IF_EXISTS | OPEN_ACTION_FAIL_IF_NEW,
                 OPEN_ACCESS_WRITEONLY | OPEN_SHARE_DENYNONE, NULL);
    if (rc) {
        alog("DosOpen pipe rc=%lu", rc);
        DosClose(hp);
        free(argbuf);
        return -1;
    }
    have1 = DosDupHandle(1, &save1) == 0;
    have2 = DosDupHandle(2, &save2) == 0;
    if (have1) noinherit(save1);
    if (have2) noinherit(save2);
    DosDupHandle(hc, &h1);
    DosDupHandle(hc, &h2);
    objbuf[0] = 0;
    rc = DosExecPgm(objbuf, sizeof(objbuf), EXEC_ASYNCRESULT, argbuf, NULL,
                    &res, exe);
    h1 = 1; h2 = 2;
    if (have1) { DosDupHandle(save1, &h1); DosClose(save1); } else DosClose(1);
    if (have2) { DosDupHandle(save2, &h2); DosClose(save2); } else DosClose(2);
    DosClose(hc);
    memset(argbuf, 0, n + strlen(args) + 3);
    free(argbuf);
    if (rc) {
        alog("DosExecPgm rc=%lu", rc);
        DosClose(hp);
        return -1;
    }
    pid = (PID)res.codeTerminate;
    for (;;) {
        RESULTCODES done;
        if (drain(hp, o))
            continue;
        rc = DosWaitChild(DCWA_PROCESS, DCWW_NOWAIT, &done, &endpid, pid);
        if (rc == 0) {
            DosSleep(50);
            drain(hp, o);
            result = done.codeTerminate == TC_EXIT ? (long)done.codeResult : -1;
            break;
        }
        if (rc != ERROR_CHILD_NOT_COMPLETE)
            break;
        if (g_quit) {
            DosKillProcess(DKP_PROCESS, pid);
        }
        DosSleep(60);
    }
    DosDisConnectNPipe(hp);
    DosClose(hp);
    alog("  exit code %ld", result);
    return result;
}

/* ======================================================================
 * parsing (same output formats as SSIDCGUI parses)
 * ====================================================================== */
static char *next_line(char **cur)
{
    char *s = *cur, *e;
    size_t n;
    if (!s || !*s)
        return NULL;
    e = strchr(s, '\n');
    if (e) { *e = 0; *cur = e + 1; } else *cur = s + strlen(s);
    n = strlen(s);
    while (n && s[n - 1] == '\r')
        s[--n] = 0;
    return s;
}

static void trim(char *s)
{
    char  *p = s;
    size_t n;
    while (*p == ' ' || *p == '\t')
        ++p;
    if (p != s)
        memmove(s, p, strlen(p) + 1);
    n = strlen(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t'))
        s[--n] = 0;
}

/* "Link: connected" and "SSID: name" from /STATUS */
static void parse_status(char *out, int *connected, char *ssid, unsigned cap)
{
    char *cur = out, *line, *colon;
    *connected = 0;
    ssid[0] = 0;
    while (out && (line = next_line(&cur)) != NULL) {
        colon = strchr(line, ':');
        if (!colon || colon == line || colon - line > 14)
            continue;
        *colon = 0;
        trim(line);
        trim(colon + 1);
        if (stricmp(line, "Link") == 0)
            *connected = stricmp(colon + 1, "connected") == 0;
        else if (stricmp(line, "SSID") == 0) {
            strncpy(ssid, colon + 1, cap - 1);
            ssid[cap - 1] = 0;
        }
    }
}

/* "SSID... BSSID CH RSSI FREQ SECURITY", parsed from the right */
static int parse_net(const char *line, NET *n)
{
    char  buf[256], *tok[5], *p;
    int   i;
    strncpy(buf, line, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    for (i = 0; i < 5; ++i) {
        size_t len = strlen(buf);
        while (len && buf[len - 1] == ' ')
            buf[--len] = 0;
        p = strrchr(buf, ' ');
        if (!p)
            return 0;
        tok[i] = p + 1;
        *p = 0;
    }
    if (strlen(tok[4]) != 17 || tok[4][2] != ':')
        return 0;
    trim(buf);
    memset(n, 0, sizeof(*n));
    strncpy(n->ssid, buf, sizeof(n->ssid) - 1);
    strcpy(n->bssid, tok[4]);
    n->rssi = strtol(tok[2], NULL, 10);
    return 1;
}

static void parse_scan(char *out)
{
    char *cur = out, *line;
    int   in_table = 0;
    g_nnets = 0;
    while (out && (line = next_line(&cur)) != NULL) {
        if (!in_table) {
            if (strncmp(line, "SSID ", 5) == 0 && strstr(line, "BSSID"))
                in_table = 1;
            continue;
        }
        if (strncmp(line, "SSIDCONNECT:", 12) == 0 || !line[0])
            continue;
        if (g_nnets < NET_MAX && parse_net(line, &g_nets[g_nnets]))
            ++g_nnets;
    }
}

/* ======================================================================
 * actions
 * ====================================================================== */
static FAIL *fail_slot(const char *ssid, int create)
{
    int i, free_i = -1;
    for (i = 0; i < FAIL_MAX; ++i) {
        if (g_fail[i].ssid[0] && strcmp(g_fail[i].ssid, ssid) == 0)
            return &g_fail[i];
        if (!g_fail[i].ssid[0] && free_i < 0)
            free_i = i;
    }
    if (!create)
        return NULL;
    if (free_i < 0)
        free_i = 0;
    memset(&g_fail[free_i], 0, sizeof(FAIL));
    strncpy(g_fail[free_i].ssid, ssid, sizeof(g_fail[0].ssid) - 1);
    return &g_fail[free_i];
}

static void fail_clear(const char *ssid)
{
    FAIL *f = fail_slot(ssid, 0);
    if (f)
        memset(f, 0, sizeof(*f));
}

static void fail_note(const char *ssid)
{
    FAIL         *f = fail_slot(ssid, 1);
    unsigned long d;
    ++f->n;
    d = 60UL << (f->n > 4 ? 4 : f->n - 1);
    if (d > 600UL)
        d = 600UL;
    f->retry = time(NULL) + (time_t)d;
    alog("%s: retry in %lu s", ssid, d);
}

static int fail_waiting(const char *ssid)
{
    FAIL *f = fail_slot(ssid, 0);
    return f && f->n && time(NULL) < f->retry;
}

static long do_status(void)
{
    char   args[128];
    OUTBUF o;
    long   rc;
    int    conn;
    char   ssid[40];

    args[0] = 0;
    if (stricmp(g_cfg.dev, "\\DEV\\WRND32$") != 0)
        sprintf(args, "/DEV \"%s\" ", g_cfg.dev);
    sprintf(args + strlen(args), "/STATUS /INT %s", g_cfg.iface);
    rc = run(args, args, &o);
    parse_status(rc == 0 ? o.p : NULL, &conn, ssid, sizeof(ssid));
    free(o.p);
    DosRequestMutexSem(g_mtx, SEM_INDEFINITE_WAIT);
    g_connected = rc == 0 && conn;
    strcpy(g_cur_ssid, g_connected ? ssid : "");
    DosReleaseMutexSem(g_mtx);
    return rc;
}

static long do_scan(void)
{
    char   args[128];
    OUTBUF o;
    long   rc;

    args[0] = 0;
    if (stricmp(g_cfg.dev, "\\DEV\\WRND32$") != 0)
        sprintf(args, "/DEV \"%s\" ", g_cfg.dev);
    strcat(args, "/SCAN");
    rc = run(args, args, &o);
    g_nnets = 0;
    if (rc == 0)
        parse_scan(o.p);
    free(o.p);
    return rc;
}

static long do_connect(const SSIDPROF *p)
{
    char   args[1024], shown[1024], err[120];
    OUTBUF o;
    long   rc;

    if (!sp_connect_args(p, &g_cfg, args, sizeof(args), shown,
                         sizeof(shown), err, sizeof(err))) {
        alog("%s: saved connection not usable: %s", p->ssid, err);
        return -2;
    }
    set_state("Connecting to %s", p->ssid);
    rc = run(args, shown, &o);
    memset(args, 0, sizeof(args));
    /* keep SSIDCONNECT's report (association, DHCP start) in the log */
    if (o.p) {
        char *cur = o.p, *line;
        while ((line = next_line(&cur)) != NULL)
            if (line[0])
                alog("  | %s", line);
    }
    free(o.p);
    return rc;
}

static void do_disconnect(void)
{
    char   args[160];
    OUTBUF o;
    char   ssid[40];

    DosRequestMutexSem(g_mtx, SEM_INDEFINITE_WAIT);
    strcpy(ssid, g_cur_ssid);
    DosReleaseMutexSem(g_mtx);
    if (!ssid[0] || sp_bad_text(ssid)) {
        alog("disconnect: no connected SSID known");
        return;
    }
    args[0] = 0;
    if (stricmp(g_cfg.dev, "\\DEV\\WRND32$") != 0)
        sprintf(args, "/DEV \"%s\" ", g_cfg.dev);
    sprintf(args + strlen(args), "/SSID \"%s\" /DISC", ssid);
    run(args, args, &o);
    free(o.p);
}

static int auto_enabled(void)
{
    char v[8];
    v[0] = 0;
    PrfQueryProfileString(HINI_USERPROFILE, SP_INI_APP, "AutoConnect", "1",
                          v, sizeof(v));
    return v[0] != '0';
}

/* best saved connection among g_nets: highest priority, then strongest */
static int pick(SSIDPROF *best)
{
    char    *keys = sp_list(), *k;
    SSIDPROF p;
    long     best_rssi = -1000;
    int      found = 0, i;

    sp_wipe(best);
    if (!keys)
        return 0;
    for (k = keys; *k; k += strlen(k) + 1) {
        long rssi = -1000;
        if (!sp_read(k, &p) || !p.autoconn || fail_waiting(p.ssid))
            continue;
        for (i = 0; i < g_nnets; ++i) {
            if (strcmp(g_nets[i].ssid, p.ssid) != 0)
                continue;
            if (p.lock && stricmp(g_nets[i].bssid, p.bssid) != 0)
                continue;
            if (g_nets[i].rssi > rssi)
                rssi = g_nets[i].rssi;
        }
        if (rssi == -1000)
            continue;
        if (!found || p.priority > best->priority ||
            (p.priority == best->priority && rssi > best_rssi)) {
            *best = p;
            best_rssi = rssi;
            found = 1;
        }
    }
    sp_wipe(&p);
    free(keys);
    return found;
}

static void connect_named(const char *ssid)
{
    SSIDPROF p;
    long     rc;
    if (!sp_read(ssid, &p)) {
        alog("CONNECT %s: no saved connection", ssid);
        return;
    }
    rc = do_connect(&p);
    if (rc == 0)
        fail_clear(p.ssid);
    sp_wipe(&p);
}

static void step(void)
{
    char     conn[33], cur[40];
    int      scan, disc, paused, connected;
    SSIDPROF best;
    long     rc;

    sp_cfg_load(&g_cfg);
    DosRequestMutexSem(g_mtx, SEM_INDEFINITE_WAIT);
    strcpy(conn, g_want_conn);
    g_want_conn[0] = 0;
    scan = g_want_scan;
    g_want_scan = 0;
    disc = g_want_disc;
    g_want_disc = 0;
    DosReleaseMutexSem(g_mtx);

    if (disc) {
        do_status();
        do_disconnect();
    }
    if (conn[0])
        connect_named(conn);

    rc = do_status();
    DosRequestMutexSem(g_mtx, SEM_INDEFINITE_WAIT);
    connected = g_connected;
    strcpy(cur, g_cur_ssid);
    paused = g_paused;
    DosReleaseMutexSem(g_mtx);
    if (rc != 0) {
        set_state("SSIDCONNECT /STATUS failed (exit code %ld)", rc);
        return;
    }
    if (connected) {
        fail_clear(cur);
        set_state("Connected to %s", cur);
        return;
    }
    if (paused) {
        set_state("Paused (not connected)");
        return;
    }
    if (!auto_enabled() && !scan) {
        set_state("Auto-connect is off (not connected)");
        return;
    }
    if (do_scan() != 0) {
        set_state("Scan failed");
        return;
    }
    if (!pick(&best)) {
        set_state("Searching: no saved network in range (%d found)",
                  g_nnets);
        return;
    }
    rc = do_connect(&best);
    if (rc == 0) {
        fail_clear(best.ssid);
        do_status();
        DosRequestMutexSem(g_mtx, SEM_INDEFINITE_WAIT);
        strcpy(cur, g_cur_ssid);
        DosReleaseMutexSem(g_mtx);
        set_state("Connected to %s", cur[0] ? cur : best.ssid);
    } else {
        fail_note(best.ssid);           /* also for an unusable record */
        set_state("Connect to %s failed (exit code %ld)", best.ssid, rc);
    }
    sp_wipe(&best);
}

/* ======================================================================
 * control pipe
 * ====================================================================== */
static void reply_status(char *out, unsigned cap)
{
    DosRequestMutexSem(g_mtx, SEM_INDEFINITE_WAIT);
    _snprintf(out, cap, "State: %s\r\nPaused: %s\r\nConnected: %s\r\n"
              "SSID: %s\r\nAutoConnect: %s\r\n", g_state,
              g_paused ? "yes" : "no", g_connected ? "yes" : "no",
              g_cur_ssid, auto_enabled() ? "on" : "off");
    out[cap - 1] = 0;
    DosReleaseMutexSem(g_mtx);
}

static void control(void *arg)
{
    HPIPE hp = (HPIPE)arg;
    char  cmd[80], out[512];
    ULONG got, put;

    for (;;) {
        if (DosConnectNPipe(hp) != 0) {
            DosSleep(500);
            continue;
        }
        got = 0;
        memset(cmd, 0, sizeof(cmd));
        if (DosRead(hp, cmd, sizeof(cmd) - 1, &got) == 0 && got) {
            char *e;
            cmd[got] = 0;
            if ((e = strpbrk(cmd, "\r\n")) != NULL)
                *e = 0;
            trim(cmd);
            strcpy(out, "OK\r\n");
            DosRequestMutexSem(g_mtx, SEM_INDEFINITE_WAIT);
            if (stricmp(cmd, "STATUS") == 0) {
                DosReleaseMutexSem(g_mtx);
                reply_status(out, sizeof(out));
                DosRequestMutexSem(g_mtx, SEM_INDEFINITE_WAIT);
            } else if (stricmp(cmd, "PAUSE") == 0) {
                g_paused = 1;
            } else if (stricmp(cmd, "RESUME") == 0) {
                g_paused = 0;
            } else if (stricmp(cmd, "SCAN") == 0) {
                g_want_scan = 1;
            } else if (stricmp(cmd, "DISCONNECT") == 0) {
                g_want_disc = 1;
                g_paused = 1;
            } else if (strnicmp(cmd, "CONNECT ", 8) == 0 && cmd[8]) {
                strncpy(g_want_conn, cmd + 8, sizeof(g_want_conn) - 1);
                g_want_conn[sizeof(g_want_conn) - 1] = 0;
                g_paused = 0;
            } else if (stricmp(cmd, "QUIT") == 0) {
                g_quit = 1;
            } else {
                strcpy(out, "ERROR unknown command\r\n");
            }
            DosReleaseMutexSem(g_mtx);
            if (strncmp(out, "ERROR", 5) != 0 && stricmp(cmd, "STATUS") != 0)
                alog("control: %s", cmd);
            DosWrite(hp, out, strlen(out), &put);
            DosResetBuffer(hp);
            /* STATUS is polled (XCenter widget); only commands wake the
             * main loop, otherwise every poll would run SSIDCONNECT */
            if (stricmp(cmd, "STATUS") != 0)
                DosPostEventSem(g_wake);
        }
        DosDisConnectNPipe(hp);
    }
}

/* client side: send one command to a running SSIDAUTO */
static int client(const char *cmd)
{
    char   out[600];
    ULONG  got = 0;
    APIRET rc;

    rc = DosCallNPipe(SP_PIPE, (PVOID)cmd, strlen(cmd), out,
                      sizeof(out) - 1, &got, 3000);
    if (rc) {
        fprintf(stderr, "SSIDAUTO: not running (rc=%lu)\n", rc);
        return 1;
    }
    out[got] = 0;
    fputs(out, stdout);
    return strncmp(out, "ERROR", 5) == 0;
}

/* AutoInterval from OS2.INI unless /INTERVAL was given; 5..3600 s */
static void load_interval(void)
{
    char v[16];
    if (!g_interval_fixed) {
        v[0] = 0;
        PrfQueryProfileString(HINI_USERPROFILE, SP_INI_APP, "AutoInterval",
                              "", v, sizeof(v));
        g_interval = v[0] ? strtoul(v, NULL, 10) : 20;
    }
    if (g_interval < 5 || g_interval > 3600)
        g_interval = 20;
}

/* ====================================================================== */
static void usage(void)
{
    printf("SSIDAUTO %s - auto-connect for SSIDCONNECT saved connections\n"
           "usage: ssidauto [/INTERVAL seconds] [/LOG file]\n"
           "       ssidauto /STATUS | /PAUSE | /RESUME | /SCAN | /STOP\n"
           "       ssidauto /CONNECT ssid | /DISCONNECT\n", AUTO_VERSION);
}

int main(int argc, char **argv)
{
    HPIPE  hp;
    APIRET rc;
    int    i;
    PTIB   ptib;
    PPIB   ppib;
    char  *slash;

    for (i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if (a[0] != '/' && a[0] != '-') { usage(); return 1; }
        ++a;
        if (!stricmp(a, "STATUS"))  return client("STATUS");
        if (!stricmp(a, "PAUSE"))   return client("PAUSE");
        if (!stricmp(a, "RESUME"))  return client("RESUME");
        if (!stricmp(a, "SCAN"))    return client("SCAN");
        if (!stricmp(a, "STOP"))    return client("QUIT");
        if (!stricmp(a, "DISCONNECT")) return client("DISCONNECT");
        if (!stricmp(a, "CONNECT") && i + 1 < argc) {
            char c[60];
            _snprintf(c, sizeof(c), "CONNECT %s", argv[i + 1]);
            c[sizeof(c) - 1] = 0;
            return client(c);
        }
        if (!stricmp(a, "INTERVAL") && i + 1 < argc) {
            g_interval = strtoul(argv[++i], NULL, 10);
            g_interval_fixed = 1;
            continue;
        }
        if (!stricmp(a, "LOG") && i + 1 < argc) {
            strncpy(g_log, argv[++i], sizeof(g_log) - 1);
            continue;
        }
        if (!stricmp(a, "V") || !stricmp(a, "?")) { usage(); return 0; }
        usage();
        return 1;
    }

    DosGetInfoBlocks(&ptib, &ppib);
    if (DosQueryModuleName(ppib->pib_hmte, sizeof(g_exe_dir), g_exe_dir) == 0 &&
        (slash = strrchr(g_exe_dir, '\\')) != NULL)
        *slash = 0;
    else
        strcpy(g_exe_dir, ".");
    if (!g_log[0])
        sprintf(g_log, "%s\\SSIDAUTO.LOG", g_exe_dir);

    load_interval();

    rc = DosCreateNPipe(SP_PIPE, &hp, NP_ACCESS_DUPLEX | NP_NOINHERIT,
                        NP_WAIT | NP_TYPE_MESSAGE | NP_READMODE_MESSAGE | 1,
                        1024, 1024, 0);
    if (rc) {
        fprintf(stderr, "SSIDAUTO: already running or pipe unavailable "
                "(rc=%lu)\n", rc);
        return 2;
    }
    DosCreateMutexSem(NULL, &g_mtx, 0, FALSE);
    DosCreateEventSem(NULL, &g_wake, 0, FALSE);
    alog("SSIDAUTO %s started, interval %lu s", AUTO_VERSION, g_interval);
    if (_beginthread(control, NULL, 32768, (void *)hp) == -1) {
        alog("cannot start the control thread");
        return 3;
    }

    while (!g_quit) {
        ULONG posts;
        step();
        load_interval();
        if (g_quit)
            break;
        DosWaitEventSem(g_wake, g_interval * 1000UL);
        DosResetEventSem(g_wake, &posts);
    }
    alog("SSIDAUTO stopped");
    return 0;
}
