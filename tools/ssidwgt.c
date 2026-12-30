/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ssidwgt.c - SSIDWGT.DLL, XCenter widget for SSIDAUTO.EXE.
 *
 * A thin front end: it shows the state that SSIDAUTO reports on
 * \PIPE\SSIDAUTO and sends it commands.  It never runs SSIDCONNECT.EXE
 * itself, so nothing slow happens on the WPS thread.  All pipe calls are
 * made by one worker thread per widget; the window only reads a copy of
 * the last reply.
 *
 *   display      coloured dot and "Wi-Fi: SSID" / searching / paused /
 *                connecting / not connected / SSIDAUTO not running
 *   tooltip      SSIDAUTO state line, auto-connect, paused
 *   double-click starts SSIDCGUI.EXE
 *   context menu SSIDConnect GUI, Pause/Resume auto-connect,
 *                Auto-connect enabled (OS2.INI SSIDConnectGUI AutoConnect),
 *                Search and connect now, Connect to (saved connections),
 *                Disconnect, Start SSIDAUTO, Stop SSIDAUTO
 *
 * SSIDCGUI.EXE and SSIDAUTO.EXE are looked for in the directory of the
 * SSIDCONNECT program set on the SSIDCGUI Settings page, then on PATH.
 *
 * Install: copy SSIDWGT.DLL to PLUGINS\XCENTER below the XWorkplace
 * directory (OS2.INI XWorkplace -> XFolderPath), restart the WPS, then
 * add "SSIDConnect status" to an XCenter.  Needs XCenter V0.9.13 or later.
 *
 * Build (Open Watcom): see makefile.wat, target "xcwidget".  Compiled with
 * -bd -bm -s: the window procedure runs on the WPS thread, which the
 * Watcom runtime did not create, so stack checking is off.
 */
#define INCL_DOS
#define INCL_DOSERRORS
#define INCL_WIN
#define INCL_WINSHELLDATA
#define INCL_WINPROGRAMLIST
#define INCL_GPI
#include <os2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <process.h>
#include "xcwidget.h"
#include "ssidprof.h"

#define WGT_PMCLASS   "SSIDConnectWidget"
#define WGT_CLASS     "SSIDConnectWidget"
#define WGT_TITLE     "SSIDConnect status"
#define WGT_CAPTION   "SSIDConnect widget"

#define POLL_MS       5000UL          /* normal STATUS interval          */
#define FAST_MS       1000UL          /* after a command, FAST_N times   */
#define FAST_N        8
#define PIPE_MS       1000UL          /* DosCallNPipe timeout            */

/* WM_USER .. WM_USER + 10 are XCM_* messages of the parent */
#define WM_SW_UPDATE  (WM_USER + 100)

/* menu items: XCenter reserves 0x7F00 and up */
#define ID_M_GUI      0x7C00
#define ID_M_SEP1     0x7C01
#define ID_M_PAUSE    0x7C02
#define ID_M_AUTO     0x7C03
#define ID_M_SCAN     0x7C04
#define ID_M_CONNECT  0x7C05
#define ID_M_DISC     0x7C06
#define ID_M_SEP2     0x7C07
#define ID_M_START    0x7C08
#define ID_M_STOP     0x7C09
#define ID_M_SEP3     0x7C0A
#define ID_M_NONE     0x7C0B
#define ID_M_CONN0    0x7C20
#define CONN_MAX      32

#define CLR_OK        0x0000B000L
#define CLR_BUSY      0x00E0A000L
#define CLR_IDLE      0x00808080L
#define CLR_DOWN      0x00C00000L

typedef struct SW {
    PXCENTERWIDGET w;
    HWND    hwnd;
    HMTX    mtx;
    HEV     wake;
    TID     tid;
    int     thread_ok;
    /* shared with the worker (mtx) */
    int     quit;
    int     fast;
    char    req[48];
    int     have;                   /* any STATUS attempt finished   */
    int     running;                /* SSIDAUTO answered             */
    int     paused, connected, autoconn;
    char    state[200];
    char    ssid[40];
    /* window thread only */
    int     menu_done;
    HWND    hconn;
    char    conn[CONN_MAX][33];
    int     nconn;
    char    text[64];
    LONG    dotclr;
    char    tip[400];
    int     tip_shown;
    LONG    cx_want, cy_font, dot;
} SW;

static const XCENTERWIDGETCLASS g_class = {
    WGT_PMCLASS, 0, WGT_CLASS, WGT_TITLE,
    WGTF_UNIQUEGLOBAL | WGTF_TOOLTIP | WGTF_TRAYABLE,
    NULL
};

/* ======================================================================
 * worker thread: all pipe traffic
 * ====================================================================== */
static void kv_value(const char *out, const char *key, char *val,
                     unsigned cap)
{
    size_t      kl = strlen(key);
    const char *p = out, *e;
    size_t      n;

    val[0] = 0;
    while (p && *p) {
        if (strnicmp(p, key, kl) == 0 && p[kl] == ':') {
            p += kl + 1;
            while (*p == ' ')
                ++p;
            e = strpbrk(p, "\r\n");
            n = e ? (size_t)(e - p) : strlen(p);
            if (n >= cap)
                n = cap - 1;
            memcpy(val, p, n);
            val[n] = 0;
            return;
        }
        p = strchr(p, '\n');
        if (p)
            ++p;
    }
}

static void worker(void *arg)
{
    SW    *s = (SW *)arg;
    char   cmd[48], out[600], v[200], st[200], ss[40];
    ULONG  got, posts, wait;
    APIRET rc;
    int    paused = 0, conn = 0, autoc = 1;

    for (;;) {
        DosRequestMutexSem(s->mtx, SEM_INDEFINITE_WAIT);
        if (s->quit) {
            DosReleaseMutexSem(s->mtx);
            break;
        }
        strcpy(cmd, s->req);
        s->req[0] = 0;
        DosReleaseMutexSem(s->mtx);

        if (cmd[0]) {
            got = 0;
            DosCallNPipe((PSZ)SP_PIPE, cmd, strlen(cmd), out,
                         sizeof(out) - 1, &got, PIPE_MS);
        }

        got = 0;
        rc = DosCallNPipe((PSZ)SP_PIPE, (PVOID)"STATUS", 6, out,
                          sizeof(out) - 1, &got, PIPE_MS);
        out[rc == NO_ERROR ? got : 0] = 0;

        if (rc == NO_ERROR) {
            kv_value(out, "State", st, sizeof(st));
            kv_value(out, "SSID", ss, sizeof(ss));
            kv_value(out, "Paused", v, sizeof(v));
            paused = stricmp(v, "yes") == 0;
            kv_value(out, "Connected", v, sizeof(v));
            conn = stricmp(v, "yes") == 0;
            kv_value(out, "AutoConnect", v, sizeof(v));
            autoc = stricmp(v, "off") != 0;
        }

        DosRequestMutexSem(s->mtx, SEM_INDEFINITE_WAIT);
        if (rc == NO_ERROR) {
            s->running   = 1;
            s->paused    = paused;
            s->connected = conn;
            s->autoconn  = autoc;
            strcpy(s->state, st);
            strcpy(s->ssid, ss);
        } else if (rc != ERROR_PIPE_BUSY && rc != ERROR_SEM_TIMEOUT &&
                   rc != ERROR_INTERRUPT) {
            /* no pipe: SSIDAUTO is not running.  A busy pipe (SSIDCGUI
             * or ssidauto /xxx talking to it) keeps the last state. */
            s->running = 0;
        }
        s->have = 1;
        wait = POLL_MS;
        if (s->fast > 0) {
            --s->fast;
            wait = FAST_MS;
        }
        DosReleaseMutexSem(s->mtx);

        WinPostMsg(s->hwnd, WM_SW_UPDATE, 0, 0);
        DosWaitEventSem(s->wake, wait);
        DosResetEventSem(s->wake, &posts);
    }
}

/* queue one command (or "" for an immediate STATUS) */
static void request(SW *s, const char *cmd)
{
    DosRequestMutexSem(s->mtx, SEM_INDEFINITE_WAIT);
    strncpy(s->req, cmd, sizeof(s->req) - 1);
    s->req[sizeof(s->req) - 1] = 0;
    s->fast = FAST_N;
    DosReleaseMutexSem(s->mtx);
    DosPostEventSem(s->wake);
}

/* ======================================================================
 * helpers
 * ====================================================================== */
static void say(SW *s, const char *text)
{
    WinMessageBox(HWND_DESKTOP, s->hwnd, (PSZ)text, (PSZ)WGT_CAPTION, 0,
                  MB_OK | MB_WARNING | MB_MOVEABLE);
}

static int file_exists(const char *path)
{
    FILESTATUS3 fs;

    return DosQueryPathInfo((PSZ)path, FIL_STANDARD, &fs, sizeof(fs)) == 0 &&
           !(fs.attrFile & FILE_DIRECTORY);
}

/* name in the directory of the SSIDCONNECT program setting, else PATH */
static int find_prog(const char *name, char *out, ULONG cap)
{
    SPCFG  c;
    char  *slash;
    size_t dl;

    sp_cfg_load(&c);
    slash = strrchr(c.prog, '\\');
    if (slash) {
        dl = (size_t)(slash - c.prog) + 1;
        if (dl + strlen(name) < cap) {
            memcpy(out, c.prog, dl);
            strcpy(out + dl, name);
            if (file_exists(out))
                return 1;
        }
    }
    return DosSearchPath(SEARCH_IGNORENETERRS | SEARCH_ENVIRONMENT,
                         (PSZ)"PATH", (PSZ)name, (PBYTE)out,
                         cap) == NO_ERROR;
}

static void start_gui(SW *s)
{
    PROGDETAILS pd;
    char        exe[CCHMAXPATH], dir[CCHMAXPATH], *p;

    if (!find_prog("SSIDCGUI.EXE", exe, sizeof(exe))) {
        say(s, "SSIDCGUI.EXE was not found in the SSIDCONNECT directory "
               "or on the PATH.");
        return;
    }
    strcpy(dir, exe);
    p = strrchr(dir, '\\');
    if (p) {
        if (p == dir + 2 && dir[1] == ':')
            p[1] = 0;                   /* keep "X:\" */
        else
            *p = 0;
    }
    memset(&pd, 0, sizeof(pd));
    pd.Length          = sizeof(pd);
    pd.progt.progc     = PROG_PM;
    pd.progt.fbVisible = SHE_VISIBLE;
    pd.pszExecutable   = exe;
    pd.pszStartupDir   = dir;
    if (!WinStartApp(NULLHANDLE, &pd, NULL, NULL, 0))
        say(s, "SSIDCGUI.EXE could not be started.");
}

/* detached, as "DETACH SSIDAUTO.EXE" from STARTUP.CMD would */
static void start_auto(SW *s)
{
    char        exe[CCHMAXPATH], args[CCHMAXPATH + 2], obj[CCHMAXPATH];
    char        buf[CCHMAXPATH + 80];
    RESULTCODES res;
    APIRET      rc;
    size_t      n;

    if (!find_prog("SSIDAUTO.EXE", exe, sizeof(exe))) {
        say(s, "SSIDAUTO.EXE was not found in the SSIDCONNECT directory "
               "or on the PATH.");
        return;
    }
    n = strlen(exe);
    memcpy(args, exe, n + 1);
    args[n + 1] = 0;                    /* no arguments */
    obj[0] = 0;
    rc = DosExecPgm(obj, sizeof(obj), EXEC_BACKGROUND, args, NULL, &res, exe);
    if (rc != NO_ERROR) {
        sprintf(buf, "%s could not be started (rc=%lu %s).", exe, rc, obj);
        say(s, buf);
        return;
    }
    request(s, "");
}

static int auto_setting(void)
{
    char v[8];

    v[0] = 0;
    PrfQueryProfileString(HINI_USERPROFILE, (PSZ)SP_INI_APP,
                          (PSZ)"AutoConnect", (PSZ)"1", v, sizeof(v));
    return v[0] != '0';
}

/* ======================================================================
 * display
 * ====================================================================== */
static LONG pp_color(HWND h, ULONG id, LONG def)
{
    ULONG got, val = 0;

    if (WinQueryPresParam(h, id, 0, &got, sizeof(val), &val,
                          QPF_NOINHERIT) == sizeof(val))
        return (LONG)val;
    return def;
}

static LONG border(SW *s)
{
    return (s->w->pGlobals->flDisplayStyle & XCS_SUNKBORDERS) ? 1 : 0;
}

/* sizes from the current font; returns the wanted width */
static void measure(SW *s)
{
    HPS         hps = WinGetPS(s->hwnd);
    FONTMETRICS fm;
    POINTL      box[TXTBOX_COUNT];
    LONG        cx, cmin, cmax;
    static char probe[] = "Wi-Fi: not connected";

    GpiQueryFontMetrics(hps, sizeof(fm), &fm);
    GpiQueryTextBox(hps, (LONG)strlen(s->text), s->text, TXTBOX_COUNT, box);
    cx = box[TXTBOX_CONCAT].x;
    GpiQueryTextBox(hps, (LONG)strlen(probe), probe, TXTBOX_COUNT, box);
    cmin = box[TXTBOX_CONCAT].x;
    WinReleasePS(hps);

    cmax = fm.lAveCharWidth * 30;
    if (cx < cmin)
        cx = cmin;
    if (cx > cmax)
        cx = cmax;
    s->cy_font = fm.lMaxBaselineExt;
    s->dot = fm.lMaxAscender * 2 / 3;
    if (s->dot < 6)
        s->dot = 6;
    s->cx_want = 2 * border(s) + 4 + s->dot + 4 + cx + 4;
}

static void paint(SW *s)
{
    RECTL            upd, r, rt;
    HPS              hps = WinBeginPaint(s->hwnd, NULLHANDLE, &upd);
    PCXCENTERGLOBALS g = s->w->pGlobals;
    LONG             bg, fg;
    POINTL           p;
    ARCPARAMS        ap;

    GpiCreateLogColorTable(hps, 0, LCOLF_RGB, 0, 0, NULL);
    WinQueryWindowRect(s->hwnd, &r);
    bg = pp_color(s->hwnd, PP_BACKGROUNDCOLOR, g->lcolClientBackground);
    fg = pp_color(s->hwnd, PP_FOREGROUNDCOLOR,
                  WinQuerySysColor(HWND_DESKTOP, SYSCLR_WINDOWTEXT, 0));
    WinFillRect(hps, &r, bg);

    if (border(s)) {
        GpiSetColor(hps, g->lcol3DDark);
        p.x = r.xLeft;      p.y = r.yBottom;  GpiMove(hps, &p);
        p.y = r.yTop - 1;   GpiLine(hps, &p);
        p.x = r.xRight - 1; GpiLine(hps, &p);
        GpiSetColor(hps, g->lcol3DLight);
        p.y = r.yBottom;    GpiLine(hps, &p);
        p.x = r.xLeft + 1;  GpiLine(hps, &p);
        r.xLeft++; r.yBottom++; r.xRight--; r.yTop--;
    }

    ap.lP = 1; ap.lQ = 1; ap.lR = 0; ap.lS = 0;
    GpiSetArcParams(hps, &ap);
    GpiSetColor(hps, s->dotclr);
    p.x = r.xLeft + 4 + s->dot / 2;
    p.y = (r.yBottom + r.yTop) / 2;
    GpiMove(hps, &p);
    GpiFullArc(hps, DRO_FILL, MAKEFIXED(s->dot / 2, 0));

    rt = r;
    rt.xLeft += 4 + s->dot + 4;
    rt.xRight -= 2;
    WinDrawText(hps, -1, s->text, &rt, fg, bg, DT_LEFT | DT_VCENTER);
    WinEndPaint(hps);
}

/* rebuild text, dot colour and tooltip from the worker's copy */
static void update(SW *s)
{
    int  have, running, paused, conn, autoc;
    char state[200], ssid[40], text[64];
    LONG old_cx = s->cx_want;

    DosRequestMutexSem(s->mtx, SEM_INDEFINITE_WAIT);
    have = s->have;     running = s->running;
    paused = s->paused; conn = s->connected; autoc = s->autoconn;
    strcpy(state, s->state);
    strcpy(ssid, s->ssid);
    DosReleaseMutexSem(s->mtx);

    if (!have) {
        strcpy(text, "Wi-Fi: ...");
        s->dotclr = CLR_IDLE;
    } else if (!running) {
        strcpy(text, "Wi-Fi: SSIDAUTO not running");
        s->dotclr = CLR_DOWN;
    } else if (conn) {
        _snprintf(text, sizeof(text), "Wi-Fi: %s", ssid);
        text[sizeof(text) - 1] = 0;
        s->dotclr = CLR_OK;
    } else if (paused) {
        strcpy(text, "Wi-Fi: paused");
        s->dotclr = CLR_IDLE;
    } else if (strnicmp(state, "Connecting", 10) == 0) {
        strcpy(text, "Wi-Fi: connecting");
        s->dotclr = CLR_BUSY;
    } else if (!autoc) {
        strcpy(text, "Wi-Fi: not connected");
        s->dotclr = CLR_IDLE;
    } else {
        strcpy(text, "Wi-Fi: searching");
        s->dotclr = CLR_BUSY;
    }

    if (!have)
        strcpy(s->tip, "Asking SSIDAUTO...");
    else if (!running)
        strcpy(s->tip, "SSIDAUTO is not running.\n"
                       "Right-click: Start SSIDAUTO\n"
                       "Double-click: SSIDConnect GUI");
    else {
        _snprintf(s->tip, sizeof(s->tip),
                  "%s\nAuto-connect: %s%s\nDouble-click: SSIDConnect GUI",
                  state, autoc ? "on" : "off",
                  paused ? " (paused)" : "");
        s->tip[sizeof(s->tip) - 1] = 0;
    }
    if (s->tip_shown)
        WinSendMsg(s->w->pGlobals->hwndTooltip, TTM_UPDATETIPTEXT,
                   MPFROMP(s->tip), 0);

    if (strcmp(text, s->text) != 0) {
        strcpy(s->text, text);
        measure(s);
        if (s->cx_want != old_cx)
            WinPostMsg(WinQueryWindow(s->hwnd, QW_PARENT), XCM_SETWIDGETSIZE,
                       MPFROMHWND(s->hwnd), MPFROMLONG(s->cx_want));
    }
    WinInvalidateRect(s->hwnd, NULL, FALSE);
}

/* ======================================================================
 * context menu
 * ====================================================================== */
static void mi_add(HWND menu, SHORT pos, USHORT id, USHORT style,
                   HWND sub, const char *text)
{
    MENUITEM mi;

    memset(&mi, 0, sizeof(mi));
    mi.iPosition   = pos;
    mi.afStyle     = style;
    mi.id          = id;
    mi.hwndSubMenu = sub;
    WinSendMsg(menu, MM_INSERTITEM, MPFROMP(&mi), MPFROMP(text));
}

static void mi_enable(HWND menu, USHORT id, int on)
{
    WinSendMsg(menu, MM_SETITEMATTR, MPFROM2SHORT(id, TRUE),
               MPFROM2SHORT(MIA_DISABLED, on ? 0 : MIA_DISABLED));
}

static void mi_check(HWND menu, USHORT id, int on)
{
    WinSendMsg(menu, MM_SETITEMATTR, MPFROM2SHORT(id, TRUE),
               MPFROM2SHORT(MIA_CHECKED, on ? MIA_CHECKED : 0));
}

static void menu_extend(SW *s)
{
    HWND m = s->w->hwndContextMenu;

    s->hconn = WinCreateWindow(HWND_OBJECT, WC_MENU, (PSZ)"", 0, 0, 0, 0, 0,
                               s->hwnd, HWND_TOP, ID_M_CONNECT, NULL, NULL);
    mi_add(m, 0,  ID_M_GUI,     MIS_TEXT, NULLHANDLE, "SSIDConnect ~GUI...");
    mi_add(m, 1,  ID_M_SEP1,    MIS_SEPARATOR, NULLHANDLE, NULL);
    mi_add(m, 2,  ID_M_PAUSE,   MIS_TEXT, NULLHANDLE, "Pa~use auto-connect");
    mi_add(m, 3,  ID_M_AUTO,    MIS_TEXT, NULLHANDLE, "~Auto-connect enabled");
    mi_add(m, 4,  ID_M_SCAN,    MIS_TEXT, NULLHANDLE,
           "~Search and connect now");
    mi_add(m, 5,  ID_M_CONNECT, MIS_TEXT | MIS_SUBMENU, s->hconn,
           "~Connect to");
    mi_add(m, 6,  ID_M_DISC,    MIS_TEXT, NULLHANDLE, "~Disconnect");
    mi_add(m, 7,  ID_M_SEP2,    MIS_SEPARATOR, NULLHANDLE, NULL);
    mi_add(m, 8,  ID_M_START,   MIS_TEXT, NULLHANDLE, "S~tart SSIDAUTO");
    mi_add(m, 9,  ID_M_STOP,    MIS_TEXT, NULLHANDLE, "St~op SSIDAUTO");
    mi_add(m, 10, ID_M_SEP3,    MIS_SEPARATOR, NULLHANDLE, NULL);
    s->menu_done = 1;
}

/* "~" in an SSID would be taken as a mnemonic marker */
static void menu_text(char *out, const char *ssid)
{
    while (*ssid) {
        if (*ssid == '~')
            *out++ = '~';
        *out++ = *ssid++;
    }
    *out = 0;
}

static void menu_update(SW *s)
{
    HWND  m = s->w->hwndContextMenu;
    int   running, paused, conn, i;
    char  cur[40], txt[70], *keys, *k;
    SHORT cnt;

    DosRequestMutexSem(s->mtx, SEM_INDEFINITE_WAIT);
    running = s->have && s->running;
    paused  = s->paused;
    conn    = s->connected;
    strcpy(cur, s->ssid);
    DosReleaseMutexSem(s->mtx);

    WinSendMsg(m, MM_SETITEMTEXT, MPFROMSHORT(ID_M_PAUSE),
               MPFROMP(paused ? "~Resume auto-connect"
                              : "Pa~use auto-connect"));
    mi_check(m, ID_M_AUTO, auto_setting());
    mi_enable(m, ID_M_PAUSE, running);
    mi_enable(m, ID_M_SCAN, running && !conn);
    mi_enable(m, ID_M_CONNECT, running);
    mi_enable(m, ID_M_DISC, running && conn);
    mi_enable(m, ID_M_START, !running);
    mi_enable(m, ID_M_STOP, running);

    /* saved connections, rebuilt on every popup */
    while ((cnt = SHORT1FROMMR(WinSendMsg(s->hconn, MM_QUERYITEMCOUNT,
                                           0, 0))) > 0) {
        USHORT id = SHORT1FROMMR(WinSendMsg(s->hconn, MM_ITEMIDFROMPOSITION,
                                            MPFROMSHORT(0), 0));
        WinSendMsg(s->hconn, MM_DELETEITEM, MPFROM2SHORT(id, FALSE), 0);
    }
    s->nconn = 0;
    keys = sp_list();
    for (k = keys; k && *k && s->nconn < CONN_MAX; k += strlen(k) + 1) {
        i = s->nconn++;
        strncpy(s->conn[i], k, sizeof(s->conn[i]) - 1);
        s->conn[i][sizeof(s->conn[i]) - 1] = 0;
        menu_text(txt, s->conn[i]);
        mi_add(s->hconn, MIT_END, (USHORT)(ID_M_CONN0 + i), MIS_TEXT,
               NULLHANDLE, txt);
        if (conn && strcmp(cur, s->conn[i]) == 0)
            mi_check(s->hconn, (USHORT)(ID_M_CONN0 + i), 1);
    }
    free(keys);
    if (!s->nconn) {
        mi_add(s->hconn, MIT_END, ID_M_NONE, MIS_TEXT, NULLHANDLE,
               "(no saved connections)");
        mi_enable(s->hconn, ID_M_NONE, 0);
    }
}

static int command(SW *s, USHORT id)
{
    char cmd[48];
    int  i;

    switch (id) {
    case ID_M_GUI:
        start_gui(s);
        return 1;
    case ID_M_PAUSE:
        DosRequestMutexSem(s->mtx, SEM_INDEFINITE_WAIT);
        i = s->paused;
        DosReleaseMutexSem(s->mtx);
        request(s, i ? "RESUME" : "PAUSE");
        return 1;
    case ID_M_AUTO:
        i = !auto_setting();
        PrfWriteProfileString(HINI_USERPROFILE, (PSZ)SP_INI_APP,
                              (PSZ)"AutoConnect", (PSZ)(i ? "1" : "0"));
        request(s, i ? "SCAN" : "");
        return 1;
    case ID_M_SCAN:
        request(s, "SCAN");
        return 1;
    case ID_M_DISC:
        request(s, "DISCONNECT");
        return 1;
    case ID_M_START:
        start_auto(s);
        return 1;
    case ID_M_STOP:
        request(s, "QUIT");
        return 1;
    case ID_M_NONE:
        return 1;
    }
    if (id >= ID_M_CONN0 && id < ID_M_CONN0 + s->nconn) {
        _snprintf(cmd, sizeof(cmd), "CONNECT %s", s->conn[id - ID_M_CONN0]);
        cmd[sizeof(cmd) - 1] = 0;
        request(s, cmd);
        return 1;
    }
    return 0;
}

/* ======================================================================
 * window procedure
 * ====================================================================== */
static MRESULT EXPENTRY wgt_proc(HWND hwnd, ULONG msg, MPARAM mp1, MPARAM mp2)
{
    PXCENTERWIDGET w = (PXCENTERWIDGET)WinQueryWindowPtr(hwnd, QWL_USER);
    SW            *s = w ? (SW *)w->pUser : NULL;

    switch (msg) {
    case WM_CREATE:
        WinSetWindowPtr(hwnd, QWL_USER, mp1);
        w = (PXCENTERWIDGET)mp1;
        if (!w || !w->pfnwpDefWidgetProc)
            return (MRESULT)TRUE;
        s = (SW *)calloc(1, sizeof(SW));
        if (!s)
            return (MRESULT)TRUE;
        s->w = w;
        s->hwnd = hwnd;
        w->pUser = s;
        strcpy(s->text, "Wi-Fi: ...");
        strcpy(s->tip, "Asking SSIDAUTO...");
        s->dotclr = CLR_IDLE;
        if (DosCreateMutexSem(NULL, &s->mtx, 0, FALSE) == NO_ERROR &&
            DosCreateEventSem(NULL, &s->wake, 0, FALSE) == NO_ERROR) {
            int t = _beginthread(worker, NULL, 32768, s);
            if (t != -1) {
                s->tid = (TID)t;
                s->thread_ok = 1;
            }
        }
        break;

    case WM_SW_UPDATE:
        if (s)
            update(s);
        return 0;

    case WM_CONTROL:
        if (!s)
            break;
        if (SHORT1FROMMP(mp1) == ID_XCENTER_CLIENT) {
            switch (SHORT2FROMMP(mp1)) {
            case XN_QUERYSIZE: {
                PSIZEL pszl = (PSIZEL)mp2;
                measure(s);
                pszl->cx = s->cx_want;
                pszl->cy = s->cy_font + 2 * border(s) + 4;
                return (MRESULT)TRUE;
            }
            case XN_DISPLAYSTYLECHANGED:
                measure(s);
                WinInvalidateRect(hwnd, NULL, FALSE);
                break;
            }
        } else if (SHORT1FROMMP(mp1) == ID_XCENTER_TOOLTIP) {
            switch (SHORT2FROMMP(mp1)) {
            case TTN_NEEDTEXT: {
                PTOOLTIPTEXT ptt = (PTOOLTIPTEXT)mp2;
                ptt->ulFormat = TTFMT_PSZ;
                ptt->pszText  = s->tip;
                return 0;
            }
            case TTN_SHOW:
                s->tip_shown = 1;
                return 0;
            case TTN_POP:
                s->tip_shown = 0;
                return 0;
            }
        }
        break;

    case WM_PAINT:
        if (s) {
            paint(s);
            return 0;
        }
        break;

    case WM_PRESPARAMCHANGED:
        if (s) {
            if (LONGFROMMP(mp1) == PP_FONTNAMESIZE) {
                measure(s);
                WinPostMsg(WinQueryWindow(hwnd, QW_PARENT), XCM_REFORMAT,
                           MPFROMLONG(XFMF_GETWIDGETSIZES | XFMF_RECALCHEIGHT |
                                      XFMF_REPOSITIONWIDGETS), 0);
            }
            WinInvalidateRect(hwnd, NULL, FALSE);
        }
        break;

    case WM_BUTTON1DBLCLK:
        if (s) {
            start_gui(s);
            return (MRESULT)TRUE;
        }
        break;

    case WM_CONTEXTMENU:
        if (s && w->hwndContextMenu) {
            if (!s->menu_done)
                menu_extend(s);
            menu_update(s);
            request(s, "");
        }
        break;                          /* XCenter shows the menu */

    case WM_COMMAND:
        if (s && command(s, SHORT1FROMMP(mp1)))
            return 0;
        break;

    case WM_DESTROY:
        if (s) {
            if (s->thread_ok) {
                DosRequestMutexSem(s->mtx, SEM_INDEFINITE_WAIT);
                s->quit = 1;
                DosReleaseMutexSem(s->mtx);
                DosPostEventSem(s->wake);
                DosWaitThread(&s->tid, DCWW_WAIT);
            }
            if (s->wake)
                DosCloseEventSem(s->wake);
            if (s->mtx)
                DosCloseMutexSem(s->mtx);
            w->pUser = NULL;
            free(s);
        }
        break;                          /* must reach ctrDefWidgetProc */
    }
    return w ? w->pfnwpDefWidgetProc(hwnd, msg, mp1, mp2)
             : WinDefWindowProc(hwnd, msg, mp1, mp2);
}

/* ======================================================================
 * plug-in exports
 * ====================================================================== */
ULONG EXPENTRY WgtInitModule(HAB hab, HMODULE hmodPlugin, HMODULE hmodXFLDR,
                             PCXCENTERWIDGETCLASS *ppaClasses,
                             PSZ pszErrorMsg)
{
    (void)hmodPlugin;
    (void)hmodXFLDR;
    if (!WinRegisterClass(hab, (PSZ)WGT_PMCLASS, wgt_proc,
                          CS_PARENTCLIP | CS_SIZEREDRAW | CS_SYNCPAINT,
                          sizeof(PVOID))) {
        strcpy(pszErrorMsg, "SSIDWGT: WinRegisterClass failed.");
        return 0;
    }
    *ppaClasses = &g_class;
    return 1;
}

VOID EXPENTRY WgtUnInitModule(VOID)
{
}

/* lcolClientBackground and hwndTooltip need XCenter V0.9.13 */
VOID EXPENTRY WgtQueryVersion(PULONG pulMajor, PULONG pulMinor,
                              PULONG pulRevision)
{
    *pulMajor = 0;
    *pulMinor = 9;
    *pulRevision = 13;
}
