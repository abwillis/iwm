/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <time.h>
#include "iwm_fw_proto.h"
#include "iwm_version.h"

#if defined(__OS2__)
#define INCL_DOSFILEMGR
#define INCL_DOSDEVICES
#define INCL_DOSPROCESS
#define INCL_DOSMODULEMGR
#include <os2.h>

/* d133: everything printed also goes to IWMFWLD.LOG in the directory of
 * IWMFWLD.EXE, so a RUN= boot load, which has no console, leaves a record.
 * d134: the log is rewritten on every run and holds only the last run
 * (header line, output, "---- exit N"). */
#define IWM_LOG_NAME "IWMFWLD.LOG"

static FILE *g_log;
static char g_exe_dir[260];

static void log_vwrite(FILE *con, const char *fmt, va_list ap)
{
    static char buf[1024];

    vsnprintf(buf, sizeof(buf), fmt, ap);
    buf[sizeof(buf) - 1] = 0;
    fputs(buf, con);
    fflush(con);
    if (g_log) {
        if (con == stderr)
            fputs("ERROR: ", g_log);
        fputs(buf, g_log);
        fflush(g_log);
    }
}

static void out(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    log_vwrite(stdout, fmt, ap);
    va_end(ap);
}

static void err(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    log_vwrite(stderr, fmt, ap);
    va_end(ap);
}

/* Directory of the running IWMFWLD.EXE from the module table (argv[0] may
 * be a bare name under RUN= or from PATH); argv[0] is the fallback. */
static void find_exe_dir(const char *argv0)
{
    static char mod[260];
    PTIB ptib;
    PPIB ppib;
    const char *src = argv0;
    char *end = 0, *p;

    if (DosGetInfoBlocks(&ptib, &ppib) == 0 &&
        DosQueryModuleName(ppib->pib_hmte, sizeof(mod), mod) == 0)
        src = mod;
    strncpy(g_exe_dir, src ? src : "", sizeof(g_exe_dir) - 1);
    g_exe_dir[sizeof(g_exe_dir) - 1] = 0;
    for (p = g_exe_dir; *p; ++p)
        if (*p == '\\' || *p == '/' || *p == ':')
            end = p;
    if (!end)
        strcpy(g_exe_dir, ".");
    else if (*end == ':')
        end[1] = 0;          /* "D:" stays "D:" */
    else
        *end = 0;
}

static void log_open(int argc, char **argv)
{
    static char path[300];
    time_t t = time(NULL);
    int i;

    if (strlen(g_exe_dir) + 1 + sizeof(IWM_LOG_NAME) > sizeof(path))
        return;
    strcpy(path, g_exe_dir);
    if (path[0] && path[strlen(path) - 1] != '\\' &&
        path[strlen(path) - 1] != ':')
        strcat(path, "\\");
    strcat(path, IWM_LOG_NAME);
    g_log = fopen(path, "w");
    if (!g_log) {
        fprintf(stderr, "warning: cannot open %s: %s\n", path,
                strerror(errno));
        return;
    }
    fprintf(g_log, "---- %.24s: IWMFWLD %s:", ctime(&t), IWM_VERSION);
    for (i = 0; i < argc; ++i)
        fprintf(g_log, " %s", argv[i]);
    fputc('\n', g_log);
    fflush(g_log);
}

static int log_close(int rc)
{
    if (g_log) {
        fprintf(g_log, "---- exit %d\n", rc);
        fclose(g_log);
        g_log = 0;
    }
    return rc;
}

static APIRET ioctl_data(HFILE h, ULONG fn, void *data, ULONG *length)
{
    ULONG parm_len = 0;
    return DosDevIOCtl(h, IWM_IOCTL_CATEGORY, fn, NULL, 0, &parm_len,
                       data, *length, length);
}

static int load_firmware(const char *device, const char *path)
{
    FILE *f;
    HFILE h;
    ULONG action, open_mode, data_len;
    APIRET rc;
    long file_length;
    uint32_t crc = 0xFFFFFFFFUL;
    uint8_t scan[16384];
    size_t n;
    struct iwm_fw_query query;
    struct iwm_fw_begin begin;
    struct iwm_fw_chunk *chunk;
    uint32_t offset = 0;
    uint16_t sequence = 0;

    f = fopen(path, "rb");
    if (!f) { err("%s: %s\n", path, strerror(errno)); return 2; }
    if (fseek(f, 0, SEEK_END) || (file_length = ftell(f)) <= 0 ||
        fseek(f, 0, SEEK_SET)) {
        err("%s: cannot determine file length\n", path);
        fclose(f); return 2;
    }
    while ((n = fread(scan, 1, sizeof(scan), f)) != 0)
        crc = iwm_crc32_update(crc, scan, n);
    crc ^= 0xFFFFFFFFUL;
    rewind(f);

    open_mode = OPEN_ACCESS_READWRITE | OPEN_SHARE_DENYNONE;
    rc = DosOpen((PSZ)device, &h, &action, 0, FILE_NORMAL,
                 OPEN_ACTION_OPEN_IF_EXISTS, open_mode, NULL);
    if (rc) { err("DosOpen(%s) failed: %lu\n", device, rc); fclose(f); return 3; }

    memset(&query, 0, sizeof(query));
    data_len = sizeof(query);
    rc = ioctl_data(h, IWM_IOCTL_FW_QUERY, &query, &data_len);
    if (rc || query.protocol_version != IWM_FW_PROTOCOL_VERSION) {
        err("firmware protocol query failed: %lu\n", rc);
        DosClose(h); fclose(f); return 4;
    }
    /* d129: IWM32.OS2 may already have loaded the image at DEVICE= init
     * (this QUERY is the first IOCTL, so the driver has just booted it).
     * Only an empty or failed session accepts a new image. */
    if (query.state != IWM_FW_EMPTY && query.state != IWM_FW_FAILED) {
        out("Firmware already loaded by the driver (state %u) for Intel device %04x; %s not sent.\n",
               (unsigned)query.state, query.device_id, path);
        DosClose(h); fclose(f); return 0;
    }
    if (query.max_chunk_size == 0 || query.max_chunk_size > IWM_FW_CHUNK_MAX) {
        err("driver returned an invalid chunk size\n");
        DosClose(h); fclose(f); return 4;
    }
    if ((uint32_t)file_length > query.max_image_size) {
        err("firmware image is too large\n");
        DosClose(h); fclose(f); return 4;
    }

    memset(&begin, 0, sizeof(begin));
    begin.magic = IWM_FW_MAGIC;
    begin.total_length = (uint32_t)file_length;
    begin.expected_crc32 = crc;
    data_len = sizeof(begin);
    rc = ioctl_data(h, IWM_IOCTL_FW_BEGIN, &begin, &data_len);
    if (rc) { err("FW_BEGIN failed: %lu\n", rc); DosClose(h); fclose(f); return 5; }

    chunk = (struct iwm_fw_chunk *)malloc(sizeof(*chunk));
    if (!chunk) {
        err("out of memory for the transfer buffer\n");
        DosClose(h); fclose(f); return 6;
    }
    while ((n = fread(chunk->data, 1, query.max_chunk_size, f)) != 0) {
        chunk->offset = offset;
        chunk->length = (uint16_t)n;
        chunk->sequence = sequence;
        data_len = (ULONG)(IWM_FW_CHUNK_HEADER + n);
        rc = ioctl_data(h, IWM_IOCTL_FW_DATA, chunk, &data_len);
        if (rc) {
            err("FW_DATA failed at %lu: %lu\n", (ULONG)offset, rc);
            data_len = 0;
            ioctl_data(h, IWM_IOCTL_FW_ABORT, NULL, &data_len);
            free(chunk); DosClose(h); fclose(f); return 7;
        }
        offset += (uint32_t)n;
        ++sequence;
    }
    free(chunk);
    fclose(f);
    data_len = 0;
    rc = ioctl_data(h, IWM_IOCTL_FW_COMMIT, NULL, &data_len);
    DosClose(h);
    if (rc) { err("FW_COMMIT failed: %lu\n", rc); return 8; }
    out("Accepted %lu bytes for Intel device %04x, CRC32 %08lx\n",
           (ULONG)offset, query.device_id, (ULONG)crc);
    return 0;
}

/* d131: /AUTO[:dir] picks the image for the adapter the driver probed, so
 * CONFIG.SYS can load the right firmware at boot with
 *   RUN=C:\IBMCOM\MACS\IWMFWLD.EXE /AUTO
 * (RUN= runs after every DEVICE= driver has initialized).  The names match
 * the d129 driver-side table: Linux iwlwifi names first, then the older
 * deployment name.  Only API 46 has been run against this driver. */
struct fw_names {
    uint16_t device_id;
    const char *name[2];
};

static const struct fw_names g_auto_names[] = {
    { 0x9df0, { "iwlwifi-9000-pu-b0-jf-b0-46.ucode", "iwm-9000.ucode" } },
    { 0xa370, { "iwlwifi-9000-pu-b0-jf-b0-46.ucode", "iwm-9000.ucode" } },
    { 0x30dc, { "iwlwifi-9000-pu-b0-jf-b0-46.ucode", "iwm-9000.ucode" } },
    { 0x31dc, { "iwlwifi-9000-pu-b0-jf-b0-46.ucode", "iwm-9000.ucode" } },
    { 0x2526, { "iwlwifi-9260-th-b0-jf-b0-46.ucode", "iwm-9260.ucode" } },
};

static int query_device(const char *device, struct iwm_fw_query *q)
{
    HFILE h;
    ULONG action, data_len;
    APIRET rc;

    rc = DosOpen((PSZ)device, &h, &action, 0, FILE_NORMAL,
                 OPEN_ACTION_OPEN_IF_EXISTS,
                 OPEN_ACCESS_READWRITE | OPEN_SHARE_DENYNONE, NULL);
    if (rc) {
        err("DosOpen(%s) failed: %lu\n", device, rc);
        return 3;
    }
    memset(q, 0, sizeof(*q));
    data_len = sizeof(*q);
    rc = ioctl_data(h, IWM_IOCTL_FW_QUERY, q, &data_len);
    DosClose(h);
    if (rc || q->protocol_version != IWM_FW_PROTOCOL_VERSION) {
        err("firmware protocol query failed: %lu\n", rc);
        return 4;
    }
    return 0;
}

static int try_dir(const char *device, const char *dir, const char *n,
                   uint16_t device_id, int *rc)
{
    static char path[300];
    size_t dl = strlen(dir);
    FILE *f;

    if (dl + 1 + strlen(n) + 1 > sizeof(path))
        return 0;
    strcpy(path, dir);
    if (dl && path[dl - 1] != '\\' && path[dl - 1] != '/' &&
        path[dl - 1] != ':')
        strcat(path, "\\");
    strcat(path, n);
    f = fopen(path, "rb");
    if (!f)
        return 0;
    fclose(f);
    out("Intel device %04x: loading %s\n", device_id, path);
    *rc = load_firmware(device, path);
    return 1;
}

/* d133: firmware search order for /AUTO:
 *   1. the /AUTO:dir directory, when given
 *   2. the directory of IWMFWLD.EXE           (e.g. D:\IBMCOM\MACS)
 *   3. its IWM32 subdirectory                 (e.g. D:\IBMCOM\MACS\IWM32)
 * Each directory is tried with every name for the device before the next. */
static int auto_load(const char *device, const char *dir)
{
    static char sub[300];
    const char *dirs[3];
    unsigned nd = 0, d;
    struct iwm_fw_query q;
    size_t i, j;
    int rc;

    rc = query_device(device, &q);
    if (rc)
        return rc;
    if (q.state != IWM_FW_EMPTY && q.state != IWM_FW_FAILED) {
        out("Firmware already loaded (state %u) for Intel device %04x.\n",
               (unsigned)q.state, q.device_id);
        return 0;
    }
    if (dir && *dir)
        dirs[nd++] = dir;
    dirs[nd++] = g_exe_dir;
    if (strlen(g_exe_dir) + sizeof("\\IWM32") <= sizeof(sub)) {
        strcpy(sub, g_exe_dir);
        if (sub[0] && sub[strlen(sub) - 1] != '\\' &&
            sub[strlen(sub) - 1] != ':')
            strcat(sub, "\\");
        strcat(sub, "IWM32");
        dirs[nd++] = sub;
    }
    for (i = 0; i < sizeof(g_auto_names) / sizeof(g_auto_names[0]); ++i) {
        if (g_auto_names[i].device_id != q.device_id)
            continue;
        for (d = 0; d < nd; ++d)
            for (j = 0; j < 2; ++j)
                if (try_dir(device, dirs[d], g_auto_names[i].name[j],
                            q.device_id, &rc))
                    return rc;
        err("Intel device %04x: no firmware file (%s or %s) found in:\n",
            q.device_id, g_auto_names[i].name[0], g_auto_names[i].name[1]);
        for (d = 0; d < nd; ++d)
            err("  %s\n", dirs[d]);
        return 2;
    }
    err("Intel device %04x: no firmware name known; "
            "use iwmfwld file.ucode\n", q.device_id);
    return 9;
}

/* "/V", "/VERSION" (or with '-'), any case. */
static int is_version_option(const char *a)
{
    static const char ver[] = "VERSION";
    unsigned i;

    if (!a || (a[0] != '/' && a[0] != '-'))
        return 0;
    for (i = 0; a[i + 1]; ++i) {
        char c = a[i + 1];
        if (c >= 'a' && c <= 'z')
            c = (char)(c - 'a' + 'A');
        if (i >= sizeof(ver) - 1 || c != ver[i])
            return 0;
    }
    return i == 1 || i == sizeof(ver) - 1;
}

static void print_version(void)
{
    out("IWMFWLD %s (firmware IOCTL protocol %lu.%lu)\n", IWM_VERSION,
        (unsigned long)(IWM_FW_PROTOCOL_VERSION >> 16),
        (unsigned long)(IWM_FW_PROTOCOL_VERSION & 0xFFFFUL));
}

int main(int argc, char **argv)
{
    static char dir[260];
    const char *device = "\\DEV\\WRND32$";

    find_exe_dir(argc > 0 ? argv[0] : 0);
    log_open(argc, argv);
    if (argc == 2 && is_version_option(argv[1])) {
        print_version();
        return log_close(0);
    }
    if (argc < 2 || argc > 3) {
        err("IWMFWLD %s\n"
            "usage: iwmfwld firmware.ucode [device]\n"
            "       iwmfwld /AUTO[:dir] [device]\n"
            "       iwmfwld /V | /VERSION\n", IWM_VERSION);
        return log_close(1);
    }
    if (argc == 3) device = argv[2];
    if ((argv[1][0] == '/' || argv[1][0] == '-') &&
        (argv[1][1] == 'a' || argv[1][1] == 'A') &&
        (argv[1][2] == 'u' || argv[1][2] == 'U') &&
        (argv[1][3] == 't' || argv[1][3] == 'T') &&
        (argv[1][4] == 'o' || argv[1][4] == 'O') &&
        (argv[1][5] == 0 || argv[1][5] == ':')) {
        if (argv[1][5] == ':' && argv[1][6])
            strncpy(dir, argv[1] + 6, sizeof(dir) - 1);
        return log_close(auto_load(device, dir));
    }
    return log_close(load_firmware(device, argv[1]));
}
#else
int main(void)
{
    fputs("iwmfwld is an OS/2 ring-3 program; build it with Open Watcom on OS/2.\n", stderr);
    return 1;
}
#endif


