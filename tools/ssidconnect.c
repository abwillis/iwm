/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ssidconnect.c - minimal OS/2 GenMAC open-network connector.
 *
 * Lists the GenMAC scan cache or sends the same non-WPA connection OID
 * sequence used by XWLAN, waits for the driver's link acknowledgement,
 * verifies the associated SSID, and then starts DHCP on the caller-selected
 * LAN interface.
 *
 * Build for OS/2 with Open Watcom (0.12: with the driver's crypto file, for
 * the /IWPA PMK):
 *   wcl386 -q -bt=os2 -l=os2v2 -i=include -fe=ssidconnect.exe
 *          tools\ssidconnect.c core\iwm_crypto.c
 *
 * Host-only flow simulation:
 *   cc -Wall -Wextra -Iinclude -DSSIDCONNECT_SIMULATE
 *      -o ssidconnect-sim tools/ssidconnect.c core/iwm_crypto.c
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdint.h>
#include <time.h>

#if defined(__OS2__)
#define INCL_DOSFILEMGR
#define INCL_DOSDEVICES
#define INCL_DOSPROCESS
#define INCL_DOSSESMGR
#define INCL_DOSMISC
#define INCL_DOSERRORS
#include <os2.h>
typedef HFILE DRIVER_HANDLE;
#else
typedef int DRIVER_HANDLE;
typedef unsigned long APIRET;
#endif

#include "iwm_iwpa_oid.h"
#include "iwm_version.h"

/* 0.12: from core/iwm_crypto.c, linked into this program.  iwm_crypto.h is
 * not included: iwm_types.h and <stdint.h> would both define the
 * fixed-width types (uint8_t is unsigned char in both). */
void iwm_pbkdf2_sha1(const unsigned char *pass, unsigned pass_len,
                     const unsigned char *salt, unsigned salt_len,
                     unsigned iterations, unsigned char *out,
                     unsigned out_len);
void iwm_crypto_wipe(void *p, unsigned n);

#define PROGRAM_NAME "ssidconnect"
/* 0.17: program version major.minor, set here.  makefile.wat passes the same
 * numbers (SSIDCON_VER_MAJOR/MINOR) for the BLDLEVEL description and the
 * build is stopped if they differ.  The third field is the driver build
 * (IWM_VER_BUILD from makefile.wat; 0 from build-ring3.cmd or the host
 * simulator), so PROGRAM_VERSION is for example "0.17.133". */
#define SSIDCON_SRC_MAJOR 1
#define SSIDCON_SRC_MINOR 0
#if defined(SSIDCON_VER_MAJOR) || defined(SSIDCON_VER_MINOR)
#if !defined(SSIDCON_VER_MAJOR) || !defined(SSIDCON_VER_MINOR)
#error makefile.wat must pass both SSIDCON_VER_MAJOR and SSIDCON_VER_MINOR
#elif SSIDCON_VER_MAJOR != SSIDCON_SRC_MAJOR || SSIDCON_VER_MINOR != SSIDCON_SRC_MINOR
#error SSIDCON_VER_MAJOR/MINOR in makefile.wat differ from tools/ssidconnect.c
#endif
#endif
#define PROGRAM_VERSION IWM_VER_STR(SSIDCON_SRC_MAJOR) "." \
                        IWM_VER_STR(SSIDCON_SRC_MINOR) "." \
                        IWM_VER_STR(IWM_VER_BUILD)
#define DEFAULT_DEVICE "\\DEV\\WRND32$"
#define DEFAULT_TIMEOUT_SECONDS 30UL
#define DEFAULT_POLL_MS 250UL

#define GENMAC_CATEGORY                    0x99UL
#define GENMAC_WRAPPER_OID_GET             0x40UL
#define GENMAC_WRAPPER_OID_SET             0x41UL

#define OID_GEN_LINK_SPEED                 0x00010107UL
#define OID_802_3_CURRENT_ADDRESS          0x01010102UL
#define OID_GEN_MEDIA_CONNECT_STATUS       0x00010114UL
#define OID_802_11_BSSID                   0x0D010101UL
#define OID_802_11_SSID                    0x0D010102UL
#define OID_802_11_NETWORK_TYPE_IN_USE     0x0D010204UL
#define OID_802_11_RSSI                    0x0D010206UL
#define OID_802_11_INFRASTRUCTURE_MODE     0x0D010108UL
#define OID_802_11_REMOVE_WEP              0x0D010114UL
#define OID_802_11_DISASSOCIATE             0x0D010115UL
#define OID_802_11_AUTHENTICATION_MODE     0x0D010118UL
#define OID_802_11_PRIVACY_FILTER          0x0D010119UL
#define OID_802_11_BSSID_LIST_SCAN         0x0D01011AUL
#define OID_802_11_ASSOCIATION_INFORMATION 0x0D01011FUL
#define OID_802_11_ENCRYPTION_STATUS       0x0D01011BUL
#define OID_802_11_BSSID_LIST               0x0D010217UL
#define OID_PRIVATE_WRAPPER_LANNUMBER      0xFFFFFF00UL
#define OID_PRIVATE_WRAPPER_ISWIRELESS     0xFFFFFF01UL
#define OID_PRIVATE_WRAPPER_LINKSTATUS     0xFFFFFF02UL

#define NDIS_802_11_INFRASTRUCTURE          1UL
#define NDIS_802_11_AUTH_AUTO               2UL
#define NDIS_802_11_ENCRYPTION_DISABLED     1UL
#define NDIS_802_11_ENCRYPTION_TKIP_ENABLED 4UL
#define NDIS_802_11_ENCRYPTION_TKIP_KEY_ABSENT 5UL
#define NDIS_802_11_ENCRYPTION_AES_KEY_ABSENT 7UL
#define NDIS_802_11_AUTH_WPA2_PSK           7UL
#define NDIS_802_11_ENCRYPTION_AES_ENABLED  6UL
#define NDIS_802_11_PRIVACY_ACCEPT_ALL      0UL
#define NDIS_MEDIA_CONNECTED                0UL
#define NDIS_NETWORK_TYPE_DS                1UL
#define NDIS_NETWORK_TYPE_OFDM5             2UL
#define NDIS_NETWORK_TYPE_OFDM24            3UL
#define NDIS_LINK_CONNECTED                 1UL

#define SSID_MAX_BYTES 32U
#define IFACE_MAX_BYTES 15U
#define DEVICE_MAX_BYTES 63U
#define WPA_SECRET_MAX_BYTES 64U
#define WPA_PATH_MAX_BYTES 259U
#define SCAN_LIST_BYTES 32767UL
#define BSSID_EX_FIXED 116UL

#define EXIT_USAGE       1
#define EXIT_DRIVER      2
#define EXIT_CONNECT     3
#define EXIT_TIMEOUT     4
#define EXIT_DHCP        5

enum dhcp_mode {
    DHCP_AUTO = 0,
    DHCP_DHCLIENT,
    DHCP_DHCPSTRT,
    DHCP_NONE,
    DHCP_STATIC                 /* 0.20: /IP and /NETMASK, no DHCP client */
};

enum wpa_mode {
    WPA_MODE_NONE = 0,
    WPA_MODE_AUTO,
    WPA_MODE_WPA,
    WPA_MODE_WPA2,
    WPA_MODE_WPA3,
    WPA_MODE_TRANSITION
};

/* 0.16: /RADIO on|off (driver d127 OID_IWM_RADIO). */
enum radio_mode {
    RADIO_KEEP = 0,
    RADIO_ON,
    RADIO_OFF
};

enum pmf_mode {
    PMF_DEFAULT = 0,
    PMF_DISABLED,
    PMF_OPTIONAL,
    PMF_REQUIRED
};

struct ndis_ssid {
    uint32_t length;
    unsigned char ssid[SSID_MAX_BYTES];
};

struct options {
    char ssid[SSID_MAX_BYTES + 1U];
    char iface[IFACE_MAX_BYTES + 1U];
    char device[DEVICE_MAX_BYTES + 1U];
    char psk[WPA_SECRET_MAX_BYTES + 1U];
    char sae[WPA_SECRET_MAX_BYTES + 1U];
    char wpa_conf[WPA_PATH_MAX_BYTES + 1U];
    unsigned long timeout_seconds;
    unsigned long poll_ms;
    unsigned long iface_number;
    enum dhcp_mode dhcp;
    enum wpa_mode wpa;
    enum pmf_mode pmf;
    int dhcp_explicit;
    int scan;
    int list_mode;
    int status_mode;          /* 0.18: /STATUS */
    int disconnect_mode;
    int stop_delete;
    int wpa_conf_existing;
    int cipher_ccmp;
    int cipher_tkip;
    int hidden_ssid;
    int quiet;
    int have_bssid;
    unsigned char bssid[6];
    int ssid_from_conf;       /* 0.11: /SSID omitted with /WPACONF */
    int keep_conf;            /* /KEEPCONF: do not delete the generated config */
    int iwpa;                 /* 0.12 /IWPA: the driver's WPA2-PSK supplicant */
    enum radio_mode radio;    /* 0.16 /RADIO on|off */
    char ip[16];              /* 0.20 /IP a.b.c.d (normalised) */
    char netmask[16];         /* 0.20 /NETMASK a.b.c.d (normalised) */
    char gateway[16];         /* 0.21 /GATEWAY a.b.c.d (normalised) */
    char dns[3][16];          /* 0.21 /NAMESERVER a.b.c.d, up to 3 */
    unsigned ndns;
    int radio_only;           /* 0.16: /RADIO on with nothing to connect */
};

struct oid_error {
    unsigned long os2_rc;
    uint32_t ndis_status;
};

static int ascii_equal(const char *a, const char *b)
{
    unsigned char ca;
    unsigned char cb;
    while (*a && *b) {
        ca = (unsigned char)tolower((unsigned char)*a++);
        cb = (unsigned char)tolower((unsigned char)*b++);
        if (ca != cb)
            return 0;
    }
    return *a == 0 && *b == 0;
}

/* 0.14: nonzero when text starts with prefix (ASCII, case-insensitive). */
static int ascii_prefix(const char *text, const char *prefix)
{
    while (*prefix) {
        if (tolower((unsigned char)*text) != tolower((unsigned char)*prefix))
            return 0;
        ++text;
        ++prefix;
    }
    return 1;
}

/* OS/2 traditionally uses /OPTION, while many cross-platform tools use
 * -OPTION. Keep one parser and accept either prefix for every named option. */
static int option_equal(const char *argument, const char *dash_option)
{
    if (ascii_equal(argument, dash_option))
        return 1;
    return argument && dash_option && argument[0] == '/' &&
           dash_option[0] == '-' && dash_option[1] != '-' &&
           ascii_equal(argument + 1, dash_option + 1);
}

static void usage(FILE *stream)
{
    fprintf(stream,
        "SSIDCONNECT %s - connect, launch WPA, scan, or disconnect\n"
        "\n"
        "Usage:\n"
        "  ssidconnect.exe /SSID \"name\" /INT lanN [options]\n"
        "  ssidconnect.exe /SSID \"name\" /INT lanN /WPA mode /PSK key\n"
        "  ssidconnect.exe /SSID \"name\" /INT lanN /WPACONF file\n"
        "  ssidconnect.exe /SSID \"name\" /INT lanN [WPA options]\n"
        "                  /IP a.b.c.d /NETMASK a.b.c.d\n"
        "  ssidconnect.exe /SSID \"name\" /INT lanN /IWPA /PSK key\n"
        "  ssidconnect.exe /SSID \"name\" /INT lanN /IWPA /SAE password\n"
        "  ssidconnect.exe /SSID \"name\" /DISC [options]\n"
        "  ssidconnect.exe /SSID \"name\" /DISC /INT lanN /SD [options]\n"
        "  ssidconnect.exe /SCAN [/NOSCAN] [options]\n"
        "  ssidconnect.exe /STATUS [/INT lanN] [options]\n"
        "  ssidconnect.exe /RADIO off [/INT lanN /SD] [options]\n"
        "  ssidconnect.exe /RADIO on [connect options]\n"
        "  (A leading '-' may be used instead of '/' for every option.)\n"
        "\n"
        "Required:\n"
        "  /SSID name              SSID, 1 through 32 bytes\n"
        "  /INT lanN               OS/2 TCP/IP interface, for example lan1\n"
        "\n"
        "Options:\n"
        "  /SCAN                   List SSIDs; not with /SSID, /INT, /DISC, or /SD\n"
        "  /STATUS                 Show the current connection: radio, MAC address,\n"
        "                           SSID, band and channel, speed, signal level,\n"
        "                           security (open, WPA, WPA2, WPA3), ciphers, PMF,\n"
        "                           supplicant in use (driver or WPA_SUPPLICANT.EXE),\n"
        "                           key and handshake state, last AP disconnect,\n"
        "                           DHCP client, IP address; /INT names the\n"
        "                           interface for the last two\n"
        "  /DISC                   Disassociate from /SSID; /INT requires /SD\n"
        "  /RADIO on|off           Switch the radio (IWM driver d127 or later).  off:\n"
        "                           disassociate and refuse scans and connects until\n"
        "                           /RADIO on; /INT with /SD also cleans up lanN.  on:\n"
        "                           alone, or before a connect or /SCAN\n"
        "  /BSSID xx:xx:xx:xx:xx:xx\n"
        "                           Associate only to this BSSID\n"
        "  /DEV device             GenMAC device (default: \\DEV\\WRND32$)\n"
        "  /TIMEOUT seconds        Link wait, 1 through 600 (default: 30)\n"
        "  /POLL milliseconds      Poll interval, 50 through 5000 (default: 250)\n"
        "  /DHCP auto|dhclient|dhcpstrt|none\n"
        "                           DHCP launcher (default: auto = DHCPSTRT,\n"
        "                           or DHCLIENT when DHCPSTRT is not installed)\n"
        "  /IP a.b.c.d /NETMASK a.b.c.d\n"
        "                           Static IPv4 address instead of DHCP: stops\n"
        "                           the recorded DHCP client, deletes lanN's old\n"
        "                           address, then \"ifconfig lanN ip netmask m up\"\n"
        "  /GATEWAY a.b.c.d        With /IP: default route (route add default)\n"
        "  /NAMESERVER a.b.c.d     With /IP: name server, up to 3 (also /DNS);\n"
        "                           replaces the nameserver lines of %%ETC%%\\RESOLV2\n"
        "  /WPA auto|wpa|wpa2|wpa3|transition\n"
        "                           Generate a temporary supplicant config\n"
        "  /PSK key                WPA/WPA2 PSK; also default SAE password\n"
        "  /SAE password           Explicit WPA3 SAE password\n"
        "  /CCMP | /TKIP           Cipher selection; defaults follow /WPA mode\n"
        "  /PMF disabled|optional|required\n"
        "                           Management-frame protection policy\n"
        "  /HIDDEN                 Add scan_ssid=1 to generated config\n"
        "  /WPACONF file           Use persistent config; never delete it.  /SSID\n"
        "                           may be omitted: SSID and bssid= come from the file\n"
        "  /KEEPCONF               Keep the generated /WPA config file and print its\n"
        "                           path (it holds the PSK in clear text)\n"
        "  /IWPA                   WPA2-PSK (CCMP) or, with /SAE, WPA3-Personal by the\n"
        "                           driver itself, without WPA_SUPPLICANT.EXE; needs\n"
        "                           /PSK (/WPA optional: wpa2 or auto) or /SAE (/WPA\n"
        "                           optional: wpa3).  WPA3: SAE group 19, CCMP, PMF\n"
        "  /SD                     Stop old DHCP/delete lanN; connect restarts it\n"
        "                           (stops the client SSIDCONNECT started: dhclient -r,\n"
        "                           or dhcpmon -r/-t; both if none is recorded)\n"
        "  /NOSCAN                 Use the driver's existing scan cache\n"
        "  /QUIET                  Print errors only\n"
        "  /V | /VERSION           Show the program and driver-tree version\n"
        "  /? | /H | /HELP         Show this help\n",
        PROGRAM_VERSION);
}

static void print_version(FILE *stream)
{
    fprintf(stream, "SSIDCONNECT %s (IWM driver tree %s)\n",
            PROGRAM_VERSION, IWM_VERSION);
}

static int parse_unsigned(const char *text, unsigned long minimum,
                          unsigned long maximum, unsigned long *value)
{
    char *end;
    unsigned long parsed;
    if (!text || !*text)
        return 0;
    parsed = strtoul(text, &end, 10);
    if (*end != 0 || parsed < minimum || parsed > maximum)
        return 0;
    *value = parsed;
    return 1;
}

/* 0.20: dotted-quad IPv4 address, four decimal octets 0..255 with no
 * leading/trailing junk; out receives the address as a host-order value
 * and text the normalised form (no leading zeros). */
static int parse_ipv4(const char *s, unsigned long *out, char text[16])
{
    unsigned long v = 0, octet;
    unsigned      i, digits;

    if (!s || !*s)
        return 0;
    for (i = 0; i < 4U; ++i) {
        octet = 0;
        digits = 0;
        while (*s >= '0' && *s <= '9') {
            octet = octet * 10UL + (unsigned long)(*s - '0');
            if (++digits > 3U || octet > 255UL)
                return 0;
            ++s;
        }
        if (!digits)
            return 0;
        v = (v << 8) | octet;
        if (i < 3U) {
            if (*s != '.')
                return 0;
            ++s;
        }
    }
    if (*s)
        return 0;
    *out = v;
    sprintf(text, "%lu.%lu.%lu.%lu", (v >> 24) & 255UL, (v >> 16) & 255UL,
            (v >> 8) & 255UL, v & 255UL);
    return 1;
}

/* 0.21: replace the "nameserver" lines of %ETC%\RESOLV2 (normally
 * \MPTN\ETC\RESOLV2) with opt->dns; every other line (domain, search,
 * comments) is kept.  The new file is written next to it as RESOLV2.SCN
 * and then moved over it; the old file is kept as RESOLV2.SCB. */
static int write_resolv2(const char dns[][16], unsigned ndns, int quiet,
                         const char **problem)
{
    const char *etc = getenv("ETC");
    char  path[300], tmp[300], bak[300], line[512];
    FILE *in, *out;
    unsigned i;

    if (!etc || !*etc || strlen(etc) > 280U) {
        *problem = "ETC is not set";
        return 0;
    }
    sprintf(path, "%s\\RESOLV2", etc);
    sprintf(tmp, "%s\\RESOLV2.SCN", etc);
    sprintf(bak, "%s\\RESOLV2.SCB", etc);
    out = fopen(tmp, "w");
    if (!out) {
        *problem = "RESOLV2.SCN could not be created";
        return 0;
    }
    in = fopen(path, "r");
    if (in) {
        while (fgets(line, sizeof(line), in)) {
            const char *p = line;
            while (*p == ' ' || *p == '\t')
                ++p;
            if (strncmp(p, "nameserver", 10) == 0 &&
                (p[10] == ' ' || p[10] == '\t'))
                continue;
            fputs(line, out);
            if (!strchr(line, '\n'))
                fputc('\n', out);
        }
        fclose(in);
    }
    for (i = 0; i < ndns; ++i)
        fprintf(out, "nameserver %s\n", dns[i]);
    if (fclose(out) != 0) {
        remove(tmp);
        *problem = "RESOLV2.SCN could not be written";
        return 0;
    }
    remove(bak);
    if (in && rename(path, bak) != 0) {
        remove(tmp);
        *problem = "RESOLV2 could not be renamed to RESOLV2.SCB";
        return 0;
    }
    if (rename(tmp, path) != 0) {
        if (in)
            rename(bak, path);
        remove(tmp);
        *problem = "RESOLV2.SCN could not be renamed to RESOLV2";
        return 0;
    }
    if (!quiet) {
        printf("SSIDCONNECT: %s: ", path);
        for (i = 0; i < ndns; ++i)
            printf("%snameserver %s", i ? ", " : "", dns[i]);
        printf("%s.\n", in ? " (previous file kept as RESOLV2.SCB)" : "");
    }
    *problem = NULL;
    return 1;
}

/* Six hex octets separated by ':' or '-'.  An all-zero, all-ones or group
 * (multicast) address is not a valid access point address. */
static int parse_bssid(const char *text, unsigned char out[6])
{
    unsigned char value[6];
    unsigned i;
    unsigned digit;
    unsigned octet;
    unsigned all_zero = 1U;
    unsigned all_ones = 1U;
    char c;

    if (!text || strlen(text) != 17U)
        return 0;
    for (i = 0; i < 6U; ++i) {
        octet = 0;
        for (digit = 0; digit < 2U; ++digit) {
            c = text[i * 3U + digit];
            octet <<= 4;
            if (c >= '0' && c <= '9')
                octet |= (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f')
                octet |= (unsigned)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                octet |= (unsigned)(c - 'A' + 10);
            else
                return 0;
        }
        if (i < 5U && text[i * 3U + 2U] != ':' && text[i * 3U + 2U] != '-')
            return 0;
        value[i] = (unsigned char)octet;
        if (octet != 0U)
            all_zero = 0U;
        if (octet != 0xffU)
            all_ones = 0U;
    }
    if (all_zero || all_ones || (value[0] & 1U))
        return 0;
    memcpy(out, value, sizeof(value));
    return 1;
}

static int parse_interface(const char *text, unsigned long *number)
{
    const char *p;
    unsigned long n;
    if (!text || strlen(text) < 4U || strlen(text) > IFACE_MAX_BYTES)
        return 0;
    if (tolower((unsigned char)text[0]) != 'l' ||
        tolower((unsigned char)text[1]) != 'a' ||
        tolower((unsigned char)text[2]) != 'n')
        return 0;
    p = text + 3;
    if (!isdigit((unsigned char)*p))
        return 0;
    n = 0;
    while (*p) {
        if (!isdigit((unsigned char)*p))
            return 0;
        n = n * 10UL + (unsigned long)(*p - '0');
        if (n > 99UL)
            return 0;
        ++p;
    }
    *number = n;
    return 1;
}

static int require_value(int argc, char **argv, int *index, const char **value)
{
    if (*index + 1 >= argc)
        return 0;
    ++*index;
    *value = argv[*index];
    return 1;
}

static int printable_value(const char *text, size_t minimum, size_t maximum)
{
    size_t i;
    size_t length;
    if (!text)
        return 0;
    length = strlen(text);
    if (length < minimum || length > maximum)
        return 0;
    for (i = 0; i < length; ++i)
        if (!isprint((unsigned char)text[i]) || text[i] == '\r' ||
            text[i] == '\n')
            return 0;
    return 1;
}

static int is_hex_key(const char *text)
{
    unsigned i;
    if (!text || strlen(text) != 64U)
        return 0;
    for (i = 0; i < 64U; ++i)
        if (!isxdigit((unsigned char)text[i]))
            return 0;
    return 1;
}

static int safe_command_path(const char *text)
{
    const char *p;
    if (!text || !*text || strlen(text) > WPA_PATH_MAX_BYTES)
        return 0;
    for (p = text; *p; ++p) {
        unsigned char ch = (unsigned char)*p;
        if (!isprint(ch) || ch == '"' || ch == '&' || ch == '|' ||
            ch == '<' || ch == '>' || ch == '\r' || ch == '\n')
            return 0;
    }
    return 1;
}

static int parse_options(int argc, char **argv, struct options *opt)
{
    int i;
    int have_ssid = 0;
    int have_iface = 0;
    const char *value;
    int dhcp_given;
    unsigned long ip_value = 0, mask_value = 0, gw_value = 0;

    memset(opt, 0, sizeof(*opt));
    strcpy(opt->device, DEFAULT_DEVICE);
    opt->timeout_seconds = DEFAULT_TIMEOUT_SECONDS;
    opt->poll_ms = DEFAULT_POLL_MS;
    opt->dhcp = DHCP_AUTO;
    opt->scan = 1;

    /* 0.19: no arguments at all is a request for help, not a usage error:
     * help text goes to stdout (so "ssidconnect | more" and redirection
     * work), as for /?.  Real usage errors still go to stderr. */
    if (argc < 2) {
        usage(stdout);
        return 1;
    }

    for (i = 1; i < argc; ++i) {
        if (option_equal(argv[i], "-?") || option_equal(argv[i], "-H") ||
            option_equal(argv[i], "-HELP") || ascii_equal(argv[i], "--HELP")) {
            usage(stdout);
            return 1;
        } else if (option_equal(argv[i], "-V") ||
                   option_equal(argv[i], "-VERSION") ||
                   ascii_equal(argv[i], "--VERSION")) {
            print_version(stdout);
            return 1;
        } else if (option_equal(argv[i], "-SSID")) {
            if (!require_value(argc, argv, &i, &value) ||
                strlen(value) < 1U || strlen(value) > SSID_MAX_BYTES) {
                fputs("SSIDCONNECT: -SSID must contain 1 through 32 bytes.\n", stderr);
                return -1;
            }
            strcpy(opt->ssid, value);
            have_ssid = 1;
        } else if (option_equal(argv[i], "-INT")) {
            if (!require_value(argc, argv, &i, &value) ||
                !parse_interface(value, &opt->iface_number)) {
                fputs("SSIDCONNECT: -INT must be lan0 through lan99.\n", stderr);
                return -1;
            }
            strcpy(opt->iface, value);
            have_iface = 1;
        } else if (option_equal(argv[i], "-BSSID")) {
            if (!require_value(argc, argv, &i, &value) ||
                !parse_bssid(value, opt->bssid)) {
                fputs("SSIDCONNECT: -BSSID must be six hex octets such as 48:91:d5:5f:32:a5.\n",
                      stderr);
                return -1;
            }
            opt->have_bssid = 1;
        } else if (option_equal(argv[i], "-SCAN")) {
            opt->list_mode = 1;
        } else if (option_equal(argv[i], "-STATUS")) {
            opt->status_mode = 1;
        } else if (option_equal(argv[i], "-DISC")) {
            opt->disconnect_mode = 1;
        } else if (option_equal(argv[i], "-RADIO")) {
            if (!require_value(argc, argv, &i, &value)) {
                fputs("SSIDCONNECT: /RADIO requires on or off.\n", stderr);
                return -1;
            }
            if (ascii_equal(value, "on")) opt->radio = RADIO_ON;
            else if (ascii_equal(value, "off")) opt->radio = RADIO_OFF;
            else {
                fputs("SSIDCONNECT: /RADIO requires on or off.\n", stderr);
                return -1;
            }
        } else if (option_equal(argv[i], "-DEV")) {
            if (!require_value(argc, argv, &i, &value) || !*value ||
                strlen(value) > DEVICE_MAX_BYTES) {
                fputs("SSIDCONNECT: invalid -DEV value.\n", stderr);
                return -1;
            }
            strcpy(opt->device, value);
        } else if (option_equal(argv[i], "-TIMEOUT")) {
            if (!require_value(argc, argv, &i, &value) ||
                !parse_unsigned(value, 1UL, 600UL, &opt->timeout_seconds)) {
                fputs("SSIDCONNECT: -TIMEOUT must be 1 through 600 seconds.\n", stderr);
                return -1;
            }
        } else if (option_equal(argv[i], "-POLL")) {
            if (!require_value(argc, argv, &i, &value) ||
                !parse_unsigned(value, 50UL, 5000UL, &opt->poll_ms)) {
                fputs("SSIDCONNECT: -POLL must be 50 through 5000 milliseconds.\n", stderr);
                return -1;
            }
        } else if (option_equal(argv[i], "-DHCP")) {
            if (!require_value(argc, argv, &i, &value)) {
                fputs("SSIDCONNECT: -DHCP requires a value.\n", stderr);
                return -1;
            }
            if (ascii_equal(value, "auto")) opt->dhcp = DHCP_AUTO;
            else if (ascii_equal(value, "dhclient")) opt->dhcp = DHCP_DHCLIENT;
            else if (ascii_equal(value, "dhcpstrt")) opt->dhcp = DHCP_DHCPSTRT;
            else if (ascii_equal(value, "none")) opt->dhcp = DHCP_NONE;
            else {
                fputs("SSIDCONNECT: -DHCP must be auto, dhclient, dhcpstrt, or none.\n", stderr);
                return -1;
            }
            opt->dhcp_explicit = 1;
        } else if (option_equal(argv[i], "-WPA")) {
            if (!require_value(argc, argv, &i, &value)) {
                fputs("SSIDCONNECT: /WPA requires auto, wpa, wpa2, wpa3, or transition.\n",
                      stderr);
                return -1;
            }
            if (ascii_equal(value, "auto")) opt->wpa = WPA_MODE_AUTO;
            else if (ascii_equal(value, "wpa")) opt->wpa = WPA_MODE_WPA;
            else if (ascii_equal(value, "wpa2")) opt->wpa = WPA_MODE_WPA2;
            else if (ascii_equal(value, "wpa3")) opt->wpa = WPA_MODE_WPA3;
            else if (ascii_equal(value, "transition"))
                opt->wpa = WPA_MODE_TRANSITION;
            else {
                fputs("SSIDCONNECT: /WPA requires auto, wpa, wpa2, wpa3, or transition.\n",
                      stderr);
                return -1;
            }
        } else if (option_equal(argv[i], "-PSK")) {
            if (!require_value(argc, argv, &i, &value) ||
                !printable_value(value, 8U, WPA_SECRET_MAX_BYTES) ||
                (strlen(value) == 64U && !is_hex_key(value))) {
                fputs("SSIDCONNECT: /PSK must be 8-63 printable characters or 64 hexadecimal digits.\n",
                      stderr);
                return -1;
            }
            strcpy(opt->psk, value);
        } else if (option_equal(argv[i], "-SAE")) {
            if (!require_value(argc, argv, &i, &value) ||
                !printable_value(value, 1U, 63U)) {
                fputs("SSIDCONNECT: /SAE must contain 1-63 printable characters.\n",
                      stderr);
                return -1;
            }
            strcpy(opt->sae, value);
        } else if (option_equal(argv[i], "-CCMP")) {
            opt->cipher_ccmp = 1;
        } else if (option_equal(argv[i], "-TKIP")) {
            opt->cipher_tkip = 1;
        } else if (option_equal(argv[i], "-PMF")) {
            if (!require_value(argc, argv, &i, &value)) {
                fputs("SSIDCONNECT: /PMF requires disabled, optional, or required.\n",
                      stderr);
                return -1;
            }
            if (ascii_equal(value, "disabled")) opt->pmf = PMF_DISABLED;
            else if (ascii_equal(value, "optional")) opt->pmf = PMF_OPTIONAL;
            else if (ascii_equal(value, "required")) opt->pmf = PMF_REQUIRED;
            else {
                fputs("SSIDCONNECT: /PMF requires disabled, optional, or required.\n",
                      stderr);
                return -1;
            }
        } else if (option_equal(argv[i], "-IP")) {
            if (!require_value(argc, argv, &i, &value) ||
                !parse_ipv4(value, &ip_value, opt->ip)) {
                fputs("SSIDCONNECT: /IP requires an IPv4 address a.b.c.d.\n",
                      stderr);
                return -1;
            }
        } else if (option_equal(argv[i], "-NETMASK") ||
                   option_equal(argv[i], "-MASK")) {
            if (!require_value(argc, argv, &i, &value) ||
                !parse_ipv4(value, &mask_value, opt->netmask)) {
                fputs("SSIDCONNECT: /NETMASK requires an IPv4 netmask a.b.c.d.\n",
                      stderr);
                return -1;
            }
        } else if (option_equal(argv[i], "-GATEWAY") ||
                   option_equal(argv[i], "-GW")) {
            if (!require_value(argc, argv, &i, &value) ||
                !parse_ipv4(value, &gw_value, opt->gateway)) {
                fputs("SSIDCONNECT: /GATEWAY requires an IPv4 address a.b.c.d.\n",
                      stderr);
                return -1;
            }
        } else if (option_equal(argv[i], "-NAMESERVER") ||
                   option_equal(argv[i], "-DNS")) {
            unsigned long dns_value;
            if (opt->ndns >= 3U) {
                fputs("SSIDCONNECT: at most 3 /NAMESERVER options.\n", stderr);
                return -1;
            }
            if (!require_value(argc, argv, &i, &value) ||
                !parse_ipv4(value, &dns_value, opt->dns[opt->ndns]) ||
                dns_value == 0UL || (dns_value >> 24) >= 224UL) {
                fputs("SSIDCONNECT: /NAMESERVER requires a unicast IPv4 address a.b.c.d.\n",
                      stderr);
                return -1;
            }
            ++opt->ndns;
        } else if (option_equal(argv[i], "-HIDDEN")) {
            opt->hidden_ssid = 1;
        } else if (option_equal(argv[i], "-WPACONF")) {
            if (!require_value(argc, argv, &i, &value) ||
                !safe_command_path(value)) {
                fputs("SSIDCONNECT: /WPACONF requires a safe existing file path.\n",
                      stderr);
                return -1;
            }
            strcpy(opt->wpa_conf, value);
            opt->wpa_conf_existing = 1;
        } else if (option_equal(argv[i], "-KEEPCONF")) {
            opt->keep_conf = 1;
        } else if (option_equal(argv[i], "-IWPA")) {
            opt->iwpa = 1;
        } else if (option_equal(argv[i], "-NOSCAN")) {
            opt->scan = 0;
        } else if (option_equal(argv[i], "-SD")) {
            opt->stop_delete = 1;
        } else if (option_equal(argv[i], "-QUIET")) {
            opt->quiet = 1;
        } else {
            fprintf(stderr, "SSIDCONNECT: unknown option: %s\n", argv[i]);
            return -1;
        }
    }

    /* 0.20: /IP and /NETMASK select a static address.  They count as a
     * /DHCP choice for the mode checks below (so /SCAN, /STATUS, /DISC and
     * /RADIO off refuse them) and cannot be combined with a real /DHCP
     * launcher. */
    dhcp_given = opt->dhcp_explicit;
    /* 0.21: gateway and name servers belong to the static address */
    if ((opt->gateway[0] || opt->ndns) && !opt->ip[0]) {
        fputs("SSIDCONNECT: /GATEWAY and /NAMESERVER require /IP and /NETMASK.\n",
              stderr);
        return -1;
    }
    if (opt->ip[0] || opt->netmask[0]) {
        unsigned long inv = ~mask_value & 0xFFFFFFFFUL;
        unsigned long host = ip_value & inv;
        if (!opt->ip[0] || !opt->netmask[0]) {
            fputs("SSIDCONNECT: /IP and /NETMASK must be given together.\n",
                  stderr);
            return -1;
        }
        if (dhcp_given && opt->dhcp != DHCP_NONE) {
            fputs("SSIDCONNECT: /IP cannot be combined with /DHCP auto, dhclient, or dhcpstrt.\n",
                  stderr);
            return -1;
        }
        /* contiguous mask, not 0.0.0.0, not 255.255.255.255 */
        if (mask_value == 0UL || mask_value == 0xFFFFFFFFUL ||
            ((inv + 1UL) & inv) != 0UL) {
            fputs("SSIDCONNECT: /NETMASK must be a contiguous netmask such as 255.255.255.0.\n",
                  stderr);
            return -1;
        }
        if (ip_value == 0UL || (ip_value >> 24) == 127UL ||
            (ip_value >> 24) >= 224UL || host == 0UL || host == inv) {
            fputs("SSIDCONNECT: /IP must be a unicast host address (not the network or broadcast address of /NETMASK).\n",
                  stderr);
            return -1;
        }
        if (opt->gateway[0]) {
            unsigned long gh = gw_value & inv;
            if ((gw_value & mask_value) != (ip_value & mask_value) ||
                gh == 0UL || gh == inv || gw_value == ip_value) {
                fputs("SSIDCONNECT: /GATEWAY must be another host address in the /IP subnet.\n",
                      stderr);
                return -1;
            }
        }
        opt->dhcp = DHCP_STATIC;
        opt->dhcp_explicit = 1;
    }

    /* 0.18: /STATUS only reads; /INT, /DEV and /QUIET are the only options
     * it shares with the other modes. */
    if (opt->status_mode) {
        if (opt->list_mode || opt->disconnect_mode || have_ssid ||
            opt->radio != RADIO_KEEP || opt->dhcp_explicit || !opt->scan ||
            opt->wpa != WPA_MODE_NONE || opt->wpa_conf_existing ||
            opt->psk[0] || opt->sae[0] || opt->cipher_ccmp ||
            opt->cipher_tkip || opt->pmf != PMF_DEFAULT ||
            opt->hidden_ssid || opt->have_bssid || opt->keep_conf ||
            opt->iwpa || opt->stop_delete) {
            fputs("SSIDCONNECT: /STATUS cannot be combined with /SSID, /SCAN, /DISC, /RADIO, /SD, /DHCP, /NOSCAN, /BSSID, or WPA options.\n",
                  stderr);
            return -1;
        }
        return 0;
    }

    /* 0.16: /RADIO off is its own mode, like /DISC without the SSID check;
     * /RADIO on runs alone or in front of a connect or /SCAN. */
    if (opt->radio == RADIO_OFF) {
        if (opt->list_mode || opt->disconnect_mode || have_ssid ||
            opt->dhcp_explicit || !opt->scan ||
            opt->wpa != WPA_MODE_NONE || opt->wpa_conf_existing ||
            opt->psk[0] || opt->sae[0] || opt->cipher_ccmp ||
            opt->cipher_tkip || opt->pmf != PMF_DEFAULT ||
            opt->hidden_ssid || opt->have_bssid || opt->keep_conf ||
            opt->iwpa) {
            fputs("SSIDCONNECT: /RADIO off cannot be combined with /SSID, /SCAN, /DISC, /DHCP, /NOSCAN, /BSSID, or WPA options.\n",
                  stderr);
            return -1;
        }
        if (have_iface != opt->stop_delete) {
            fputs("SSIDCONNECT: with /RADIO off, /INT and /SD must be supplied together.\n",
                  stderr);
            return -1;
        }
        return 0;
    }
    if (opt->radio == RADIO_ON) {
        if (opt->disconnect_mode) {
            fputs("SSIDCONNECT: /RADIO on cannot be combined with /DISC.\n",
                  stderr);
            return -1;
        }
        if (!opt->list_mode && !have_ssid && !have_iface &&
            !opt->dhcp_explicit && opt->scan &&
            opt->wpa == WPA_MODE_NONE && !opt->wpa_conf_existing &&
            !opt->psk[0] && !opt->sae[0] && !opt->cipher_ccmp &&
            !opt->cipher_tkip && opt->pmf == PMF_DEFAULT &&
            !opt->hidden_ssid && !opt->have_bssid && !opt->keep_conf &&
            !opt->iwpa && !opt->stop_delete) {
            opt->radio_only = 1;
            return 0;
        }
    }

    if (opt->list_mode) {
        if (have_ssid || have_iface || opt->disconnect_mode ||
            opt->stop_delete || opt->wpa != WPA_MODE_NONE ||
            opt->wpa_conf_existing || opt->psk[0] || opt->sae[0] ||
            opt->cipher_ccmp || opt->cipher_tkip ||
            opt->pmf != PMF_DEFAULT || opt->hidden_ssid ||
            opt->have_bssid || opt->keep_conf || opt->iwpa ||
            opt->dhcp == DHCP_STATIC) {
            fputs("SSIDCONNECT: /SCAN cannot be combined with connection, disconnect, /IP, or WPA options.\n",
                  stderr);
            return -1;
        }
        return 0;
    }

    if (opt->disconnect_mode) {
        if (!have_ssid) {
            fputs("SSIDCONNECT: /DISC requires /SSID.\n", stderr);
            return -1;
        }
        if (have_iface != opt->stop_delete) {
            fputs("SSIDCONNECT: with /DISC, /INT and /SD must be supplied together.\n",
                  stderr);
            return -1;
        }
        if (opt->dhcp_explicit || !opt->scan ||
            opt->wpa != WPA_MODE_NONE || opt->wpa_conf_existing ||
            opt->psk[0] || opt->sae[0] || opt->cipher_ccmp ||
            opt->cipher_tkip || opt->pmf != PMF_DEFAULT ||
            opt->hidden_ssid || opt->have_bssid || opt->keep_conf ||
            opt->iwpa) {
            fputs("SSIDCONNECT: /DISC cannot be used with /DHCP, /NOSCAN, /BSSID, /KEEPCONF, or WPA options.\n",
                  stderr);
            return -1;
        }
        return 0;
    }

    /* 0.11: with /WPACONF the SSID is in the configuration file; it is
     * read from there (see conf_network_info()). */
    if (!have_ssid && opt->wpa_conf_existing)
        opt->ssid_from_conf = 1;
    else if (!have_ssid || !have_iface) {
        fputs("SSIDCONNECT: -INT and -SSID are required (-SSID may be omitted with -WPACONF).\n",
              stderr);
        usage(stderr);
        return -1;
    }
    if (!have_iface) {
        fputs("SSIDCONNECT: -INT is required.\n", stderr);
        usage(stderr);
        return -1;
    }
    if (opt->iwpa) {
        /* 0.12: the driver's supplicant does WPA2-PSK with CCMP only. */
        if (opt->wpa_conf_existing || opt->keep_conf) {
            fputs("SSIDCONNECT: /IWPA does not use a supplicant configuration (/WPACONF, /KEEPCONF).\n",
                  stderr);
            return -1;
        }
        if (opt->sae[0]) {              /* 0.15: WPA3-Personal (SAE) */
            if (opt->psk[0]) {
                fputs("SSIDCONNECT: /IWPA takes /SAE (WPA3) or /PSK (WPA2), not both.\n",
                      stderr);
                return -1;
            }
            if (opt->wpa != WPA_MODE_NONE && opt->wpa != WPA_MODE_WPA3) {
                fputs("SSIDCONNECT: /IWPA with /SAE is WPA3 (/WPA wpa3 or omitted).\n",
                      stderr);
                return -1;
            }
            if (opt->cipher_tkip || opt->hidden_ssid ||
                (opt->pmf != PMF_DEFAULT && opt->pmf != PMF_REQUIRED)) {
                fputs("SSIDCONNECT: /IWPA with /SAE cannot be combined with /TKIP, /HIDDEN, or /PMF optional.\n",
                      stderr);
                return -1;
            }
            if (strlen(opt->sae) > 128U) {
                fputs("SSIDCONNECT: the /IWPA SAE password is at most 128 characters.\n",
                      stderr);
                return -1;
            }
            opt->wpa = WPA_MODE_WPA3;
        } else {
            if (opt->wpa != WPA_MODE_NONE && opt->wpa != WPA_MODE_WPA2 &&
                opt->wpa != WPA_MODE_AUTO) {
                fputs("SSIDCONNECT: /IWPA supports WPA2-PSK (/WPA wpa2 or auto) or WPA3 (/SAE).\n",
                      stderr);
                return -1;
            }
            if (opt->cipher_tkip || opt->pmf == PMF_REQUIRED ||
                opt->hidden_ssid) {
                fputs("SSIDCONNECT: /IWPA cannot be combined with /TKIP, /PMF required, or /HIDDEN.\n",
                      stderr);
                return -1;
            }
            if (!opt->psk[0]) {
                fputs("SSIDCONNECT: /IWPA requires /PSK or /SAE.\n", stderr);
                return -1;
            }
            opt->wpa = WPA_MODE_WPA2;
        }
    }
    if (opt->wpa_conf_existing) {
        if (opt->wpa != WPA_MODE_NONE || opt->psk[0] || opt->sae[0] ||
            opt->cipher_ccmp || opt->cipher_tkip ||
            opt->pmf != PMF_DEFAULT || opt->hidden_ssid) {
            fputs("SSIDCONNECT: /WPACONF cannot be combined with generated WPA options.\n",
                  stderr);
            return -1;
        }
        if (!opt->scan) {
            fputs("SSIDCONNECT: /NOSCAN is not used with /WPACONF.\n", stderr);
            return -1;
        }
    } else if (opt->wpa != WPA_MODE_NONE) {
        if (!printable_value(opt->ssid, 1U, SSID_MAX_BYTES)) {
            fputs("SSIDCONNECT: generated WPA configurations require a printable SSID.\n",
                  stderr);
            return -1;
        }
        if (!opt->scan) {
            fputs("SSIDCONNECT: /NOSCAN is not used with /WPA.\n", stderr);
            return -1;
        }
        if ((opt->wpa == WPA_MODE_WPA || opt->wpa == WPA_MODE_WPA2 ||
             opt->wpa == WPA_MODE_AUTO ||
             opt->wpa == WPA_MODE_TRANSITION) && !opt->psk[0]) {
            fputs("SSIDCONNECT: this /WPA mode requires /PSK.\n", stderr);
            return -1;
        }
        if (opt->wpa == WPA_MODE_WPA3 && !opt->sae[0] && !opt->psk[0]) {
            fputs("SSIDCONNECT: /WPA wpa3 requires /SAE or /PSK.\n", stderr);
            return -1;
        }
        if ((opt->wpa == WPA_MODE_WPA || opt->wpa == WPA_MODE_WPA2 ||
             opt->wpa == WPA_MODE_AUTO) && opt->sae[0]) {
            fputs("SSIDCONNECT: /SAE is only valid with wpa3 or transition mode.\n",
                  stderr);
            return -1;
        }
        if ((opt->wpa == WPA_MODE_WPA3 ||
             opt->wpa == WPA_MODE_TRANSITION) && opt->cipher_tkip) {
            fputs("SSIDCONNECT: WPA3 and transition modes do not permit /TKIP.\n",
                  stderr);
            return -1;
        }
        if (opt->wpa == WPA_MODE_WPA3 &&
            opt->pmf != PMF_DEFAULT && opt->pmf != PMF_REQUIRED) {
            fputs("SSIDCONNECT: WPA3 requires /PMF required.\n", stderr);
            return -1;
        }
        if (opt->wpa == WPA_MODE_TRANSITION &&
            opt->pmf != PMF_DEFAULT && opt->pmf != PMF_OPTIONAL) {
            fputs("SSIDCONNECT: transition mode requires /PMF optional.\n",
                  stderr);
            return -1;
        }
        if ((opt->wpa == WPA_MODE_WPA3 ||
             opt->wpa == WPA_MODE_TRANSITION) && !opt->sae[0] &&
            is_hex_key(opt->psk)) {
            fputs("SSIDCONNECT: a 64-digit raw PSK cannot be an SAE password; supply /SAE.\n",
                  stderr);
            return -1;
        }
    } else if (opt->psk[0] || opt->sae[0] || opt->cipher_ccmp ||
               opt->cipher_tkip || opt->pmf != PMF_DEFAULT ||
               opt->hidden_ssid) {
        fputs("SSIDCONNECT: /PSK, /SAE, cipher, /PMF, and /HIDDEN require /WPA.\n",
              stderr);
        return -1;
    }
    if (opt->keep_conf && opt->wpa == WPA_MODE_NONE) {
        fputs("SSIDCONNECT: /KEEPCONF applies to a generated configuration; use it with /WPA. A /WPACONF file is never deleted.\n",
              stderr);
        return -1;
    }
    if (opt->dhcp == DHCP_STATIC) {
        /* 0.20: the static path always runs the /SD cleanup first */
        opt->stop_delete = 1;
        return 0;
    }
    if (opt->stop_delete &&
        (opt->dhcp == DHCP_DHCLIENT || opt->dhcp == DHCP_NONE)) {
        fputs("SSIDCONNECT: -SD requires DHCPSTRT; do not combine it with -DHCP dhclient or none.\n",
              stderr);
        return -1;
    }
    if (opt->stop_delete)
        opt->dhcp = DHCP_DHCPSTRT;
    return 0;
}

static int write_config_string(FILE *file, const char *name,
                               const char *value)
{
    const unsigned char *p = (const unsigned char *)value;
    if (fprintf(file, "    %s=\"", name) < 0)
        return 0;
    while (*p) {
        if (*p == '\\' || *p == '"')
            if (fputc('\\', file) == EOF)
                return 0;
        if (fputc(*p++, file) == EOF)
            return 0;
    }
    return fputs("\"\n", file) != EOF;
}

static const char *wpa_mode_label(enum wpa_mode mode)
{
    switch (mode) {
    case WPA_MODE_WPA: return "WPA";
    case WPA_MODE_WPA2: return "WPA2";
    case WPA_MODE_WPA3: return "WPA3-SAE";
    case WPA_MODE_TRANSITION: return "WPA2/WPA3 transition";
    default: return "WPA/WPA2 auto";
    }
}

static int write_generated_wpa_config(const struct options *opt,
                                      const char *path)
{
    FILE *file;
    const char *pairwise;
    const char *sae_password;
    int pmf = -1;

    file = fopen(path, "w");
    if (!file)
        return 0;
    if (fputs("# Temporary configuration generated by SSIDCONNECT\n"
              "ap_scan=2\n"
              "update_config=0\n"
              "network={\n", file) == EOF ||
        !write_config_string(file, "ssid", opt->ssid)) {
        fclose(file);
        remove(path);
        return 0;
    }
    if (opt->hidden_ssid && fputs("    scan_ssid=1\n", file) == EOF)
        goto failed;

    if (opt->cipher_ccmp || opt->cipher_tkip) {
        if (opt->cipher_ccmp && opt->cipher_tkip)
            pairwise = "CCMP TKIP";
        else if (opt->cipher_tkip)
            pairwise = "TKIP";
        else
            pairwise = "CCMP";
    } else if (opt->wpa == WPA_MODE_WPA)
        pairwise = "TKIP";
    else if (opt->wpa == WPA_MODE_AUTO)
        pairwise = "CCMP TKIP";
    else
        pairwise = "CCMP";

    switch (opt->wpa) {
    case WPA_MODE_WPA:
        if (fputs("    key_mgmt=WPA-PSK\n    proto=WPA\n", file) == EOF)
            goto failed;
        break;
    case WPA_MODE_WPA2:
        if (fputs("    key_mgmt=WPA-PSK\n    proto=RSN\n", file) == EOF)
            goto failed;
        break;
    case WPA_MODE_WPA3:
        if (fputs("    key_mgmt=SAE\n    proto=RSN\n", file) == EOF)
            goto failed;
        pmf = 2;
        break;
    case WPA_MODE_TRANSITION:
        if (fputs("    key_mgmt=WPA-PSK SAE\n    proto=RSN\n", file) == EOF)
            goto failed;
        pmf = 1;
        break;
    default:
        if (fputs("    key_mgmt=WPA-PSK\n    proto=WPA RSN\n", file) == EOF)
            goto failed;
        break;
    }
    if (fprintf(file, "    pairwise=%s\n    group=%s\n",
                pairwise, pairwise) < 0)
        goto failed;

    if (opt->pmf == PMF_DISABLED) pmf = 0;
    else if (opt->pmf == PMF_OPTIONAL) pmf = 1;
    else if (opt->pmf == PMF_REQUIRED) pmf = 2;
    if (pmf >= 0 && fprintf(file, "    ieee80211w=%d\n", pmf) < 0)
        goto failed;

    if (opt->wpa != WPA_MODE_WPA3) {
        if (is_hex_key(opt->psk)) {
            if (fprintf(file, "    psk=%s\n", opt->psk) < 0)
                goto failed;
        } else if (!write_config_string(file, "psk", opt->psk))
            goto failed;
    }
    if (opt->wpa == WPA_MODE_WPA3 ||
        opt->wpa == WPA_MODE_TRANSITION) {
        sae_password = opt->sae[0] ? opt->sae : opt->psk;
        if (!write_config_string(file, "sae_password", sae_password))
            goto failed;
    }
    if (fputs("}\n", file) == EOF || fclose(file) != 0) {
        remove(path);
        return 0;
    }
    return 1;

failed:
    fclose(file);
    remove(path);
    return 0;
}

static int prepare_wpa_config(const struct options *opt, char *path,
                              int *temporary)
{
    FILE *file;
    const char *directory;
    unsigned attempt;
    unsigned long stamp;
    if (opt->wpa_conf_existing) {
        file = fopen(opt->wpa_conf, "r");
        if (!file)
            return 0;
        fclose(file);
        strcpy(path, opt->wpa_conf);
        *temporary = 0;
        return 1;
    }
    directory = getenv("TMP");
    if (!directory || !*directory)
        directory = getenv("TEMP");
    if (!directory || !*directory)
        directory = ".";
    if (!safe_command_path(directory) || strlen(directory) > 210U)
        return 0;
    stamp = (unsigned long)time(NULL) ^ (unsigned long)clock();
    for (attempt = 0; attempt < 100U; ++attempt) {
#if defined(__OS2__)
        sprintf(path, "%s\\SC%08lx%02u.CFG", directory, stamp, attempt);
#else
        sprintf(path, "%s/SC%08lx%02u.CFG", directory, stamp, attempt);
#endif
        file = fopen(path, "r");
        if (!file)
            break;
        fclose(file);
    }
    if (attempt == 100U || !safe_command_path(path))
        return 0;
    *temporary = 1;
    return write_generated_wpa_config(opt, path);
}

/* 0.14: which DHCP client SSIDCONNECT started on an interface.  /SD used to
 * stop only DHCPSTRT's monitor (dhcpmon -r / -t); a DHCLIENT.EXE started by
 * an earlier connect kept running.  The client is recorded in
 * %ETC%\SCD_lanN.DHC (else %TMP%, %TEMP%, current directory) when it is
 * started, and /SD stops the recorded one.  With no record (a client
 * started by hand or by an older SSIDCONNECT) /SD stops both. */
#define DHCP_REC_NONE      0
#define DHCP_REC_DHCLIENT  1
#define DHCP_REC_DHCPSTRT  2

static int dhcp_record_path(const char *iface, char *path, size_t size)
{
    const char *directory = getenv("ETC");
    if (!directory || !*directory)
        directory = getenv("TMP");
    if (!directory || !*directory)
        directory = getenv("TEMP");
    if (!directory || !*directory)
        directory = ".";
    if (strlen(directory) + 16U > size)
        return 0;
#if defined(__OS2__)
    sprintf(path, "%s\\SCD_%.5s.DHC", directory, iface);
#else
    sprintf(path, "%s/SCD_%.5s.DHC", directory, iface);
#endif
    return 1;
}

static int dhcp_record_read(const char *iface)
{
    char path[280];
    char line[32];
    FILE *file;
    int rec = DHCP_REC_NONE;
    if (!dhcp_record_path(iface, path, sizeof(path)))
        return DHCP_REC_NONE;
    file = fopen(path, "r");
    if (!file)
        return DHCP_REC_NONE;
    if (fgets(line, sizeof(line), file)) {
        if (ascii_prefix(line, "DHCLIENT"))
            rec = DHCP_REC_DHCLIENT;
        else if (ascii_prefix(line, "DHCPSTRT"))
            rec = DHCP_REC_DHCPSTRT;
    }
    fclose(file);
    return rec;
}

static void dhcp_record_write(const char *iface, int rec, int quiet)
{
    char path[280];
    FILE *file;
    if (!dhcp_record_path(iface, path, sizeof(path)))
        return;
    if (rec == DHCP_REC_NONE) {
        remove(path);
        return;
    }
    file = fopen(path, "w");
    if (!file) {
        if (!quiet)
            fprintf(stderr,
                    "SSIDCONNECT: warning: cannot record the DHCP client in %s; /SD will stop both clients.\n",
                    path);
        return;
    }
    fprintf(file, "%s\n", rec == DHCP_REC_DHCLIENT ? "DHCLIENT" : "DHCPSTRT");
    fclose(file);
}

/* The release commands /SD runs for iface: for a recorded client its own
 * (dhclient -r lanN, or dhcpmon -r then dhcpmon -t); with no record, every
 * one whose program is installed (have_dhclient/have_dhcpmon).  Returns
 * the number of commands, 0 when a needed program is missing (*missing). */
static unsigned dhcp_release_commands(const char *iface, int rec,
                                      int have_dhclient, int have_dhcpmon,
                                      char cmds[3][64],
                                      const char **missing)
{
    unsigned n = 0;
    int use_dhclient = rec == DHCP_REC_DHCLIENT ||
                       (rec == DHCP_REC_NONE && have_dhclient);
    int use_dhcpmon = rec == DHCP_REC_DHCPSTRT ||
                      (rec == DHCP_REC_NONE && have_dhcpmon);
    *missing = NULL;
    if (rec == DHCP_REC_DHCLIENT && !have_dhclient) {
        *missing = "DHCLIENT.EXE";
        return 0;
    }
    if ((rec == DHCP_REC_DHCPSTRT && !have_dhcpmon) ||
        (rec == DHCP_REC_NONE && !have_dhclient && !have_dhcpmon)) {
        *missing = "DHCPMON.EXE";
        return 0;
    }
    if (use_dhclient)
        sprintf(cmds[n++], "dhclient -r %.16s", iface);
    if (use_dhcpmon) {
        strcpy(cmds[n++], "dhcpmon -r");
        strcpy(cmds[n++], "dhcpmon -t");
    }
    return n;
}

static const char *dhcp_record_name(int rec)
{
    return rec == DHCP_REC_DHCLIENT ? "DHCLIENT.EXE" :
           rec == DHCP_REC_DHCPSTRT ? "DHCPSTRT.EXE" :
                                      "unknown (none recorded)";
}

/* 0.18: /STATUS helpers that need no OS/2 services. */

/* Next whitespace-separated word of *p; 0 at the end of the text. */
static int next_token(const char **p, char *token, size_t size)
{
    const char *s = *p;
    size_t n = 0;
    while (*s && isspace((unsigned char)*s))
        ++s;
    if (!*s) {
        *p = s;
        return 0;
    }
    while (*s && !isspace((unsigned char)*s)) {
        if (n + 1U < size)
            token[n++] = *s;
        ++s;
    }
    token[n] = 0;
    *p = s;
    return 1;
}

/* Exactly a.b.c.d, each part 0 through 255, ending at white space or the end
 * of the text.  The address is returned with a in the high byte. */
static int parse_dotted_quad(const char *text, unsigned long *value)
{
    unsigned a, b, c, d;
    int used = 0;
    if (sscanf(text, "%u.%u.%u.%u%n", &a, &b, &c, &d, &used) != 4)
        return 0;
    if (a > 255U || b > 255U || c > 255U || d > 255U)
        return 0;
    if (text[used] && !isspace((unsigned char)text[used]))
        return 0;
    *value = ((unsigned long)a << 24) | ((unsigned long)b << 16) |
             ((unsigned long)c << 8) | (unsigned long)d;
    return 1;
}

static void format_quad(char out[16], unsigned long value)
{
    sprintf(out, "%lu.%lu.%lu.%lu", (value >> 24) & 255UL,
            (value >> 16) & 255UL, (value >> 8) & 255UL, value & 255UL);
}

/* 0.18: the address lines of "netstat -a" on OS/2, one per address:
 *   addr 192.168.4.42 Interface 0 mask 0xfffffc00 broadcast 192.168.7.255
 * followed by "Multicast addrs:" lines, which are skipped.  The loopback
 * (127.x.x.x) and 0.0.0.0 never count.  Interface N is the number of lanN.
 *
 * Returns 1 and the address of Interface wanted; else 2 and the address when
 * the output holds exactly one other address (its interface number in
 * *found); else 0.  mask is empty when the line has no readable mask. */
static int parse_netstat_addr(const char *text, unsigned long wanted,
                              char ip[16], char mask[16],
                              unsigned long *found)
{
    const char *line = text;
    unsigned long other_if = 0;
    unsigned long other_value = 0;
    unsigned long other_mask = 0;
    int other_have_mask = 0;
    int others = 0;

    ip[0] = 0;
    mask[0] = 0;
    *found = wanted;
    while (*line) {
        const char *end = line;
        const char *p;
        char copy[256];
        char token[64];
        size_t n;
        unsigned long value = 0;
        unsigned long netmask = 0;
        unsigned long interface_number = 0;
        int have_if = 0;
        int have_mask = 0;

        while (*end && *end != '\n')
            ++end;
        n = (size_t)(end - line);
        if (n >= sizeof(copy))
            n = sizeof(copy) - 1U;
        memcpy(copy, line, n);
        copy[n] = 0;
        line = *end ? end + 1 : end;

        p = copy;
        if (!next_token(&p, token, sizeof(token)) ||
            !ascii_equal(token, "addr"))
            continue;
        if (!next_token(&p, token, sizeof(token)) ||
            !parse_dotted_quad(token, &value) || value == 0UL ||
            (value >> 24) == 127UL)
            continue;
        while (next_token(&p, token, sizeof(token))) {
            if (ascii_equal(token, "Interface") &&
                next_token(&p, token, sizeof(token)) &&
                token[0] >= '0' && token[0] <= '9') {
                interface_number = strtoul(token, NULL, 10);
                have_if = 1;
            } else if (ascii_equal(token, "mask") &&
                       next_token(&p, token, sizeof(token))) {
                if (ascii_prefix(token, "0x") && strlen(token) <= 10U) {
                    netmask = strtoul(token, NULL, 16);
                    have_mask = 1;
                } else if (parse_dotted_quad(token, &netmask)) {
                    have_mask = 1;
                }
            }
        }
        if (!have_if)
            continue;
        if (interface_number == wanted) {
            format_quad(ip, value);
            if (have_mask)
                format_quad(mask, netmask);
            return 1;
        }
        if (++others == 1) {
            other_value = value;
            other_if = interface_number;
            other_mask = netmask;
            other_have_mask = have_mask;
        }
    }
    if (others == 1) {
        format_quad(ip, other_value);
        if (other_have_mask)
            format_quad(mask, other_mask);
        *found = other_if;
        return 2;
    }
    return 0;
}

/* The first line of text without its line end, for a one-line message. */
static void first_line(const char *text, char *out, size_t size)
{
    size_t n = 0;
    while (*text && isspace((unsigned char)*text))
        ++text;
    while (*text && *text != '\r' && *text != '\n' && n + 1U < size)
        out[n++] = *text++;
    out[n] = 0;
}

#if defined(__OS2__)

static int platform_open_driver(const char *device, DRIVER_HANDLE *handle,
                                unsigned long *os2_rc)
{
    ULONG action = 0;
    ULONG mode = OPEN_ACCESS_READWRITE | OPEN_SHARE_DENYNONE;
    APIRET rc = DosOpen((PSZ)device, handle, &action, 0, FILE_NORMAL,
                        OPEN_ACTION_OPEN_IF_EXISTS | OPEN_ACTION_FAIL_IF_NEW,
                        mode, NULL);
    *os2_rc = (unsigned long)rc;
    return rc == NO_ERROR;
}

static void platform_close_driver(DRIVER_HANDLE handle)
{
    DosClose(handle);
}

static int platform_oid_ex(DRIVER_HANDLE handle, unsigned long function,
                           uint32_t oid, void *data, unsigned long data_length,
                           unsigned long *data_actual,
                           struct oid_error *error)
{
    ULONG parameters[4];
    ULONG parameter_length = sizeof(parameters);
    ULONG returned_length = (ULONG)data_length;
    APIRET rc;

    memset(parameters, 0, sizeof(parameters));
    parameters[0] = (ULONG)oid;
    parameters[1] = (ULONG)data_length;
    rc = DosDevIOCtl(handle, (ULONG)GENMAC_CATEGORY, (ULONG)function,
                     parameters, sizeof(parameters), &parameter_length,
                     data, (ULONG)data_length, &returned_length);
    error->os2_rc = (unsigned long)rc;
    error->ndis_status = (uint32_t)parameters[3];
    if (data_actual)
        *data_actual = (unsigned long)returned_length;
    return rc == NO_ERROR && parameters[3] == 0;
}

static int platform_oid(DRIVER_HANDLE handle, unsigned long function,
                        uint32_t oid, void *data, unsigned long data_length,
                        struct oid_error *error)
{
    return platform_oid_ex(handle, function, oid, data, data_length, NULL,
                           error);
}

static void platform_sleep(unsigned long milliseconds)
{
    DosSleep((ULONG)milliseconds);
}

static int find_program(const char *name, char *path, unsigned long path_size)
{
    APIRET rc = DosSearchPath(SEARCH_CUR_DIRECTORY | SEARCH_ENVIRONMENT |
                              SEARCH_IGNORENETERRS,
                              (PSZ)"PATH", (PSZ)name, (PBYTE)path,
                              (ULONG)path_size);
    return rc == NO_ERROR;
}

static int start_background_command(const char *title, const char *command,
                                    unsigned long *session_id,
                                    unsigned long *os2_rc)
{
    STARTDATA start;
    ULONG session = 0;
    PID pid = 0;
    APIRET rc;

    memset(&start, 0, sizeof(start));
    start.Length = sizeof(start);
    start.Related = SSF_RELATED_INDEPENDENT;
    start.FgBg = SSF_FGBG_BACK;
    start.TraceOpt = SSF_TRACEOPT_NONE;
    start.PgmTitle = (PSZ)title;
    start.PgmName = (PSZ)"CMD.EXE";
    start.PgmInputs = (PBYTE)command;
    start.InheritOpt = SSF_INHERTOPT_PARENT;
    start.SessionType = SSF_TYPE_DEFAULT;
    start.PgmControl = SSF_CONTROL_INVISIBLE;

    rc = DosStartSession(&start, &session, &pid);
    if (rc == ERROR_SMG_START_IN_BACKGROUND)
        rc = NO_ERROR;
    if (rc != NO_ERROR) {
        /* A detached process (SSIDAUTO started with DETACH or from the
         * XCenter widget) has no session and cannot start one.  Run
         * CMD.EXE detached instead; it inherits this process's standard
         * handles, which is harmless for DHCLIENT/DHCPSTRT/WPA_SUPPLICANT. */
        char        args[800];
        char        obj[CCHMAXPATH];
        char        cmd_exe[260];
        RESULTCODES res;
        size_t      n = strlen(command);
        APIRET      rc2;

        if (n + 10 < sizeof(args) &&
            find_program("CMD.EXE", cmd_exe, sizeof(cmd_exe))) {
            memcpy(args, "CMD.EXE", 8);
            memcpy(args + 8, command, n + 1);
            args[8 + n + 1] = 0;
            obj[0] = 0;
            rc2 = DosExecPgm(obj, sizeof(obj), EXEC_BACKGROUND, (PSZ)args,
                             NULL, &res, (PSZ)cmd_exe);
            if (rc2 == NO_ERROR) {
                printf("SSIDCONNECT: no session available (rc=%lu); "
                       "started detached instead\n", (unsigned long)rc);
                fflush(stdout);
                session = 0;
                rc = NO_ERROR;
            }
        }
    }
    *session_id = (unsigned long)session;
    *os2_rc = (unsigned long)rc;
    return rc == NO_ERROR;
}

static int platform_launch_wpa(const struct options *opt, const char *config,
                               int temporary, unsigned long *session_id,
                               unsigned long *os2_rc)
{
    char executable[260];
    char command[768];
    int discard = temporary && !opt->keep_conf;   /* /KEEPCONF keeps the file */
    if (!find_program("WPA_SUPPLICANT.EXE", executable,
                      sizeof(executable))) {
        if (discard)
            remove(config);
        *os2_rc = 2;
        return 0;
    }
    if (discard)
        sprintf(command,
                "/C WPA_SUPPLICANT.EXE -i %s -c \"%s\" & del \"%s\"",
                opt->iface, config, config);
    else
        sprintf(command, "/C WPA_SUPPLICANT.EXE -i %s -c \"%s\"",
                opt->iface, config);
    if (!opt->quiet)
        printf("SSIDCONNECT: supplicant command: CMD.EXE %s\n", command);
    if (!start_background_command("SSIDCONNECT - WPA Supplicant", command,
                                  session_id, os2_rc)) {
        if (discard)
            remove(config);
        return 0;
    }
    return 1;
}

static int run_stop_delete(const char *iface, int quiet,
                           const char **missing_program,
                           unsigned long *command_status)
{
    char path[260];
    char command[128];
    char release[3][64];
    int rec = dhcp_record_read(iface);
    unsigned i, n;
    int rc;

    if (!find_program("IFCONFIG.EXE", path, sizeof(path))) {
        *missing_program = "IFCONFIG.EXE";
        *command_status = 2;
        return 0;
    }
    n = dhcp_release_commands(iface, rec,
                              find_program("DHCLIENT.EXE", path, sizeof(path)),
                              find_program("DHCPMON.EXE", path, sizeof(path)),
                              release, missing_program);
    if (!n) {
        *command_status = 2;
        return 0;
    }
    if (!quiet)
        printf("SSIDCONNECT: -SD DHCP client on %s: %s\n", iface,
               dhcp_record_name(rec));

    for (i = 0; i < n; ++i) {
        if (!quiet)
            printf("SSIDCONNECT: -SD running: %s\n", release[i]);
        fflush(stdout);
        rc = system(release[i]);
        if (rc != 0 && !quiet)
            fprintf(stderr,
                    "SSIDCONNECT: warning: '%s' returned %d; continuing cleanup.\n",
                    release[i], rc);
    }
    dhcp_record_write(iface, DHCP_REC_NONE, quiet);

    sprintf(command, "ifconfig %s down", iface);
    if (!quiet)
        printf("SSIDCONNECT: -SD running: %s\n", command);
    fflush(stdout);
    rc = system(command);
    if (rc != 0 && !quiet)
        fprintf(stderr,
                "SSIDCONNECT: warning: '%s' returned %d; continuing cleanup.\n",
                command, rc);

    sprintf(command, "ifconfig %s delete", iface);
    if (!quiet)
        printf("SSIDCONNECT: -SD running: %s\n", command);
    fflush(stdout);
    rc = system(command);
    if (rc != 0 && !quiet)
        fprintf(stderr,
                "SSIDCONNECT: warning: '%s' returned %d; attempting DHCPSTRT.\n",
                command, rc);

    *missing_program = NULL;
    *command_status = 0;
    return 1;
}

static int platform_stop_delete(const char *iface, int quiet,
                                const char **failed_at,
                                unsigned long *os2_rc)
{
    return run_stop_delete(iface, quiet, failed_at, os2_rc);
}

/* 0.18: path of a short-lived file for iface in the directory of the DHCP
 * record (%ETC%, else %TMP%, %TEMP%, the current directory): SCD_lanN.ext */
static int scd_state_path(const char *iface, const char *ext, char *path,
                          size_t size)
{
    const char *directory = getenv("ETC");
    if (!directory || !*directory)
        directory = getenv("TMP");
    if (!directory || !*directory)
        directory = getenv("TEMP");
    if (!directory || !*directory)
        directory = ".";
    if (strlen(directory) + 24U > size)
        return 0;
    sprintf(path, "%s\\SCD_%.5s.%.3s", directory, iface, ext);
    return 1;
}

/* 0.18: the text "netstat -a" prints (standard output and standard error)
 * for /STATUS, read back from a short-lived file next to the DHCP record.
 * Returns 0 with *problem set when netstat is missing or fails; text then
 * holds whatever it printed. */
static int platform_netstat_text(const char *iface, char *text, size_t size,
                                 const char **problem)
{
    char program[260];
    char path[280];
    char command[400];
    FILE *file;
    size_t n;
    int rc;

    text[0] = 0;
    if (!find_program("NETSTAT.EXE", program, sizeof(program))) {
        *problem = "NETSTAT.EXE was not found on PATH";
        return 0;
    }
    if (!scd_state_path(iface, "NST", path, sizeof(path))) {
        *problem = "no usable directory for the temporary file";
        return 0;
    }
    sprintf(command, "netstat -a > \"%s\" 2>&1", path);
    fflush(stdout);
    rc = system(command);
    file = fopen(path, "r");
    if (!file) {
        *problem = "the netstat output could not be read";
        return 0;
    }
    n = fread(text, 1, size - 1U, file);
    text[n] = 0;
    fclose(file);
    remove(path);
    if (rc != 0) {
        *problem = "netstat returned an error";
        return 0;
    }
    *problem = NULL;
    return 1;
}

/* 0.20: static address.  The /SD cleanup (stop the recorded DHCP client,
 * ifconfig down, ifconfig delete) runs first so no DHCP client replaces
 * the address afterwards; then "ifconfig lanN ip netmask mask up". */
static int platform_set_static(const char *iface, const char *ip,
                               const char *netmask, int quiet,
                               const char **failed_at,
                               unsigned long *os2_rc)
{
    char command[128];
    int  rc;

    if (!platform_stop_delete(iface, quiet, failed_at, os2_rc))
        return 0;
    sprintf(command, "ifconfig %s %s netmask %s up", iface, ip, netmask);
    if (!quiet)
        printf("SSIDCONNECT: running: %s\n", command);
    fflush(stdout);
    rc = system(command);
    if (rc != 0) {
        *failed_at = "IFCONFIG.EXE";
        *os2_rc = (unsigned long)rc;
        return 0;
    }
    *failed_at = NULL;
    *os2_rc = 0;
    return 1;
}

/* 0.21: default route.  An old default route (for example from DHCP) is
 * removed first; that command fails harmlessly when there is none. */
static int platform_set_gateway(const char *gateway, int quiet,
                                unsigned long *os2_rc)
{
    char command[96];
    int  rc;

    strcpy(command, "route delete default");
    if (!quiet)
        printf("SSIDCONNECT: running: %s\n", command);
    fflush(stdout);
    (void)system(command);
    sprintf(command, "route add default %s -hopcount 1", gateway);
    if (!quiet)
        printf("SSIDCONNECT: running: %s\n", command);
    fflush(stdout);
    rc = system(command);
    *os2_rc = (unsigned long)rc;
    return rc == 0;
}

static int platform_start_dhcp(enum dhcp_mode mode, const char *iface,
                               int stop_delete, int quiet,
                               const char **selected, unsigned long *session_id,
                               unsigned long *os2_rc)
{
    char path[260];
    char command[384];
    const char *program = NULL;

    if (mode == DHCP_NONE) {
        *selected = "none";
        *session_id = 0;
        *os2_rc = 0;
        return 1;
    }

    /* auto prefers DHCPSTRT; DHCLIENT only when it is asked for
     * (/DHCP dhclient) or DHCPSTRT is not installed. */
    if ((mode == DHCP_AUTO || mode == DHCP_DHCPSTRT) &&
        find_program("DHCPSTRT.EXE", path, sizeof(path))) {
        program = "DHCPSTRT.EXE";
        if (stop_delete)
            sprintf(command, "/C %s -i %s", program, iface);
        else
            sprintf(command, "/C %s -i %s -d 0", program, iface);
    } else if ((mode == DHCP_AUTO || mode == DHCP_DHCLIENT) && !stop_delete &&
               find_program("DHCLIENT.EXE", path, sizeof(path))) {
        program = "DHCLIENT.EXE";
        sprintf(command, "/C %s %s", program, iface);
    } else {
        *selected = mode == DHCP_DHCLIENT ? "DHCLIENT.EXE" :
                    mode == DHCP_DHCPSTRT ? "DHCPSTRT.EXE" :
                    "DHCLIENT.EXE or DHCPSTRT.EXE";
        *session_id = 0;
        *os2_rc = 2; /* ERROR_FILE_NOT_FOUND */
        return 0;
    }

    if (stop_delete) {
        const char *missing_program = NULL;
        if (!platform_stop_delete(iface, quiet, &missing_program, os2_rc)) {
            *selected = missing_program;
            *session_id = 0;
            return 0;
        }
        if (!quiet)
            printf("SSIDCONNECT: -SD running: dhcpstrt -i %s\n", iface);
    }

    *selected = program;
    if (!start_background_command(program, command, session_id, os2_rc))
        return 0;
    dhcp_record_write(iface, strcmp(program, "DHCLIENT.EXE") == 0 ?
                      DHCP_REC_DHCLIENT : DHCP_REC_DHCPSTRT, quiet);
    return 1;
}

#else /* SSIDCONNECT_SIMULATE */

static struct ndis_ssid simulated_ssid;
static unsigned simulated_polls;
static int simulated_connected;
static int simulated_iwpa;
static int simulated_sae;
static unsigned simulated_iwpa_polls;
static int simulated_radio;     /* 0.16: OID_IWM_RADIO */

static int platform_open_driver(const char *device, DRIVER_HANDLE *handle,
                                unsigned long *os2_rc)
{
    (void)device;
    *handle = 1;
    *os2_rc = 0;
    simulated_polls = 0;
    memset(&simulated_ssid, 0, sizeof(simulated_ssid));
    simulated_ssid.length = 7;
    memcpy(simulated_ssid.ssid, "LWGuest", 7);
    simulated_connected = getenv("SSIDCONNECT_SIM_APLOST") ? 0 : 1;
    /* 0.16: SSIDCONNECT_SIM_RADIOOFF=1 - the radio starts disabled (and
     * nothing is associated) */
    simulated_radio = getenv("SSIDCONNECT_SIM_RADIOOFF") ? 0 : 1;
    if (!simulated_radio) {
        simulated_connected = 0;
        memset(&simulated_ssid, 0, sizeof(simulated_ssid));
    }
    /* 0.19: SSIDCONNECT_SIM_SUPP=internal - the driver's supplicant runs the
     * association already (/STATUS); SSIDCONNECT_SIM_SEC=wpa3 selects SAE. */
    simulated_iwpa = 0;
    simulated_sae = 0;
    simulated_iwpa_polls = 0;
    if (getenv("SSIDCONNECT_SIM_SUPP") &&
        strcmp(getenv("SSIDCONNECT_SIM_SUPP"), "internal") == 0) {
        simulated_iwpa = 1;
        simulated_iwpa_polls = 99U;
        simulated_sae = getenv("SSIDCONNECT_SIM_SEC") &&
                        strcmp(getenv("SSIDCONNECT_SIM_SEC"), "wpa3") == 0;
    }
    return 1;
}

static void platform_close_driver(DRIVER_HANDLE handle)
{
    (void)handle;
}

static int platform_oid_ex(DRIVER_HANDLE handle, unsigned long function,
                           uint32_t oid, void *data, unsigned long data_length,
                           unsigned long *data_actual,
                           struct oid_error *error)
{
    uint32_t value;
    (void)handle;
    error->os2_rc = 0;
    error->ndis_status = 0;
    if (data_actual)
        *data_actual = data_length;

    /* 0.16: SSIDCONNECT_SIM_NORADIO=1 - a driver without the radio OID */
    if (oid == OID_IWM_RADIO) {
        if (getenv("SSIDCONNECT_SIM_NORADIO") || data_length < 4UL) {
            error->ndis_status = 0xC00000BBUL;   /* NOT_SUPPORTED */
            return 0;
        }
        if (function == GENMAC_WRAPPER_OID_GET) {
            value = simulated_radio ? 1UL : 0UL;
            memcpy(data, &value, sizeof(value));
            return 1;
        }
        memcpy(&value, data, sizeof(value));
        if (value > 1UL) {
            error->ndis_status = 0xC0010015UL;   /* INVALID_DATA */
            return 0;
        }
        simulated_radio = value != 0;
        if (!simulated_radio) {
            simulated_connected = 0;
            memset(&simulated_ssid, 0, sizeof(simulated_ssid));
        }
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_SET && oid == OID_802_11_SSID) {
        if (data_length != sizeof(simulated_ssid))
            return 0;
        if (!simulated_radio) {
            error->ndis_status = 0xC0010011UL;   /* ADAPTER_NOT_READY */
            return 0;
        }
        memcpy(&simulated_ssid, data, sizeof(simulated_ssid));
        simulated_polls = 0;
        simulated_connected = 0;
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_SET && oid == OID_IWM_IWPA_CONFIG2) {
        const unsigned char *c = (const unsigned char *)data;
        if (data_length < IWM_IWPA_CFG2_LEN || c[0] != 2U)
            return 0;
        simulated_iwpa = (c[4] & 1U) != 0;
        simulated_sae = simulated_iwpa;
        simulated_iwpa_polls = 0;
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_SET && oid == OID_IWM_IWPA_CONFIG) {
        const unsigned char *c = (const unsigned char *)data;
        if (data_length < IWM_IWPA_CFG_LEN || c[0] != 1U)
            return 0;
        simulated_iwpa = (c[4] & 1U) != 0;
        simulated_iwpa_polls = 0;
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_GET && oid == OID_IWM_IWPA_STATUS) {
        unsigned char *o = (unsigned char *)data;
        int done = simulated_iwpa && simulated_connected &&
                   ++simulated_iwpa_polls >= 2U;
        if (data_length < IWM_IWPA_STATUS_LEN)
            return 0;
        memset(o, 0, data_length < IWM_IWPA_STATUS_LEN3 ?
                     IWM_IWPA_STATUS_LEN : IWM_IWPA_STATUS_LEN3);
        if (simulated_sae && data_length >= IWM_IWPA_STATUS_LEN3) {
            o[72] = done ? 3U : 2U;      /* SAE state */
            o[74] = 1;                   /* SAE configured */
            /* 0.15: SSIDCONNECT_SIM_BADSAE=1 - the AP's confirm fails */
            if (getenv("SSIDCONNECT_SIM_BADSAE")) {
                o[72] = 2;
                o[73] = 8;               /* IWM_SAE_E_CONFIRM */
            }
        }
        o[0] = 1;
        o[4] = (unsigned char)simulated_iwpa;
        o[8] = done ? 3U : (simulated_iwpa ? 2U : 0U);
        o[16] = o[24] = done ? 1U : 0U;
        o[44] = done ? 1U : 0U;
        o[60] = (unsigned char)((simulated_iwpa ? 1U : 0U) | (done ? 2U : 0U));
        /* 0.19: /STATUS - counters of a completed handshake, and
         * SSIDCONNECT_SIM_DROP=1: the AP's last disconnect (reason 15 during
         * the handshake, three drops since the driver loaded). */
        o[40] = done ? 1U : 0U;
        o[44] = done ? 1U : 0U;
        if (getenv("SSIDCONNECT_SIM_DROP") && data_length >= 72U) {
            o[64] = 15; o[66] = 0xc0; o[67] = 2; o[68] = 3;
        }
        if (getenv("SSIDCONNECT_SIM_IDLE") && simulated_iwpa) {
            o[60] = 0;                   /* configured, not running */
            o[8] = 0;
        }
        /* 0.13: SSIDCONNECT_SIM_APLOST=1 - the AP disassociates (reason
         * 250) two polls after the handshake, as in the d111 a.log. */
        if (getenv("SSIDCONNECT_SIM_APLOST") && simulated_iwpa_polls >= 4U) {
            simulated_connected = 0;
            o[8] = 0;
            o[60] = 8U;
        }
        if (getenv("SSIDCONNECT_SIM_APLOST") && data_length >= 72U &&
            simulated_iwpa_polls >= 4U) {
            o[64] = 0xfa; o[66] = 0xa0; o[68] = 1;
        }
        /* 0.14: SSIDCONNECT_SIM_BADPSK=1 - message 3 never comes, the AP
         * deauthenticates with reason 15 (LW1.log, wrong passphrase). */
        if (getenv("SSIDCONNECT_SIM_BADPSK")) {
            o[8] = 2; o[20] = 2; o[24] = 0; o[60] = 1U;
            if (simulated_iwpa_polls >= 3U) {
                simulated_connected = 0;
                o[8] = 0;
                o[60] = 8U;
                if (data_length >= 72U) {
                    o[64] = 15; o[66] = 0xc0; o[67] = 2; o[68] = 1;
                }
            }
        }
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_SET &&
        oid == OID_802_11_DISASSOCIATE) {
        simulated_connected = 0;
        memset(&simulated_ssid, 0, sizeof(simulated_ssid));
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_GET &&
        oid == OID_PRIVATE_WRAPPER_LINKSTATUS) {
        if (!simulated_connected && simulated_ssid.length != 0 &&
            !(simulated_sae && getenv("SSIDCONNECT_SIM_BADSAE")) &&
            ++simulated_polls >= 3U)
            simulated_connected = 1;
        value = simulated_connected ? NDIS_LINK_CONNECTED : 0UL;
        memcpy(data, &value, sizeof(value));
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_GET && oid == OID_GEN_MEDIA_CONNECT_STATUS) {
        value = simulated_connected ? NDIS_MEDIA_CONNECTED : 1UL;
        memcpy(data, &value, sizeof(value));
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_GET && oid == OID_802_11_SSID) {
        memcpy(data, &simulated_ssid, sizeof(simulated_ssid));
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_GET && oid == OID_802_11_BSSID) {
        static const unsigned char bssid[6] = {0x02,0x11,0x22,0x33,0x44,0x55};
        memcpy(data, bssid, sizeof(bssid));
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_GET && oid == OID_802_11_RSSI) {
        int32_t rssi = -42;
        memcpy(data, &rssi, sizeof(rssi));
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_GET && oid == OID_PRIVATE_WRAPPER_LANNUMBER) {
        value = 1;
        memcpy(data, &value, sizeof(value));
        return 1;
    }
    /* 0.18: /STATUS - 130 Mbit/s (100 bit/s units), 2.4 GHz OFDM */
    if (function == GENMAC_WRAPPER_OID_GET && oid == OID_GEN_LINK_SPEED) {
        value = 1300000UL;
        memcpy(data, &value, sizeof(value));
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_GET &&
        oid == OID_802_11_NETWORK_TYPE_IN_USE) {
        value = NDIS_NETWORK_TYPE_OFDM24;
        memcpy(data, &value, sizeof(value));
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_GET && oid == OID_PRIVATE_WRAPPER_ISWIRELESS) {
        value = 1;
        memcpy(data, &value, sizeof(value));
        return 1;
    }
    /* 0.19: /STATUS.  SSIDCONNECT_SIM_SEC=open|wpa|wpa2|wpa3|wpa2ent|
     * wpa2sha256|none (none: no association record) picks the announced
     * security element (default: wpa3 with the internal supplicant, wpa2 with
     * SSIDCONNECT_SIM_SUPP=internal and no wpa3, else open);
     * SSIDCONNECT_SIM_NOKEY=1: no pairwise key yet; SSIDCONNECT_SIM_NOASSOC=1:
     * the OID is not supported. */
    if (function == GENMAC_WRAPPER_OID_GET &&
        oid == OID_802_3_CURRENT_ADDRESS && data_length >= 6UL) {
        static const unsigned char mac[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0x01};
        memcpy(data, mac, sizeof(mac));
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_GET &&
        (oid == OID_802_11_ENCRYPTION_STATUS ||
         oid == OID_802_11_ASSOCIATION_INFORMATION)) {
        const char *sec = getenv("SSIDCONNECT_SIM_SEC");
        unsigned char ie[48];
        unsigned ie_len = 0;
        unsigned char *out = (unsigned char *)data;
        static const unsigned char cc[4] = {0x00,0x0f,0xac,0x04};
        unsigned type = 2U;              /* AKM */
        unsigned caps = 0U;
        int rsn = 1;

        if (!sec)
            sec = simulated_sae ? "wpa3" : simulated_iwpa ? "wpa2" : "open";
        if (oid == OID_802_11_ENCRYPTION_STATUS) {
            value = (strcmp(sec, "open") == 0 || strcmp(sec, "none") == 0) ?
                        NDIS_802_11_ENCRYPTION_DISABLED :
                    getenv("SSIDCONNECT_SIM_NOKEY") ?
                        NDIS_802_11_ENCRYPTION_AES_KEY_ABSENT :
                        NDIS_802_11_ENCRYPTION_AES_ENABLED;
            memcpy(data, &value, sizeof(value));
            return 1;
        }
        if (getenv("SSIDCONNECT_SIM_NOASSOC") || data_length < 40UL) {
            error->ndis_status = 0xC00000BBUL;
            return 0;
        }
        if (strcmp(sec, "none") == 0) {
            value = 40; memcpy(out, &value, 4);
            return 1;
        }
        if (strcmp(sec, "wpa3") == 0) { type = 8U; caps = 0x00C0U; }
        else if (strcmp(sec, "wpa2ent") == 0) type = 1U;
        else if (strcmp(sec, "wpa2sha256") == 0) { type = 6U; caps = 0x0080U; }
        else if (strcmp(sec, "wpa") == 0) rsn = 0;
        if (strcmp(sec, "open") != 0) {
            unsigned n = 0;
            if (rsn) {
                ie[n++] = 0x30; ie[n++] = 0;
                ie[n++] = 1; ie[n++] = 0;
            } else {
                ie[n++] = 0xdd; ie[n++] = 0;
                ie[n++] = 0x00; ie[n++] = 0x50; ie[n++] = 0xf2; ie[n++] = 0x01;
                ie[n++] = 1; ie[n++] = 0;
            }
            memcpy(ie + n, cc, 4);
            if (!rsn) {                      /* WPA1: 00-50-f2, TKIP group */
                ie[n + 1] = 0x50; ie[n + 2] = 0xf2; ie[n + 3] = 0x02;
            }
            n += 4;
            ie[n++] = 1; ie[n++] = 0;
            memcpy(ie + n, cc, 4);
            if (!rsn) {
                ie[n + 1] = 0x50; ie[n + 2] = 0xf2; ie[n + 3] = 0x02;
            }
            n += 4;
            ie[n++] = 1; ie[n++] = 0;
            memcpy(ie + n, cc, 4);
            if (!rsn) {
                ie[n + 1] = 0x50; ie[n + 2] = 0xf2;
            }
            ie[n + 3] = (unsigned char)type;
            n += 4;
            if (rsn) {
                ie[n++] = (unsigned char)caps; ie[n++] = (unsigned char)(caps >> 8);
                if (caps & 0x00C0U) {         /* no PMKID, BIP-CMAC-128 */
                    ie[n++] = 0; ie[n++] = 0;
                    memcpy(ie + n, cc, 4);
                    ie[n + 3] = 6;
                    n += 4;
                }
            }
            ie[1] = (unsigned char)(n - 2U);
            ie_len = n;
        }
        memset(out, 0, 40);
        out[4] = 7;
        value = 40UL + ie_len; memcpy(out, &value, 4);
        value = ie_len; memcpy(out + 16, &value, 4);
        value = ie_len ? 40UL : 0UL; memcpy(out + 20, &value, 4);
        if (ie_len && data_length >= 40UL + ie_len)
            memcpy(out + 40, ie, ie_len);
        return 1;
    }
    if (function == GENMAC_WRAPPER_OID_GET && oid == OID_802_11_BSSID_LIST) {
        unsigned char *out = (unsigned char *)data;
        static const unsigned char mac1[6] = {0x02,0x11,0x22,0x33,0x44,0x55};
        static const unsigned char mac2[6] = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
        uint32_t count = 2;
        uint32_t record = BSSID_EX_FIXED;
        uint32_t ssid_length;
        int32_t rssi;
        unsigned long required = 4UL + 2UL * BSSID_EX_FIXED;
        if (data_length < required) {
            error->os2_rc = 111;
            return 0;
        }
        memset(out, 0, (size_t)required);
        memcpy(out, &count, 4);
        memcpy(out + 4, &record, 4);
        memcpy(out + 8, mac1, 6);
        ssid_length = 7;
        memcpy(out + 16, &ssid_length, 4);
        memcpy(out + 20, "LWGuest", 7);
        rssi = -42;
        memcpy(out + 56, &rssi, 4);
        value = 3; memcpy(out + 60, &value, 4);
        value = 32; memcpy(out + 64, &value, 4);
        value = 100; memcpy(out + 68, &value, 4);
        value = 2412000UL; memcpy(out + 76, &value, 4);
        value = 16; memcpy(out + 80, &value, 4);
        value = 1; memcpy(out + 96, &value, 4);

        memcpy(out + 120, &record, 4);
        memcpy(out + 124, mac2, 6);
        ssid_length = 7;
        memcpy(out + 132, &ssid_length, 4);
        memcpy(out + 136, "ShopNet", 7);
        value = 1; memcpy(out + 168, &value, 4);
        rssi = -67; memcpy(out + 172, &rssi, 4);
        value = 2; memcpy(out + 176, &value, 4);
        value = 32; memcpy(out + 180, &value, 4);
        value = 100; memcpy(out + 184, &value, 4);
        value = 5180000UL; memcpy(out + 192, &value, 4);
        value = 16; memcpy(out + 196, &value, 4);
        value = 1; memcpy(out + 212, &value, 4);
        if (data_actual)
            *data_actual = required;
        return 1;
    }
    (void)data;
    (void)data_length;
    return 1;
}

static int platform_oid(DRIVER_HANDLE handle, unsigned long function,
                        uint32_t oid, void *data, unsigned long data_length,
                        struct oid_error *error)
{
    return platform_oid_ex(handle, function, oid, data, data_length, NULL,
                           error);
}

static void platform_sleep(unsigned long milliseconds)
{
    (void)milliseconds;
}

/* 0.18: SSIDCONNECT_SIM_NETSTAT=text replaces the "netstat -a" output,
 * SSIDCONNECT_SIM_NONETSTAT=1 - netstat is not installed,
 * SSIDCONNECT_SIM_NETSTAT_FAIL=1 - netstat reports an error. */
static int platform_netstat_text(const char *iface, char *text, size_t size,
                                 const char **problem)
{
    const char *canned = getenv("SSIDCONNECT_SIM_NETSTAT");
    (void)iface;
    text[0] = 0;
    if (getenv("SSIDCONNECT_SIM_NONETSTAT")) {
        *problem = "NETSTAT.EXE was not found on PATH";
        return 0;
    }
    if (getenv("SSIDCONNECT_SIM_NETSTAT_FAIL")) {
        strncpy(text, "netstat: TCP/IP is not started\n", size - 1U);
        text[size - 1U] = 0;
        *problem = "netstat returned an error";
        return 0;
    }
    if (!canned)
        canned = "addr 127.0.0.1 Interface 9 mask 0xff000000 broadcast 127.0.0.1\n"
                 "Multicast addrs:\n 224.0.0.1\n"
                 "addr 192.168.4.42 Interface 1 mask 0xfffffc00 broadcast 192.168.7.255\n"
                 "Multicast addrs:\n 224.0.0.1\n";
    strncpy(text, canned, size - 1U);
    text[size - 1U] = 0;
    *problem = NULL;
    return 1;
}

static int platform_stop_delete(const char *iface, int quiet,
                                const char **failed_at,
                                unsigned long *os2_rc)
{
    char release[3][64];
    int rec = dhcp_record_read(iface);
    unsigned i, n;
    /* SSIDCONNECT_SIM_NODHCLIENT=1: DHCLIENT.EXE not installed */
    n = dhcp_release_commands(iface, rec,
                              getenv("SSIDCONNECT_SIM_NODHCLIENT") == NULL, 1,
                              release, failed_at);
    if (!n) {
        *os2_rc = 2;
        return 0;
    }
    if (!quiet) {
        printf("SSIDCONNECT: -SD DHCP client on %s: %s\n", iface,
               dhcp_record_name(rec));
        for (i = 0; i < n; ++i)
            printf("SSIDCONNECT: -SD running: %s\n", release[i]);
        printf("SSIDCONNECT: -SD running: ifconfig %s down\n", iface);
        printf("SSIDCONNECT: -SD running: ifconfig %s delete\n", iface);
    }
    dhcp_record_write(iface, DHCP_REC_NONE, quiet);
    *failed_at = NULL;
    *os2_rc = 0;
    return 1;
}

static int platform_launch_wpa(const struct options *opt, const char *config,
                               int temporary, unsigned long *session_id,
                               unsigned long *os2_rc)
{
    FILE *src;
    FILE *dst;
    char buffer[512];
    size_t count;

    if (temporary) {
        src = fopen(config, "rb");
        dst = fopen("wpa-generated-test.conf", "wb");
        if (!src || !dst) {
            if (src) fclose(src);
            if (dst) fclose(dst);
            *os2_rc = 5;
            return 0;
        }
        while ((count = fread(buffer, 1, sizeof(buffer), src)) != 0)
            if (fwrite(buffer, 1, count, dst) != count) {
                fclose(src); fclose(dst);
                if (!opt->keep_conf)
                    remove(config);
                *os2_rc = 5;
                return 0;
            }
        fclose(src);
        fclose(dst);
        if (!opt->keep_conf)
            remove(config); /* simulated supplicant has exited */
    }
    {   /* an empty /SSID (taken from a multi-network /WPACONF) joins "simnet" */
        const char *s = opt->ssid[0] ? opt->ssid : "simnet";
        simulated_ssid.length = (uint32_t)strlen(s);
        memcpy(simulated_ssid.ssid, s, simulated_ssid.length);
    }
    simulated_connected = 0;
    simulated_polls = 0;
    *session_id = 77;
    *os2_rc = 0;
    return 1;
}

static int platform_set_static(const char *iface, const char *ip,
                               const char *netmask, int quiet,
                               const char **failed_at,
                               unsigned long *os2_rc)
{
    if (!platform_stop_delete(iface, quiet, failed_at, os2_rc))
        return 0;
    if (!quiet)
        printf("SSIDCONNECT: running: ifconfig %s %s netmask %s up\n",
               iface, ip, netmask);
    if (getenv("SSIDCONNECT_SIM_IFCONFIG_FAIL")) {
        *failed_at = "IFCONFIG.EXE";
        *os2_rc = 1;
        return 0;
    }
    *failed_at = NULL;
    *os2_rc = 0;
    return 1;
}

static int platform_set_gateway(const char *gateway, int quiet,
                                unsigned long *os2_rc)
{
    if (!quiet) {
        printf("SSIDCONNECT: running: route delete default\n");
        printf("SSIDCONNECT: running: route add default %s -hopcount 1\n",
               gateway);
    }
    *os2_rc = getenv("SSIDCONNECT_SIM_ROUTE_FAIL") ? 1UL : 0UL;
    return *os2_rc == 0;
}

static int platform_start_dhcp(enum dhcp_mode mode, const char *iface,
                               int stop_delete, int quiet,
                               const char **selected, unsigned long *session_id,
                               unsigned long *os2_rc)
{
    const char *failed_at = NULL;
    if (stop_delete &&
        !platform_stop_delete(iface, quiet, &failed_at, os2_rc)) {
        *selected = failed_at;
        *session_id = 0;
        return 0;
    }
    if (stop_delete && !quiet)
        printf("SSIDCONNECT: -SD running: dhcpstrt -i %s\n", iface);
    /* auto picks DHCPSTRT, as on OS/2 */
    *selected = mode == DHCP_DHCLIENT ? "DHCLIENT.EXE" :
                mode == DHCP_NONE ? "none" : "DHCPSTRT.EXE";
    *session_id = mode == DHCP_NONE ? 0UL : 42UL;
    *os2_rc = 0;
    if (mode != DHCP_NONE)
        dhcp_record_write(iface, mode == DHCP_DHCLIENT ? DHCP_REC_DHCLIENT :
                          DHCP_REC_DHCPSTRT, quiet);
    return 1;
}

#endif

static int oid_get(DRIVER_HANDLE handle, uint32_t oid, void *data,
                   unsigned long length, struct oid_error *error)
{
    memset(data, 0, (size_t)length);
    return platform_oid(handle, GENMAC_WRAPPER_OID_GET, oid, data, length, error);
}

static int oid_get_ex(DRIVER_HANDLE handle, uint32_t oid, void *data,
                      unsigned long length, unsigned long *actual,
                      struct oid_error *error)
{
    memset(data, 0, (size_t)length);
    return platform_oid_ex(handle, GENMAC_WRAPPER_OID_GET, oid, data, length,
                           actual, error);
}

static int oid_set(DRIVER_HANDLE handle, uint32_t oid, void *data,
                   unsigned long length, struct oid_error *error)
{
    return platform_oid(handle, GENMAC_WRAPPER_OID_SET, oid, data, length, error);
}

static void report_oid_failure(const char *operation, uint32_t oid,
                               const struct oid_error *error)
{
    fprintf(stderr,
        "SSIDCONNECT: %s failed for OID %08lx (OS/2 rc %lu, NDIS status %08lx).\n",
        operation, (unsigned long)oid, error->os2_rc,
        (unsigned long)error->ndis_status);
}

static int set_u32(DRIVER_HANDLE handle, uint32_t oid, uint32_t value,
                   const char *operation)
{
    struct oid_error error;
    if (!oid_set(handle, oid, &value, sizeof(value), &error)) {
        report_oid_failure(operation, oid, &error);
        return 0;
    }
    return 1;
}

static uint32_t read_u32(const unsigned char *p)
{
    uint32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static int32_t read_i32(const unsigned char *p)
{
    int32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static unsigned long frequency_channel(uint32_t khz)
{
    unsigned long mhz = (unsigned long)(khz / 1000UL);
    if (mhz == 2484UL)
        return 14UL;
    if (mhz >= 2412UL && mhz <= 2472UL)
        return (mhz - 2407UL) / 5UL;
    if (mhz >= 5000UL && mhz <= 5900UL)
        return (mhz - 5000UL) / 5UL;
    if (mhz >= 5955UL && mhz <= 7115UL)
        return (mhz - 5950UL) / 5UL;
    return 0UL;
}

static void copy_printable_ssid(char out[SSID_MAX_BYTES + 1U],
                                const unsigned char *ssid, uint32_t length)
{
    unsigned i;
    if (length > SSID_MAX_BYTES)
        length = SSID_MAX_BYTES;
    if (length == 0) {
        strcpy(out, "<hidden>");
        return;
    }
    for (i = 0; i < (unsigned)length; ++i)
        out[i] = isprint(ssid[i]) ? (char)ssid[i] : '?';
    out[length] = 0;
}

static int list_scan_cache(DRIVER_HANDLE handle, int request_scan, int quiet)
{
    unsigned char *list;
    unsigned long actual = 0;
    unsigned long offset;
    uint32_t count;
    uint32_t i;
    struct oid_error error;

    if (request_scan) {
        if (!set_u32(handle, OID_802_11_BSSID_LIST_SCAN, 0,
                     "request scan"))
            return 0;
        /* XWLAN allows the adapter a short settling period before reading the
         * variable-length BSSID list. The current IWM IOCTL is synchronous,
         * but retaining the delay also supports other GenMAC adapters. */
        platform_sleep(200UL);
    }

    list = (unsigned char *)malloc((size_t)SCAN_LIST_BYTES);
    if (!list) {
        fputs("SSIDCONNECT: unable to allocate the scan-list buffer.\n", stderr);
        return 0;
    }
    if (!oid_get_ex(handle, OID_802_11_BSSID_LIST, list, SCAN_LIST_BYTES,
                    &actual, &error)) {
        report_oid_failure("read scan cache", OID_802_11_BSSID_LIST, &error);
        free(list);
        return 0;
    }
    if (actual < 4UL || actual > SCAN_LIST_BYTES) {
        fputs("SSIDCONNECT: driver returned an invalid scan-list length.\n",
              stderr);
        free(list);
        return 0;
    }

    count = read_u32(list);
    if (!quiet)
        printf("SSIDCONNECT: %s scan cache contains %lu network%s.\n",
               request_scan ? "refreshed" : "existing",
               (unsigned long)count, count == 1 ? "" : "s");
    if (count == 0) {
        free(list);
        return 1;
    }

    printf("%-32s %-17s %4s %9s %9s %s\n",
           "SSID", "BSSID", "CH", "RSSI(dBm)", "FREQ(MHz)", "SECURITY");
    offset = 4UL;
    for (i = 0; i < count; ++i) {
        uint32_t record_length;
        uint32_t ssid_length;
        uint32_t privacy;
        uint32_t frequency;
        int32_t rssi;
        unsigned long channel;
        char ssid_text[SSID_MAX_BYTES + 1U];
        const unsigned char *record;
        const unsigned char *mac;

        if (offset > actual || actual - offset < BSSID_EX_FIXED) {
            fputs("SSIDCONNECT: truncated scan-list record.\n", stderr);
            free(list);
            return 0;
        }
        record = list + offset;
        record_length = read_u32(record);
        if (record_length < BSSID_EX_FIXED ||
            (unsigned long)record_length > actual - offset) {
            fputs("SSIDCONNECT: invalid scan-list record length.\n", stderr);
            free(list);
            return 0;
        }
        mac = record + 4;
        ssid_length = read_u32(record + 12);
        if (ssid_length > SSID_MAX_BYTES) {
            fputs("SSIDCONNECT: invalid SSID length in scan cache.\n", stderr);
            free(list);
            return 0;
        }
        copy_printable_ssid(ssid_text, record + 16, ssid_length);
        privacy = read_u32(record + 48);
        rssi = read_i32(record + 52);
        frequency = read_u32(record + 72);
        channel = frequency_channel(frequency);
        printf("%-32s %02x:%02x:%02x:%02x:%02x:%02x %4lu %9ld %9lu %s\n",
               ssid_text, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
               channel, (long)rssi, (unsigned long)(frequency / 1000UL),
               privacy ? "secured" : "open");
        offset += (unsigned long)record_length;
    }
    free(list);
    return 1;
}

static int prepare_open_network(DRIVER_HANDLE handle, int scan)
{
    uint32_t value;
    unsigned i;

    if (!set_u32(handle, OID_802_11_AUTHENTICATION_MODE,
                 NDIS_802_11_AUTH_AUTO, "set automatic authentication"))
        return 0;

    for (i = 0; i < 4U; ++i) {
        value = (uint32_t)i;
        if (!set_u32(handle, OID_802_11_REMOVE_WEP, value,
                     "remove stale WEP key"))
            return 0;
    }

    if (!set_u32(handle, OID_802_11_INFRASTRUCTURE_MODE,
                 NDIS_802_11_INFRASTRUCTURE, "set infrastructure mode") ||
        !set_u32(handle, OID_802_11_AUTHENTICATION_MODE,
                 NDIS_802_11_AUTH_AUTO, "set authentication mode") ||
        !set_u32(handle, OID_802_11_ENCRYPTION_STATUS,
                 NDIS_802_11_ENCRYPTION_DISABLED, "disable encryption") ||
        !set_u32(handle, OID_802_11_PRIVACY_FILTER,
                 NDIS_802_11_PRIVACY_ACCEPT_ALL, "set privacy filter"))
        return 0;

    if (scan) {
        value = 0;
        if (!set_u32(handle, OID_802_11_BSSID_LIST_SCAN, value,
                     "request scan"))
            return 0;
    }
    return 1;
}

/* NDIS OID_802_11_BSSID: a specific access point, or all-ones for "any".
 * The driver keeps the value until it is changed, so a connect without
 * /BSSID resets it instead of inheriting an earlier /BSSID run. */
static int request_bssid(DRIVER_HANDLE handle, const unsigned char bssid[6],
                         int report)
{
    unsigned char value[6];
    struct oid_error error;

    memcpy(value, bssid, sizeof(value));
    if (!oid_set(handle, OID_802_11_BSSID, value, sizeof(value), &error)) {
        if (report)
            report_oid_failure("set BSSID", OID_802_11_BSSID, &error);
        return 0;
    }
    return 1;
}

static int request_ssid(DRIVER_HANDLE handle, const char *ssid)
{
    struct ndis_ssid request;
    struct oid_error error;
    size_t length = strlen(ssid);

    memset(&request, 0, sizeof(request));
    request.length = (uint32_t)length;
    memcpy(request.ssid, ssid, length);
    if (!oid_set(handle, OID_802_11_SSID, &request, sizeof(request), &error)) {
        report_oid_failure("set SSID", OID_802_11_SSID, &error);
        return 0;
    }
    return 1;
}

/* 1: associated with expected_ssid; 2 (0.13): not associated at all (the
 * AP may have ended it); 0: error or another SSID. */
static int verify_disconnect_target(DRIVER_HANDLE handle,
                                    const char *expected_ssid,
                                    unsigned char bssid[6])
{
    struct ndis_ssid current;
    struct oid_error error;
    uint32_t link = 0;
    uint32_t media = 1;

    if (!oid_get(handle, OID_PRIVATE_WRAPPER_LINKSTATUS,
                 &link, sizeof(link), &error)) {
        report_oid_failure("read link status",
                           OID_PRIVATE_WRAPPER_LINKSTATUS, &error);
        return 0;
    }
    if (!oid_get(handle, OID_GEN_MEDIA_CONNECT_STATUS,
                 &media, sizeof(media), &error)) {
        report_oid_failure("read media status",
                           OID_GEN_MEDIA_CONNECT_STATUS, &error);
        return 0;
    }
    if ((link & NDIS_LINK_CONNECTED) == 0 ||
        media != NDIS_MEDIA_CONNECTED)
        return 2;
    if (!oid_get(handle, OID_802_11_SSID,
                 &current, sizeof(current), &error)) {
        report_oid_failure("read current SSID", OID_802_11_SSID, &error);
        return 0;
    }
    if (current.length > SSID_MAX_BYTES) {
        fputs("SSIDCONNECT: driver returned an invalid current SSID length.\n",
              stderr);
        return 0;
    }
    if (current.length != strlen(expected_ssid) ||
        memcmp(current.ssid, expected_ssid, current.length) != 0) {
        char current_text[SSID_MAX_BYTES + 1U];
        copy_printable_ssid(current_text, current.ssid, current.length);
        fprintf(stderr,
                "SSIDCONNECT: current SSID is \"%s\", not requested \"%s\"; disassociate not issued.\n",
                current_text, expected_ssid);
        return 0;
    }
    if (!oid_get(handle, OID_802_11_BSSID, bssid, 6, &error))
        memset(bssid, 0, 6);
    return 1;
}

static int request_disassociate(DRIVER_HANDLE handle)
{
    return set_u32(handle, OID_802_11_DISASSOCIATE, 0,
                   "request disassociation");
}

static int wait_for_disconnection(DRIVER_HANDLE handle,
                                  const struct options *opt)
{
    unsigned long elapsed = 0;
    uint32_t link = NDIS_LINK_CONNECTED;
    uint32_t media = NDIS_MEDIA_CONNECTED;
    struct ndis_ssid current;
    struct oid_error error;

    while (elapsed <= opt->timeout_seconds * 1000UL) {
        if (oid_get(handle, OID_PRIVATE_WRAPPER_LINKSTATUS,
                    &link, sizeof(link), &error) &&
            oid_get(handle, OID_GEN_MEDIA_CONNECT_STATUS,
                    &media, sizeof(media), &error) &&
            oid_get(handle, OID_802_11_SSID,
                    &current, sizeof(current), &error) &&
            (link & NDIS_LINK_CONNECTED) == 0 &&
            media != NDIS_MEDIA_CONNECTED && current.length == 0)
            return 1;
        if (elapsed == opt->timeout_seconds * 1000UL)
            break;
        platform_sleep(opt->poll_ms);
        elapsed += opt->poll_ms;
        if (elapsed > opt->timeout_seconds * 1000UL)
            elapsed = opt->timeout_seconds * 1000UL;
    }
    return 0;
}

/* 0.16: OID_IWM_RADIO.  1 with *on set when the driver has the switch
 * (d127 or later); 0 when it does not answer the OID (an older IWM driver
 * or another GenMAC driver). */
static int radio_query(DRIVER_HANDLE handle, int *on)
{
    uint32_t value = 0;
    struct oid_error error;
    if (!oid_get(handle, OID_IWM_RADIO, &value, sizeof(value), &error))
        return 0;
    *on = value != IWM_RADIO_OFF;
    return 1;
}

/* 0.16: switch the radio and read the state back. */
static int radio_switch(DRIVER_HANDLE handle, int on)
{
    int now = !on;
    if (!set_u32(handle, OID_IWM_RADIO, on ? IWM_RADIO_ON : IWM_RADIO_OFF,
                 on ? "enable the radio" : "disable the radio"))
        return 0;
    if (!radio_query(handle, &now) || now != on) {
        fprintf(stderr, "SSIDCONNECT: the driver did not confirm the radio %s.\n",
                on ? "on" : "off");
        return 0;
    }
    return 1;
}

/* 0.11: SSID and BSSID of a wpa_supplicant configuration file.  Only a
 * file with exactly one network block gives an SSID (more than one: the
 * supplicant picks, so any SSID is accepted).  ssid="text" and the hex form
 * ssid=4c696e6b are read; bssid=xx:xx:xx:xx:xx:xx is returned so it can be
 * set in the driver (the OS/2 supplicant does not set OID_802_11_BSSID).
 * Returns the number of network blocks. */
static unsigned conf_network_info(const char *path, char *ssid,
                                  unsigned char bssid[6], int *have_bssid)
{
    FILE *file = fopen(path, "r");
    char line[256];
    unsigned networks = 0;
    char found[SSID_MAX_BYTES + 1U];
    unsigned char b[6];
    int got_ssid = 0, got_bssid = 0;

    found[0] = 0;
    *have_bssid = 0;
    if (!file)
        return 0;
    while (fgets(line, sizeof(line), file)) {
        char *p = line, *v, *e;
        size_t n;
        while (*p == ' ' || *p == '\t')
            ++p;
        if (*p == '#')
            continue;
        if (strncmp(p, "network", 7) == 0 && strchr(p, '{')) {
            ++networks;
            continue;
        }
        if (networks != 1U)
            continue;
        e = p + strlen(p);
        while (e > p && (e[-1] == '\n' || e[-1] == '\r' || e[-1] == ' ' ||
                         e[-1] == '\t'))
            *--e = 0;
        if (strncmp(p, "ssid=", 5) == 0) {
            v = p + 5;
            n = strlen(v);
            if (n >= 2U && v[0] == '"' && v[n - 1U] == '"' &&
                n - 2U <= SSID_MAX_BYTES) {
                memcpy(found, v + 1, n - 2U);
                found[n - 2U] = 0;
                got_ssid = 1;
            } else if (n && !(n & 1U) && n / 2U <= SSID_MAX_BYTES) {
                size_t i;
                for (i = 0; i < n / 2U; ++i) {
                    unsigned hi, lo;
                    char c1 = v[2U * i], c2 = v[2U * i + 1U];
                    if (!isxdigit((unsigned char)c1) ||
                        !isxdigit((unsigned char)c2))
                        break;
                    hi = (unsigned)(isdigit((unsigned char)c1) ? c1 - '0' :
                                    (tolower((unsigned char)c1) - 'a' + 10));
                    lo = (unsigned)(isdigit((unsigned char)c2) ? c2 - '0' :
                                    (tolower((unsigned char)c2) - 'a' + 10));
                    found[i] = (char)((hi << 4) | lo);
                }
                if (i == n / 2U) {
                    found[i] = 0;
                    got_ssid = 1;
                }
            }
        } else if (strncmp(p, "bssid=", 6) == 0 && parse_bssid(p + 6, b)) {
            got_bssid = 1;
        }
    }
    fclose(file);
    if (networks == 1U) {
        if (got_ssid)
            strcpy(ssid, found);
        if (got_bssid) {
            memcpy(bssid, b, 6);
            *have_bssid = 1;
        }
    }
    return networks;
}

static int read_link_details(DRIVER_HANDLE handle, const char *expected_ssid,
                             unsigned char bssid[6], int32_t *rssi)
{
    struct ndis_ssid current;
    struct oid_error error;

    if (!oid_get(handle, OID_802_11_SSID, &current, sizeof(current), &error))
        return 0;
    if (current.length == 0U || current.length > SSID_MAX_BYTES)
        return 0;
    if (!*expected_ssid) {                /* 0.11: any SSID (from the conf) */
        memcpy((char *)expected_ssid, current.ssid, current.length);
        ((char *)expected_ssid)[current.length] = 0;
    } else if (current.length != strlen(expected_ssid) ||
               memcmp(current.ssid, expected_ssid, current.length) != 0)
        return 0;
    if (!oid_get(handle, OID_802_11_BSSID, bssid, 6, &error))
        memset(bssid, 0, 6);
    if (!oid_get(handle, OID_802_11_RSSI, rssi, sizeof(*rssi), &error))
        *rssi = 0;
    return 1;
}

/* 0.18: frequency (kHz) of the BSS bssid in the driver's scan cache, read
 * without starting a scan.  Returns 0 when the cache has no such BSS. */
static int find_bss_frequency(DRIVER_HANDLE handle,
                              const unsigned char bssid[6],
                              uint32_t *frequency_khz)
{
    unsigned char *list;
    unsigned long actual = 0;
    unsigned long offset;
    uint32_t count;
    uint32_t i;
    int found = 0;
    struct oid_error error;

    list = (unsigned char *)malloc((size_t)SCAN_LIST_BYTES);
    if (!list)
        return 0;
    if (!oid_get_ex(handle, OID_802_11_BSSID_LIST, list, SCAN_LIST_BYTES,
                    &actual, &error) || actual < 4UL ||
        actual > SCAN_LIST_BYTES) {
        free(list);
        return 0;
    }
    count = read_u32(list);
    offset = 4UL;
    for (i = 0; i < count && !found; ++i) {
        uint32_t record_length;
        const unsigned char *record;
        if (offset > actual || actual - offset < BSSID_EX_FIXED)
            break;
        record = list + offset;
        record_length = read_u32(record);
        if (record_length < BSSID_EX_FIXED ||
            (unsigned long)record_length > actual - offset)
            break;
        if (memcmp(record + 4, bssid, 6) == 0 && read_u32(record + 72) != 0U) {
            *frequency_khz = read_u32(record + 72);
            found = 1;
        }
        offset += (unsigned long)record_length;
    }
    free(list);
    return found;
}

static const char *band_text(uint32_t frequency_khz)
{
    unsigned long mhz = (unsigned long)(frequency_khz / 1000UL);
    if (mhz >= 2400UL && mhz < 2500UL)
        return "2.4 GHz";
    if (mhz >= 4900UL && mhz < 5925UL)
        return "5 GHz";
    if (mhz >= 5925UL && mhz <= 7125UL)
        return "6 GHz";
    return NULL;
}

/* ---- 0.19: /STATUS security details ---- */

/* Defined further down. */
static unsigned long get_le32(const unsigned char *p);
static const char *reason_text(unsigned long r);
static const char *iwpa_error_text(unsigned long e);
static const char *sae_error_text(unsigned long e);

/* The security element the association request announced, as the driver
 * returns it through OID_802_11_ASSOCIATION_INFORMATION (an RSN element, id
 * 0x30, or a WPA vendor element, id 0xDD OUI 00:50:F2 type 1).  The request
 * carries exactly one pairwise suite and one AKM suite, so what it announced
 * is what this association uses. */
struct sec_info {
    int rsn;                      /* 1 RSN (WPA2/WPA3), 0 WPA vendor element */
    unsigned char group[4];       /* OUI and type */
    unsigned char pairwise[4];
    unsigned char akm[4];
    unsigned pairwise_count;
    unsigned akm_count;
    unsigned caps;                /* RSN capabilities (0 for WPA) */
    int have_caps;
    int have_gmgmt;
    unsigned char gmgmt[4];       /* group management cipher (BIP) */
};

static unsigned get_le16(const unsigned char *p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8);
}

/* ie: the whole element, id and length included.  Returns 1 when it parsed. */
static int parse_sec_ie(const unsigned char *ie, unsigned len,
                        struct sec_info *s)
{
    unsigned total;
    unsigned pos;
    unsigned n;

    memset(s, 0, sizeof(*s));
    if (len < 2U)
        return 0;
    total = 2U + (unsigned)ie[1];
    if (total > len)
        return 0;
    if (ie[0] == 0x30U) {
        s->rsn = 1;
        pos = 2U;
    } else if (ie[0] == 0xDDU && total >= 6U && ie[2] == 0x00U &&
               ie[3] == 0x50U && ie[4] == 0xF2U && ie[5] == 0x01U) {
        s->rsn = 0;
        pos = 6U;
    } else {
        return 0;
    }
    if (total - pos < 8U || get_le16(ie + pos) != 1U)     /* version */
        return 0;
    pos += 2U;
    memcpy(s->group, ie + pos, 4);
    pos += 4U;
    n = get_le16(ie + pos);                              /* pairwise suites */
    pos += 2U;
    if (n == 0U || total - pos < 4U * n)
        return 0;
    s->pairwise_count = n;
    memcpy(s->pairwise, ie + pos, 4);
    pos += 4U * n;
    if (total - pos < 2U)
        return 0;
    n = get_le16(ie + pos);                              /* AKM suites */
    pos += 2U;
    if (n == 0U || total - pos < 4U * n)
        return 0;
    s->akm_count = n;
    memcpy(s->akm, ie + pos, 4);
    pos += 4U * n;
    if (s->rsn && total - pos >= 2U) {
        s->caps = get_le16(ie + pos);
        s->have_caps = 1;
        pos += 2U;
        if (total - pos >= 2U) {                         /* PMKIDs */
            n = get_le16(ie + pos);
            pos += 2U;
            if (total - pos >= 16U * n) {
                pos += 16U * n;
                if (total - pos >= 4U) {
                    memcpy(s->gmgmt, ie + pos, 4);
                    s->have_gmgmt = 1;
                }
            }
        }
    }
    return 1;
}

static int suite_standard(const unsigned char suite[4], int rsn)
{
    if (rsn)
        return suite[0] == 0x00U && suite[1] == 0x0FU && suite[2] == 0xACU;
    return suite[0] == 0x00U && suite[1] == 0x50U && suite[2] == 0xF2U;
}

/* Cipher suite type (IEEE 802.11 Table 9-149; WPA uses 1, 2, 4, 5 alike). */
static void cipher_text(const unsigned char suite[4], int rsn, char *out,
                        size_t size)
{
    const char *name = NULL;
    if (suite_standard(suite, rsn)) {
        switch (suite[3]) {
        case 1:  name = "WEP-40"; break;
        case 2:  name = "TKIP"; break;
        case 4:  name = "CCMP"; break;
        case 5:  name = "WEP-104"; break;
        case 6:  name = "BIP-CMAC-128"; break;
        case 8:  name = "GCMP-128"; break;
        case 9:  name = "GCMP-256"; break;
        case 10: name = "CCMP-256"; break;
        default: break;
        }
    }
    if (name)
        sprintf(out, "%.*s", (int)(size - 1U), name);
    else
        sprintf(out, "vendor %02x-%02x-%02x:%u", suite[0], suite[1], suite[2],
                (unsigned)suite[3]);
}

/* 0.19: the security of the association, from the announced element. */
static void security_text(const struct sec_info *s, char *out, size_t size)
{
    const char *text = NULL;
    unsigned type = s->akm[3];
    char other[48];

    if (suite_standard(s->akm, s->rsn)) {
        if (s->rsn) {
            switch (type) {
            case 1:  text = "WPA2-Enterprise (802.1X)"; break;
            case 2:  text = "WPA2-Personal (PSK)"; break;
            case 3:  text = "WPA2-Enterprise (FT-802.1X)"; break;
            case 4:  text = "WPA2-Personal (FT-PSK)"; break;
            case 5:  text = "WPA2-Enterprise (802.1X-SHA256)"; break;
            case 6:  text = "WPA2-Personal (PSK-SHA256)"; break;
            case 8:  text = "WPA3-Personal (SAE)"; break;
            case 9:  text = "WPA3-Personal (FT-SAE)"; break;
            case 18: text = "OWE (Enhanced Open)"; break;
            default: break;
            }
        } else {
            switch (type) {
            case 1:  text = "WPA-Enterprise (802.1X)"; break;
            case 2:  text = "WPA-Personal (PSK)"; break;
            default: break;
            }
        }
    }
    if (!text) {
        sprintf(other, "%s, key management %02x-%02x-%02x:%u",
                s->rsn ? "RSN" : "WPA", s->akm[0], s->akm[1], s->akm[2],
                type);
        text = other;
    }
    sprintf(out, "%.*s", (int)(size - 1U), text);
}

static const char *supp_state_text(unsigned long state)
{
    switch (state) {
    case 0: return "idle";
    case 1: return "waiting for message 1";
    case 2: return "message 2 sent, waiting for message 3";
    case 3: return "complete";
    case 4: return "failed";
    default: return "unknown state";
    }
}

/* 0.19: security, ciphers, PMF, supplicant and key state, last AP disconnect.
 * Everything comes from OIDs; none of it changes the driver.
 *
 * Open or secured, and which suites: the element the association request
 * announced (OID_802_11_ASSOCIATION_INFORMATION).  Driver or external
 * supplicant: the driver's supplicant status (OID 0xFFFFFF21): the driver
 * runs exactly one of its own supplicant and WPA_SUPPLICANT.EXE.  The driver
 * has no GET for the 802.1X state WPA_SUPPLICANT.EXE sets (0xFFFFFF0B), so
 * "WPA_SUPPLICANT.EXE" is an inference (secured link, driver supplicant not
 * running it) and not a check of the process. */
static void show_security(DRIVER_HANDLE handle, int connected)
{
    unsigned char ai[160];
    unsigned char st[IWM_IWPA_STATUS_LEN3];
    struct oid_error error;
    struct sec_info sec;
    char a[48];
    char b[48];
    char line[160];
    unsigned long ai_len = 0;
    unsigned long ie_len = 0;
    unsigned long ie_off = 0;
    unsigned long flags = 0;
    unsigned long state = 0;
    unsigned long sae = 0;
    uint32_t enc = 0;
    int have_ai;
    int have_sec = 0;
    int have_enc;
    int have_st;
    int open_link = 0;
    int enabled = 0;
    int active = 0;
    int secured;

    have_ai = oid_get(handle, OID_802_11_ASSOCIATION_INFORMATION, ai,
                      sizeof(ai), &error);
    if (have_ai) {
        ai_len = (unsigned long)read_u32(ai);
        if (ai_len < 40UL || ai_len > sizeof(ai) || !(ai[4] & 1U) ||
            !connected) {
            have_ai = 0;                 /* not associated, or not recorded */
        } else {
            ie_len = (unsigned long)read_u32(ai + 16);
            ie_off = (unsigned long)read_u32(ai + 20);
            if (ie_len == 0UL) {
                open_link = 1;
            } else if (ie_off >= 40UL && ie_off <= ai_len &&
                       ie_len <= ai_len - ie_off) {
                have_sec = parse_sec_ie(ai + ie_off, (unsigned)ie_len, &sec);
            }
        }
    }

    have_enc = oid_get(handle, OID_802_11_ENCRYPTION_STATUS, &enc,
                       sizeof(enc), &error);

    memset(st, 0, sizeof(st));
    have_st = oid_get(handle, OID_IWM_IWPA_STATUS, st, sizeof(st), &error);
    if (have_st) {
        enabled = get_le32(st + 4) != 0UL;
        state = get_le32(st + 8);
        flags = get_le32(st + 60);
        active = (flags & IWM_IWPA_S_ACTIVE) != 0UL;
        sae = get_le32(st + 72);
    }

    if (connected) {
        if (have_sec) {
            security_text(&sec, line, sizeof(line));
            printf("%-13s %s\n", "Security:", line);
            cipher_text(sec.pairwise, sec.rsn, a, sizeof(a));
            cipher_text(sec.group, sec.rsn, b, sizeof(b));
            printf("%-13s %s pairwise, %s group\n", "Ciphers:", a, b);
            if (sec.rsn && sec.have_caps) {
                printf("%-13s %s", "PMF:",
                       (sec.caps & 0x0040U) ? "required" :
                       (sec.caps & 0x0080U) ? "capable, not required" :
                                              "not used");
                if (sec.have_gmgmt && (sec.caps & 0x00C0U)) {
                    cipher_text(sec.gmgmt, 1, a, sizeof(a));
                    printf(" (%s)", a);
                }
                putchar('\n');
            }
        } else if (open_link) {
            printf("%-13s %s\n", "Security:", "open (no encryption)");
        } else if (have_enc && enc == NDIS_802_11_ENCRYPTION_DISABLED) {
            printf("%-13s %s\n", "Security:",
                   "open (no encryption; the driver has no association record)");
        } else {
            printf("%-13s %s\n", "Security:",
                   have_ai ? "unknown (security element not recognised)" :
                             "unknown (the driver has no association record)");
        }

        secured = have_sec ||
                  (!open_link && have_enc &&
                   (enc == NDIS_802_11_ENCRYPTION_TKIP_ENABLED ||
                    enc == NDIS_802_11_ENCRYPTION_TKIP_KEY_ABSENT ||
                    enc == NDIS_802_11_ENCRYPTION_AES_ENABLED ||
                    enc == NDIS_802_11_ENCRYPTION_AES_KEY_ABSENT));
        if (open_link || (!have_sec && have_enc &&
                          enc == NDIS_802_11_ENCRYPTION_DISABLED)) {
            printf("%-13s %s\n", "Supplicant:", "none needed (open network)");
        } else if (!secured) {
            printf("%-13s %s\n", "Supplicant:", "unknown");
        } else if (enabled && active) {
            printf("%-13s %s\n", "Supplicant:",
                   "driver (internal supplicant)");
        } else if (enabled) {
            printf("%-13s %s\n", "Supplicant:",
                   "WPA_SUPPLICANT.EXE (inferred; driver supplicant idle)");
        } else if (have_st) {
            printf("%-13s %s\n", "Supplicant:",
                   "WPA_SUPPLICANT.EXE (inferred; driver supplicant off)");
        } else {
            printf("%-13s %s\n", "Supplicant:",
                   "WPA_SUPPLICANT.EXE (inferred; no driver supplicant)");
        }

        if (have_enc) {
            const char *keys =
                enc == NDIS_802_11_ENCRYPTION_AES_ENABLED ?
                    "pairwise key (CCMP) installed" :
                enc == NDIS_802_11_ENCRYPTION_AES_KEY_ABSENT ?
                    "no pairwise key yet: the 4-way handshake has not finished" :
                enc == NDIS_802_11_ENCRYPTION_TKIP_ENABLED ?
                    "TKIP requested (this driver installs CCMP keys only)" :
                enc == NDIS_802_11_ENCRYPTION_DISABLED ?
                    "none (encryption off)" : NULL;
            if (keys && secured)
                printf("%-13s %s\n", "Keys:", keys);
        }

        if (have_st && enabled && active) {
            printf("%-13s %s (PTK installs %lu, GTK installs %lu, failures %lu)\n",
                   "Handshake:", supp_state_text(state), get_le32(st + 40),
                   get_le32(st + 44), get_le32(st + 48));
            if (get_le32(st + 12))
                printf("%-13s %s\n", "Last error:",
                       iwpa_error_text(get_le32(st + 12)));
            if (((sae >> 16) & 1UL) != 0UL && ((sae >> 8) & 0xffUL) != 0UL)
                printf("%-13s %s\n", "SAE error:",
                       sae_error_text((sae >> 8) & 0xffUL));
        }
    } else if (have_st && enabled) {
        printf("%-13s %s\n", "Supplicant:",
               ((sae >> 16) & 1UL) != 0UL ?
                   "driver, WPA3 (SAE) set for the next connection" :
                   "driver, WPA2 (PSK) set for the next connection");
    }

    /* The AP's last disconnect (d112 or later), connected or not. */
    if (have_st) {
        unsigned long info = get_le32(st + 64);
        unsigned long count = get_le32(st + 68);
        if (info) {
            printf("%-13s %s, reason %lu (%s)\n", "Last AP drop:",
                   ((info >> 16) & 0xffUL) == 0xa0UL ? "disassociation" :
                                                       "deauthentication",
                   info & 0xffffUL, reason_text(info & 0xffffUL));
            printf("%-13s %lu since the driver loaded%s\n", "AP drops:",
                   count, ((info >> 24) & 0x0fUL) == 2UL ?
                          " (the last one during the handshake)" : "");
        }
    }
}

/* 0.18: /STATUS.  Read-only: radio switch, link state and, while associated,
 * SSID, BSSID, band and channel, transmit rate and signal level, (0.19: MAC
 * address, security, supplicant, key state, last AP disconnect,) then the DHCP
 * client SSIDCONNECT recorded for the interface and the IPv4 address
 * "netstat -a" lists for it.  Returns 0 only when the basic link query
 * fails. */
static int show_status(DRIVER_HANDLE handle, const struct options *opt)
{
    static char text[4096];
    struct oid_error error;
    struct ndis_ssid current;
    unsigned char bssid[6];
    unsigned char mac[6];
    char iface[IFACE_MAX_BYTES + 1U];
    char ssid_text[SSID_MAX_BYTES + 1U];
    char ip[16];
    char mask[16];
    char line[96];
    const char *problem = NULL;
    unsigned long iface_number = 0;
    unsigned long found_interface = 0;
    int match;
    uint32_t link = 0;
    uint32_t value = 0;
    uint32_t frequency = 0;
    int32_t rssi = 0;
    int radio_on = 1;
    int have_radio;
    int connected;
    int rec;

    if (!opt->quiet)
        puts("SSIDCONNECT: current connection status.");

    have_radio = radio_query(handle, &radio_on);
    printf("%-13s %s\n", "Radio:",
           !have_radio ? "state not reported by this driver" :
           radio_on ? "on" : "off (switch on with /RADIO on)");

    if (!oid_get(handle, OID_PRIVATE_WRAPPER_LINKSTATUS, &link, sizeof(link),
                 &error)) {
        report_oid_failure("read the link status",
                           OID_PRIVATE_WRAPPER_LINKSTATUS, &error);
        return 0;
    }
    connected = (link & NDIS_LINK_CONNECTED) != 0UL;
    printf("%-13s %s\n", "Link:", connected ? "connected" : "not connected");

    /* 0.19: the adapter's own MAC address (omitted when not reported). */
    if (oid_get(handle, OID_802_3_CURRENT_ADDRESS, mac, sizeof(mac), &error))
        printf("%-13s %02x:%02x:%02x:%02x:%02x:%02x\n", "MAC:", mac[0],
               mac[1], mac[2], mac[3], mac[4], mac[5]);

    if (connected) {
        if (oid_get(handle, OID_802_11_SSID, &current, sizeof(current),
                    &error) && current.length != 0U &&
            current.length <= SSID_MAX_BYTES) {
            copy_printable_ssid(ssid_text, current.ssid, current.length);
            printf("%-13s %s\n", "SSID:", ssid_text);
        } else {
            printf("%-13s %s\n", "SSID:", "unknown");
        }

        if (oid_get(handle, OID_802_11_BSSID, bssid, 6, &error)) {
            printf("%-13s %02x:%02x:%02x:%02x:%02x:%02x\n", "BSSID:",
                   bssid[0], bssid[1], bssid[2], bssid[3], bssid[4],
                   bssid[5]);
        } else {
            memset(bssid, 0, sizeof(bssid));
            printf("%-13s %s\n", "BSSID:", "unknown");
        }

        /* The channel comes from the scan cache entry of the associated
         * BSS; without it only the band the driver reports is known. */
        if (find_bss_frequency(handle, bssid, &frequency)) {
            const char *band = band_text(frequency);
            printf("%-13s %s, channel %lu (%lu MHz)\n", "Channel:",
                   band ? band : "unknown band", frequency_channel(frequency),
                   (unsigned long)(frequency / 1000UL));
        } else if (oid_get(handle, OID_802_11_NETWORK_TYPE_IN_USE, &value,
                           sizeof(value), &error)) {
            printf("%-13s %s, channel not known (the BSS is not in the scan cache)\n",
                   "Channel:",
                   value == NDIS_NETWORK_TYPE_OFDM5 ? "5 GHz" :
                   value == NDIS_NETWORK_TYPE_OFDM24 ||
                   value == NDIS_NETWORK_TYPE_DS ? "2.4 GHz" :
                                                   "band unknown");
        } else {
            printf("%-13s %s\n", "Channel:", "unknown");
        }

        /* OID_GEN_LINK_SPEED counts 100 bit/s: 10000 per Mbit/s.  The IWM
         * driver reports the rate its rate table currently starts at. */
        if (oid_get(handle, OID_GEN_LINK_SPEED, &value, sizeof(value),
                    &error) && value != 0U)
            printf("%-13s %lu.%lu Mbit/s (current transmit rate)\n", "Speed:",
                   (unsigned long)(value / 10000UL),
                   (unsigned long)((value % 10000UL) / 1000UL));
        else
            printf("%-13s %s\n", "Speed:", "unknown");

        if (oid_get(handle, OID_802_11_RSSI, &rssi, sizeof(rssi), &error))
            printf("%-13s %ld dBm\n", "Signal:", (long)rssi);
        else
            printf("%-13s %s\n", "Signal:", "unknown");
    }

    /* 0.19: security, supplicant, key state, last AP disconnect. */
    show_security(handle, connected);

    /* DHCP and IP address: /INT, else the driver's own LAN number. */
    iface[0] = 0;
    if (opt->iface[0]) {
        strcpy(iface, opt->iface);
        iface_number = opt->iface_number;
    } else if (oid_get(handle, OID_PRIVATE_WRAPPER_LANNUMBER, &value,
                       sizeof(value), &error) && value <= 99UL) {
        sprintf(iface, "lan%lu", (unsigned long)value);
        iface_number = (unsigned long)value;
    }
    if (!iface[0]) {
        printf("%-13s %s\n", "DHCP:",
               "not shown (no /INT, and the driver reported no LAN number)");
        return 1;
    }

    rec = dhcp_record_read(iface);
    if (rec == DHCP_REC_NONE)
        printf("%-13s no client recorded for %s (static address, or a client SSIDCONNECT did not start)\n",
               "DHCP:", iface);
    else
        printf("%-13s %s (started by SSIDCONNECT on %s)\n", "DHCP:",
               dhcp_record_name(rec), iface);

    if (!platform_netstat_text(iface, text, sizeof(text), &problem)) {
        first_line(text, line, sizeof(line));
        printf("%-13s not available: %s%s%s\n", "IP address:", problem,
               line[0] ? ": " : "", line);
    } else if ((match = parse_netstat_addr(text, iface_number, ip, mask,
                                           &found_interface)) != 0) {
        printf("%-13s %s", "IP address:", ip);
        if (mask[0])
            printf("  netmask %s", mask);
        if (match == 1)
            printf("  (%s)\n", iface);
        else
            printf("  (netstat Interface %lu; none for %s)\n",
                   found_interface, iface);
    } else {
        printf("%-13s no address for %s in the netstat -a output\n",
               "IP address:", iface);
    }
    return 1;
}

static int wait_for_acknowledgement(DRIVER_HANDLE handle,
                                    const struct options *opt,
                                    unsigned char bssid[6], int32_t *rssi)
{
    unsigned long elapsed = 0;
    uint32_t link = 0;
    uint32_t media = 1;
    struct oid_error error;

    while (elapsed <= opt->timeout_seconds * 1000UL) {
        if (oid_get(handle, OID_PRIVATE_WRAPPER_LINKSTATUS,
                    &link, sizeof(link), &error) &&
            oid_get(handle, OID_GEN_MEDIA_CONNECT_STATUS,
                    &media, sizeof(media), &error) &&
            (link & NDIS_LINK_CONNECTED) != 0 &&
            media == NDIS_MEDIA_CONNECTED &&
            read_link_details(handle, opt->ssid, bssid, rssi))
            return 1;
        if (elapsed == opt->timeout_seconds * 1000UL)
            break;
        platform_sleep(opt->poll_ms);
        elapsed += opt->poll_ms;
        if (elapsed > opt->timeout_seconds * 1000UL)
            elapsed = opt->timeout_seconds * 1000UL;
    }
    return 0;
}

/* ---- 0.12: the driver's own WPA2-PSK supplicant (/IWPA) ---- */

static int hex_nibble(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32); a 64-digit /PSK is
 * the PMK itself.  The driver never sees the passphrase. */
static void derive_pmk(const struct options *opt, unsigned char pmk[32])
{
    unsigned i;
    if (is_hex_key(opt->psk)) {
        for (i = 0; i < 32U; ++i)
            pmk[i] = (unsigned char)((hex_nibble(opt->psk[2U * i]) << 4) |
                                     hex_nibble(opt->psk[2U * i + 1U]));
        return;
    }
    iwm_pbkdf2_sha1((const unsigned char *)opt->psk, (unsigned)strlen(opt->psk),
                    (const unsigned char *)opt->ssid,
                    (unsigned)strlen(opt->ssid), 4096U, pmk, 32U);
}

static void put_le32(unsigned char *p, unsigned long v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

static unsigned long get_le32(const unsigned char *p)
{
    return (unsigned long)p[0] | ((unsigned long)p[1] << 8) |
           ((unsigned long)p[2] << 16) | ((unsigned long)p[3] << 24);
}

/* Entropy for the driver's nonce pool, added to its own TSC samples. */
static void fill_seed(unsigned char seed[32])
{
    unsigned long v[8];
    unsigned i;
    memset(v, 0, sizeof(v));
    v[0] = (unsigned long)time(NULL);
    v[1] = (unsigned long)clock();
    v[2] = (unsigned long)(size_t)&v;
    v[3] = (unsigned long)(size_t)seed;
#if defined(__OS2__)
    {
        ULONG info[3];
        PPIB ppib;
        PTIB ptib;
        if (DosQuerySysInfo(QSV_MS_COUNT, QSV_MS_COUNT, &info[0],
                            sizeof(ULONG)) == NO_ERROR)
            v[4] = info[0];
        if (DosGetInfoBlocks(&ptib, &ppib) == NO_ERROR)
            v[5] = ppib->pib_ulpid;
        if (DosQuerySysInfo(QSV_TIME_LOW, QSV_TIME_LOW, &info[1],
                            sizeof(ULONG)) == NO_ERROR)
            v[6] = info[1];
    }
#endif
    v[7] = (unsigned long)rand();
    for (i = 0; i < 8U; ++i)
        put_le32(seed + 4U * i, v[i]);
}

/* The NDIS modes the driver builds the association's RSN element from
 * (WPA2-PSK, CCMP), then the PMK for this SSID. */
static int prepare_iwpa_network(DRIVER_HANDLE handle, const struct options *opt)
{
    unsigned char cfg[IWM_IWPA_CFG_LEN];
    unsigned char pmk[32];
    struct oid_error error;
    uint32_t value;
    unsigned i;
    int ok;

    if (!set_u32(handle, OID_802_11_AUTHENTICATION_MODE,
                 NDIS_802_11_AUTH_AUTO, "set automatic authentication"))
        return 0;
    for (i = 0; i < 4U; ++i) {
        value = (uint32_t)i;
        if (!set_u32(handle, OID_802_11_REMOVE_WEP, value,
                     "remove stale WEP key"))
            return 0;
    }
    if (!set_u32(handle, OID_802_11_INFRASTRUCTURE_MODE,
                 NDIS_802_11_INFRASTRUCTURE, "set infrastructure mode") ||
        !set_u32(handle, OID_802_11_AUTHENTICATION_MODE,
                 NDIS_802_11_AUTH_WPA2_PSK, "set WPA2-PSK authentication") ||
        !set_u32(handle, OID_802_11_ENCRYPTION_STATUS,
                 NDIS_802_11_ENCRYPTION_AES_ENABLED, "enable AES (CCMP)") ||
        !set_u32(handle, OID_802_11_PRIVACY_FILTER,
                 NDIS_802_11_PRIVACY_ACCEPT_ALL, "set privacy filter"))
        return 0;

    if (opt->sae[0]) {                   /* 0.15: the password goes to the driver */
        unsigned char cfg2[IWM_IWPA_CFG2_LEN];
        memset(cfg2, 0, sizeof(cfg2));
        put_le32(cfg2, IWM_IWPA_VERSION2);
        put_le32(cfg2 + 4, IWM_IWPA_F_ENABLE);
        put_le32(cfg2 + 8, (unsigned long)strlen(opt->ssid));
        memcpy(cfg2 + 12, opt->ssid, strlen(opt->ssid));
        put_le32(cfg2 + 44, (unsigned long)strlen(opt->sae));
        memcpy(cfg2 + 48, opt->sae, strlen(opt->sae));
        fill_seed(cfg2 + 176);
        ok = oid_set(handle, OID_IWM_IWPA_CONFIG2, cfg2, sizeof(cfg2), &error);
        iwm_crypto_wipe(cfg2, sizeof(cfg2));
        if (!ok) {
            report_oid_failure("configure the driver's WPA3 supplicant",
                               OID_IWM_IWPA_CONFIG2, &error);
            if (error.ndis_status == 0xC00000BBUL)
                fputs("SSIDCONNECT: this driver has no WPA3 (SAE) support (driver d115 or later); use /WPA wpa3 /SAE with WPA_SUPPLICANT.EXE.\n",
                      stderr);
            return 0;
        }
        if (opt->scan) {
            value = 0;
            if (!set_u32(handle, OID_802_11_BSSID_LIST_SCAN, value,
                         "request scan"))
                return 0;
        }
        return 1;
    }
    if (!opt->quiet)
        printf("SSIDCONNECT: deriving the WPA2 key for \"%s\".\n", opt->ssid);
    derive_pmk(opt, pmk);
    memset(cfg, 0, sizeof(cfg));
    put_le32(cfg, IWM_IWPA_VERSION);
    put_le32(cfg + 4, IWM_IWPA_F_ENABLE);
    put_le32(cfg + 8, (unsigned long)strlen(opt->ssid));
    memcpy(cfg + 12, opt->ssid, strlen(opt->ssid));
    memcpy(cfg + 44, pmk, 32);
    fill_seed(cfg + 76);
    ok = oid_set(handle, OID_IWM_IWPA_CONFIG, cfg, sizeof(cfg), &error);
    iwm_crypto_wipe(pmk, sizeof(pmk));
    iwm_crypto_wipe(cfg, sizeof(cfg));
    if (!ok) {
        report_oid_failure("configure the driver's WPA2 supplicant",
                           OID_IWM_IWPA_CONFIG, &error);
        if (error.ndis_status == 0xC00000BBUL)
            fputs("SSIDCONNECT: this driver has no internal WPA supplicant; use /WPA without /IWPA.\n",
                  stderr);
        return 0;
    }

    if (opt->scan) {
        value = 0;
        if (!set_u32(handle, OID_802_11_BSSID_LIST_SCAN, value,
                     "request scan"))
            return 0;
    }
    return 1;
}

static const char *iwpa_error_text(unsigned long e)
{
    switch (e) {
    case 0: return "none";
    case 1: return "no key for this SSID";
    case 2: return "malformed EAPOL-Key frame";
    case 3: return "AP uses a key descriptor this driver does not support (WPA1/TKIP or SHA-256)";
    case 4: return "replayed frame";
    case 5: return "MIC check failed - wrong passphrase?";
    case 6: return "nonce mismatch between messages 1 and 3";
    case 7: return "key data did not decrypt";
    case 8: return "no group key in message 3";
    case 9: return "AP security element changed during the handshake";
    case 10: return "group cipher is not CCMP (TKIP group keys are not supported)";
    case 11: return "message out of order";
    default: return "unknown";
    }
}

/* 0.15: what the driver's SAE (WPA3) exchange did, after an association that
 * did not complete. */
static const char *sae_error_text(unsigned long e)
{
    switch (e) {
    case 1: return "no password is configured for this SSID";
    case 2: return "no SAE password element found";
    case 3: return "malformed SAE frame from the AP";
    case 4: return "the AP wants an SAE group other than 19 (P-256)";
    case 5: return "the AP's SAE commit scalar is invalid";
    case 6: return "the AP's SAE commit element is invalid";
    case 7: return "the AP reflected this station's own SAE commit";
    case 8: return "the AP's SAE confirm did not verify: the WPA3 password is probably wrong";
    case 9: return "the AP refused SAE authentication";
    case 10: return "the AP requires SAE hash-to-element (H2E); the driver offers hunting-and-pecking only";
    case 11: return "too many anti-clogging token requests";
    default: return "SAE failed";
    }
}

static void report_sae_state(DRIVER_HANDLE handle)
{
    unsigned char st[IWM_IWPA_STATUS_LEN3];
    struct oid_error error;
    unsigned long s, state, err, status;
    memset(st, 0, sizeof(st));
    if (!oid_get(handle, OID_IWM_IWPA_STATUS, st, sizeof(st), &error))
        return;
    s = get_le32(st + 72);
    if (!((s >> 16) & 1UL))
        return;                         /* not a WPA3 association, or d114 */
    state = s & 0xffUL;
    err = (s >> 8) & 0xffUL;
    status = get_le32(st + 76);
    if (err) {
        fprintf(stderr, "SSIDCONNECT: WPA3 (SAE) failed: %s", sae_error_text(err));
        if (status)
            fprintf(stderr, " (AP status code %lu)", status);
        fputs(".\n", stderr);
    } else if (state == 1UL) {
        fputs("SSIDCONNECT: WPA3 (SAE): the AP did not answer the commit (does the BSS offer SAE with CCMP and PMF, and accept this station?).\n",
              stderr);
    } else if (state == 2UL) {
        fputs("SSIDCONNECT: WPA3 (SAE): the AP's confirm never arrived.\n",
              stderr);
    } else if (state == 3UL) {
        fputs("SSIDCONNECT: WPA3 (SAE) authentication succeeded, but the association was not completed (see the driver log: assoc status).\n",
              stderr);
    }
}

/* 0.13: IEEE 802.11 reason codes an AP gives when it ends an association
 * (Table 9-49).  Others are printed as numbers. */
static const char *reason_text(unsigned long r)
{
    switch (r) {
    case 0xffffUL: return "protected frame: the reason is encrypted";
    case 1: return "unspecified";
    case 2: return "previous authentication no longer valid";
    case 3: return "station left";
    case 4: return "inactivity";
    case 5: return "AP cannot handle all associated stations";
    case 6: return "class 2 frame from a non-authenticated station";
    case 7: return "class 3 frame from a non-associated station";
    case 8: return "station left the BSS";
    case 9: return "station not authenticated";
    case 14: return "MIC failure";
    case 15: return "4-way handshake timeout";
    case 16: return "group key handshake timeout";
    case 17: return "security element differs from the handshake";
    case 23: return "802.1X authentication failed";
    case 34: return "too many unacknowledged frames";
    default: return "not a standard reason code (AP vendor specific)";
    }
}

/* st: IWM_IWPA_STATUS_LEN2 bytes, zeroed before the GET (a d111 driver
 * fills only 64, so dword 16 then reads 0). */
static void report_ap_loss(const unsigned char *st)
{
    unsigned long info = get_le32(st + 64);
    int sae = st[74] != 0;              /* 0.15: WPA3: the password was
                                           verified by SAE already */
    unsigned long r = info & 0xffffUL;
    if (!info) {
        fputs("SSIDCONNECT: the AP ended the association.\n", stderr);
        return;
    }
    fprintf(stderr,
            "SSIDCONNECT: the AP ended the association: %s, reason %lu (%s).\n",
            ((info >> 16) & 0xffUL) == 0xa0UL ? "disassociation" :
                                               "deauthentication",
            r, reason_text(r));
    /* 0.14 (driver d114): bits 24-27 = supplicant state at the loss; 2 =
     * message 2 sent, message 3 never came.  An AP that cannot verify
     * message 2 (wrong passphrase) just repeats message 1 and gives up with
     * reason 15; the driver never sees a MIC failure itself (LW1.log). */
    if (((info >> 24) & 0x0fUL) == 2UL && (r == 15UL || r == 2UL))
        fputs(sae ? "SSIDCONNECT: the AP never answered message 2 of the handshake (the WPA3 password was verified by SAE; see the AP's log).\n" :
                    "SSIDCONNECT: the AP never answered message 2 of the handshake: the passphrase is probably wrong.\n",
              stderr);
}

/* After the link is up: wait until the driver reports the pairwise key in
 * use and no key work pending.  0.13: then keep watching for
 * IWPA_SETTLE_MS: a.log (d111, LWEmp) - the AP disassociated the station
 * right after a completed handshake and DHCP was started on a dead link. */
#ifndef IWPA_SETTLE_MS
#define IWPA_SETTLE_MS 2000UL
#endif
static int wait_for_iwpa(DRIVER_HANDLE handle, const struct options *opt)
{
    unsigned char st[IWM_IWPA_STATUS_LEN3];
    const char *gen = opt->sae[0] ? "WPA3" : "WPA2";
    unsigned long elapsed = 0, settled = 0, got = 0;
    unsigned long state = 0, err = 0, flags = 0;
    unsigned long limit = opt->timeout_seconds * 1000UL;
    struct oid_error error;
    uint32_t link, media;
    int have = 0, done = 0;

    for (;;) {
        memset(st, 0, sizeof(st));
        if (oid_get_ex(handle, OID_IWM_IWPA_STATUS, st, sizeof(st), &got,
                       &error)) {
            have = 1;
            state = get_le32(st + 8);
            err = get_le32(st + 12);
            flags = get_le32(st + 60);
            if (flags & IWM_IWPA_S_LINK_LOST) {
                report_ap_loss(st);
                return 0;
            }
            link = 0;
            media = 1;
            if (done &&
                (!oid_get(handle, OID_PRIVATE_WRAPPER_LINKSTATUS, &link,
                          sizeof(link), &error) ||
                 !oid_get(handle, OID_GEN_MEDIA_CONNECT_STATUS, &media,
                          sizeof(media), &error) ||
                 !(link & NDIS_LINK_CONNECTED) ||
                 media != NDIS_MEDIA_CONNECTED || state != 3UL)) {
                fprintf(stderr,
                        "SSIDCONNECT: the link went down right after the %s handshake.\n",
                        gen);
                return 0;
            }
            if (!done && state == 3UL && (flags & IWM_IWPA_S_PTK_IN_USE) &&
                !(flags & IWM_IWPA_S_PENDING)) {
                done = 1;
                if (!opt->quiet)
                    printf("SSIDCONNECT: %s keys installed by the driver (m1 %lu m3 %lu, group %lu); checking the link for %lu ms.\n",
                           gen, get_le32(st + 16), get_le32(st + 24),
                           get_le32(st + 44), IWPA_SETTLE_MS);
            }
        }
        if (done && settled >= IWPA_SETTLE_MS)
            return 1;
        if (!done && elapsed >= limit)
            break;
        platform_sleep(opt->poll_ms);
        if (done)
            settled += opt->poll_ms;
        else
            elapsed += opt->poll_ms;
    }
    if (!have)
        fprintf(stderr, "SSIDCONNECT: the driver did not report its %s supplicant status.\n",
                gen);
    else {
        fprintf(stderr,
            "SSIDCONNECT: %s handshake not completed: state %lu, %s%s.\n",
            gen, state, iwpa_error_text(err),
            (flags & IWM_IWPA_S_ACTIVE) ? "" : " (supplicant not active on this association)");
        if (state == 2UL)          /* message 2 sent, no message 3 */
            fputs(opt->sae[0] ?
                  "SSIDCONNECT: the AP never answered message 2 of the handshake (the WPA3 password was verified by SAE; see the AP's log).\n" :
                  "SSIDCONNECT: the AP never answered message 2 of the handshake: the passphrase is probably wrong.\n",
                  stderr);
    }
    return 0;
}

int main(int argc, char **argv)
{
    struct options opt;
    DRIVER_HANDLE driver;
    unsigned long os2_rc = 0;
    unsigned long driver_lan = 0;
    unsigned long session_id = 0;
    unsigned long wpa_session_id = 0;
    uint32_t wireless = 0;
    uint32_t lan_number = 0;
    struct oid_error error;
    unsigned char bssid[6];
    int32_t rssi = 0;
    const char *dhcp_program = NULL;
    char wpa_config[WPA_PATH_MAX_BYTES + 1U];
    int wpa_temporary = 0;
    int wpa_connect;
    int parsed;

    parsed = parse_options(argc, argv, &opt);
    if (parsed > 0)
        return 0;
    if (parsed < 0)
        return EXIT_USAGE;
    wpa_connect = (opt.wpa != WPA_MODE_NONE || opt.wpa_conf_existing) &&
                  !opt.iwpa;

    if (!platform_open_driver(opt.device, &driver, &os2_rc)) {
        fprintf(stderr, "SSIDCONNECT: cannot open %s (OS/2 rc %lu).\n",
                opt.device, os2_rc);
        return EXIT_DRIVER;
    }

    if (!oid_get(driver, OID_PRIVATE_WRAPPER_ISWIRELESS,
                 &wireless, sizeof(wireless), &error) || wireless == 0) {
        fputs("SSIDCONNECT: selected GenMAC device is not a wireless adapter.\n",
              stderr);
        platform_close_driver(driver);
        return EXIT_DRIVER;
    }

    /* 0.18: /STATUS runs before the radio check below, so that a radio
     * that is switched off is reported and not refused. */
    if (opt.status_mode) {
        int shown = show_status(driver, &opt);
        platform_close_driver(driver);
        return shown ? 0 : EXIT_DRIVER;
    }

    /* 0.16: /RADIO.  Without /RADIO a scan or connect is refused while the
     * driver reports the radio off, with the reason, instead of failing at
     * OID_802_11_SSID with ADAPTER_NOT_READY. */
    {
        int radio_on = 1;
        int have_radio = radio_query(driver, &radio_on);
        if (opt.radio != RADIO_KEEP && !have_radio) {
            fprintf(stderr,
                    "SSIDCONNECT: %s does not support the radio switch (private OID %08lx; IWM driver d127 or later).\n",
                    opt.device, (unsigned long)OID_IWM_RADIO);
            platform_close_driver(driver);
            return EXIT_DRIVER;
        }
        if (opt.radio == RADIO_OFF) {
            if (!opt.quiet)
                fputs(radio_on ? "SSIDCONNECT: disabling the radio.\n" :
                      "SSIDCONNECT: the radio is already disabled.\n", stdout);
            if (!radio_switch(driver, 0)) {
                platform_close_driver(driver);
                return EXIT_CONNECT;
            }
            if (!wait_for_disconnection(driver, &opt)) {
                fprintf(stderr,
                        "SSIDCONNECT: radio disabled, but link-down was not confirmed within %lu seconds.\n",
                        opt.timeout_seconds);
                platform_close_driver(driver);
                return EXIT_TIMEOUT;
            }
            platform_close_driver(driver);
            if (!opt.quiet)
                printf("SSIDCONNECT: radio disabled; scans and connects are refused until /RADIO on.\n");
            if (opt.stop_delete) {
                const char *failed_at = NULL;
                if (!platform_stop_delete(opt.iface, opt.quiet, &failed_at,
                                          &os2_rc)) {
                    fprintf(stderr,
                            "SSIDCONNECT: radio disabled, but /SD cleanup failed at %s for %s (OS/2 rc %lu).\n",
                            failed_at, opt.iface, os2_rc);
                    return EXIT_DHCP;
                }
                if (!opt.quiet)
                    printf("SSIDCONNECT: DHCP state stopped and %s deleted; DHCP was not restarted.\n",
                           opt.iface);
            }
            return 0;
        }
        if (opt.radio == RADIO_ON) {
            if (!radio_switch(driver, 1)) {
                platform_close_driver(driver);
                return EXIT_CONNECT;
            }
            if (!opt.quiet)
                fputs(radio_on ? "SSIDCONNECT: the radio is already enabled.\n" :
                      "SSIDCONNECT: radio enabled.\n", stdout);
            if (opt.radio_only) {
                platform_close_driver(driver);
                return 0;
            }
        } else if (have_radio && !radio_on && !opt.disconnect_mode) {
            fputs("SSIDCONNECT: the radio is disabled; add /RADIO on.\n", stderr);
            platform_close_driver(driver);
            return EXIT_CONNECT;
        }
    }

    if (opt.list_mode) {
        int ok = list_scan_cache(driver, opt.scan, opt.quiet);
        platform_close_driver(driver);
        return ok ? 0 : EXIT_CONNECT;
    }

    if (opt.disconnect_mode) {
        int target = verify_disconnect_target(driver, opt.ssid, bssid);
        if (!target) {
            platform_close_driver(driver);
            return EXIT_CONNECT;
        }
        if (target == 2) {
            /* 0.13: already disassociated (a.log: the AP had ended it).
             * Nothing to send; /SD still cleans up the interface. */
            unsigned char st[IWM_IWPA_STATUS_LEN3];
            memset(st, 0, sizeof(st));
            if (!opt.quiet) {
                printf("SSIDCONNECT: adapter is not associated; no disassociate needed.\n");
                if (oid_get(driver, OID_IWM_IWPA_STATUS, st, sizeof(st),
                            &error) && get_le32(st + 68)) {
                    unsigned long info = get_le32(st + 64);
                    printf("SSIDCONNECT: last AP disconnect: %s, reason %lu (%s)%s.\n",
                           ((info >> 16) & 0xffUL) == 0xa0UL ?
                               "disassociation" : "deauthentication",
                           info & 0xffffUL, reason_text(info & 0xffffUL),
                           ((info >> 24) & 0x0fUL) == 2UL ?
                               " during the handshake" : "");
                }
            }
            platform_close_driver(driver);
            if (opt.stop_delete) {
                const char *failed_at = NULL;
                if (!platform_stop_delete(opt.iface, opt.quiet, &failed_at,
                                          &os2_rc)) {
                    fprintf(stderr,
                            "SSIDCONNECT: /SD cleanup failed at %s for %s (OS/2 rc %lu).\n",
                            failed_at, opt.iface, os2_rc);
                    return EXIT_DHCP;
                }
                if (!opt.quiet)
                    printf("SSIDCONNECT: DHCP state stopped and %s deleted; DHCP was not restarted.\n",
                           opt.iface);
            }
            return 0;
        }
        if (!opt.quiet)
            printf("SSIDCONNECT: disassociating from \"%s\"; BSSID %02x:%02x:%02x:%02x:%02x:%02x.\n",
                   opt.ssid, bssid[0], bssid[1], bssid[2], bssid[3],
                   bssid[4], bssid[5]);
        if (!request_disassociate(driver)) {
            platform_close_driver(driver);
            return EXIT_CONNECT;
        }
        if (!opt.quiet)
            printf("SSIDCONNECT: disassociate request acknowledged; waiting for link-down confirmation.\n");
        if (!wait_for_disconnection(driver, &opt)) {
            fprintf(stderr,
                    "SSIDCONNECT: no confirmed disassociation from \"%s\" within %lu seconds.\n",
                    opt.ssid, opt.timeout_seconds);
            platform_close_driver(driver);
            return EXIT_TIMEOUT;
        }
        if (!opt.quiet)
            printf("SSIDCONNECT: disassociated from \"%s\".\n", opt.ssid);
        platform_close_driver(driver);
        if (opt.stop_delete) {
            const char *failed_at = NULL;
            if (!platform_stop_delete(opt.iface, opt.quiet, &failed_at,
                                      &os2_rc)) {
                fprintf(stderr,
                        "SSIDCONNECT: disassociated, but /SD cleanup failed at %s for %s (OS/2 rc %lu).\n",
                        failed_at, opt.iface, os2_rc);
                return EXIT_DHCP;
            }
            if (!opt.quiet)
                printf("SSIDCONNECT: DHCP state stopped and %s deleted; DHCP was not restarted.\n",
                       opt.iface);
        }
        return 0;
    }

    if (oid_get(driver, OID_PRIVATE_WRAPPER_LANNUMBER,
                &lan_number, sizeof(lan_number), &error)) {
        driver_lan = (unsigned long)lan_number;
        if (!opt.quiet && driver_lan != opt.iface_number)
            fprintf(stderr,
                "SSIDCONNECT: warning: driver reports lan%lu; DHCP will use requested %s.\n",
                driver_lan, opt.iface);
    }

    if (wpa_connect && opt.ssid_from_conf) {
        int conf_bssid = 0;
        unsigned char cb[6];
        unsigned nets = conf_network_info(opt.wpa_conf, opt.ssid, cb,
                                          &conf_bssid);
        if (!nets) {
            fprintf(stderr, "SSIDCONNECT: no network block in \"%s\".\n",
                    opt.wpa_conf);
            platform_close_driver(driver);
            return EXIT_CONNECT;
        }
        if (conf_bssid && !opt.have_bssid) {
            memcpy(opt.bssid, cb, 6);
            opt.have_bssid = 1;
        }
        if (!opt.quiet) {
            if (opt.ssid[0])
                printf("SSIDCONNECT: SSID \"%s\" from %s.\n", opt.ssid,
                       opt.wpa_conf);
            else
                printf("SSIDCONNECT: %u network blocks in %s; any SSID is accepted.\n",
                       nets, opt.wpa_conf);
        }
    }
    if (wpa_connect) {
        /* 0.10: the OS/2 wpa_supplicant accepts bssid= in its network block
         * but never sets OID_802_11_BSSID, so the driver chose the BSS by
         * itself (d83: the 2.4 GHz one).  /BSSID sets it here, before the
         * supplicant starts; without /BSSID it is reset to "any". */
        if (opt.have_bssid) {
            if (!request_bssid(driver, opt.bssid, 1)) {
                platform_close_driver(driver);
                return EXIT_CONNECT;
            }
            if (!opt.quiet)
                printf("SSIDCONNECT: association restricted to BSSID %02x:%02x:%02x:%02x:%02x:%02x.\n",
                       opt.bssid[0], opt.bssid[1], opt.bssid[2],
                       opt.bssid[3], opt.bssid[4], opt.bssid[5]);
        } else {
            static const unsigned char any_bssid[6] =
                { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
            (void)request_bssid(driver, any_bssid, 0);
        }
        if (!prepare_wpa_config(&opt, wpa_config, &wpa_temporary)) {
            fprintf(stderr,
                    "SSIDCONNECT: unable to %s WPA configuration file.\n",
                    opt.wpa_conf_existing ? "open existing" : "create temporary");
            platform_close_driver(driver);
            return EXIT_CONNECT;
        }
        if (!platform_launch_wpa(&opt, wpa_config, wpa_temporary,
                                 &wpa_session_id, &os2_rc)) {
            fprintf(stderr,
                    "SSIDCONNECT: unable to launch WPA_SUPPLICANT.EXE (OS/2 rc %lu).\n",
                    os2_rc);
            if (wpa_temporary && opt.keep_conf)
                fprintf(stderr,
                        "SSIDCONNECT: WPA configuration kept at \"%s\" (/KEEPCONF).\n",
                        wpa_config);
            platform_close_driver(driver);
            return EXIT_CONNECT;
        }
        if (!opt.quiet) {
            if (wpa_temporary)
                printf("SSIDCONNECT: launched WPA_SUPPLICANT.EXE for %s using generated %s configuration (session %lu).\n",
                       opt.iface, wpa_mode_label(opt.wpa), wpa_session_id);
            else
                printf("SSIDCONNECT: launched WPA_SUPPLICANT.EXE for %s using persistent configuration \"%s\" (session %lu).\n",
                       opt.iface, wpa_config, wpa_session_id);
            if (wpa_temporary && !opt.keep_conf)
                printf("SSIDCONNECT: temporary WPA configuration \"%s\" will be deleted when WPA_SUPPLICANT.EXE exits.\n",
                       wpa_config);
            printf("SSIDCONNECT: waiting for WPA association with %s%s%s.\n",
                   opt.ssid[0] ? "\"" : "", opt.ssid[0] ? opt.ssid : "any SSID",
                   opt.ssid[0] ? "\"" : "");
        }
        if (wpa_temporary && opt.keep_conf) {
            /* Printed even with /QUIET: the file stays behind and holds the
             * PSK in clear text. */
            printf("SSIDCONNECT: WPA configuration kept at \"%s\" (/KEEPCONF); it contains the PSK in clear text, delete it when done.\n",
                   wpa_config);
        }
    } else {
        if (!opt.quiet)
            printf("SSIDCONNECT: requesting %s association with \"%s\" via %s.\n",
                   opt.iwpa ? (opt.sae[0] ? "WPA3-Personal (driver supplicant)" :
                                            "WPA2-PSK (driver supplicant)") :
                              "open-network",
                   opt.ssid, opt.device);

        if (opt.iwpa ? !prepare_iwpa_network(driver, &opt)
                     : !prepare_open_network(driver, opt.scan)) {
            platform_close_driver(driver);
            return EXIT_CONNECT;
        }
        if (opt.have_bssid) {
            if (!request_bssid(driver, opt.bssid, 1)) {
                platform_close_driver(driver);
                return EXIT_CONNECT;
            }
            if (!opt.quiet)
                printf("SSIDCONNECT: association restricted to BSSID %02x:%02x:%02x:%02x:%02x:%02x.\n",
                       opt.bssid[0], opt.bssid[1], opt.bssid[2],
                       opt.bssid[3], opt.bssid[4], opt.bssid[5]);
        } else {
            static const unsigned char any_bssid[6] =
                { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
            (void)request_bssid(driver, any_bssid, 0);
        }
        if (!request_ssid(driver, opt.ssid)) {
            platform_close_driver(driver);
            return EXIT_CONNECT;
        }

        if (!opt.quiet)
            printf("SSIDCONNECT: SSID request acknowledged; waiting for link confirmation.\n");
    }

    if (!wait_for_acknowledgement(driver, &opt, bssid, &rssi)) {
        fprintf(stderr,
            "SSIDCONNECT: no confirmed association with \"%s\" within %lu seconds; DHCP not started.\n",
            opt.ssid, opt.timeout_seconds);
        if (opt.iwpa)
            report_sae_state(driver);
        platform_close_driver(driver);
        return EXIT_TIMEOUT;
    }

    if (!opt.quiet)
        printf("SSIDCONNECT: connected to \"%s\"; BSSID %02x:%02x:%02x:%02x:%02x:%02x, RSSI %ld dBm.\n",
               opt.ssid, bssid[0], bssid[1], bssid[2], bssid[3], bssid[4],
               bssid[5], (long)rssi);

    if (opt.iwpa && !wait_for_iwpa(driver, &opt)) {
        fputs("SSIDCONNECT: DHCP not started.\n", stderr);
        platform_close_driver(driver);
        return EXIT_TIMEOUT;
    }

    platform_close_driver(driver);

    if (opt.dhcp == DHCP_STATIC) {               /* 0.20 */
        const char *failed_at = NULL;
        if (!platform_set_static(opt.iface, opt.ip, opt.netmask, opt.quiet,
                                 &failed_at, &os2_rc)) {
            fprintf(stderr,
                "SSIDCONNECT: association succeeded, but setting the static address failed at %s for %s (rc %lu).\n",
                failed_at ? failed_at : "IFCONFIG.EXE", opt.iface, os2_rc);
            return EXIT_DHCP;
        }
        if (!opt.quiet)
            printf("SSIDCONNECT: static address %s netmask %s set on %s.\n",
                   opt.ip, opt.netmask, opt.iface);
        if (opt.gateway[0] &&
            !platform_set_gateway(opt.gateway, opt.quiet, &os2_rc)) {   /* 0.21 */
            fprintf(stderr,
                "SSIDCONNECT: the static address is set, but adding the default route via %s failed (rc %lu).\n",
                opt.gateway, os2_rc);
            return EXIT_DHCP;
        }
        if (opt.ndns) {                                                 /* 0.21 */
            const char *problem = NULL;
            if (!write_resolv2(opt.dns, opt.ndns, opt.quiet, &problem)) {
                fprintf(stderr,
                    "SSIDCONNECT: the static address is set, but the name servers were not written: %s.\n",
                    problem);
                return EXIT_DHCP;
            }
        }
        return 0;
    }

    if (!platform_start_dhcp(opt.dhcp, opt.iface, opt.stop_delete, opt.quiet,
                             &dhcp_program, &session_id, &os2_rc)) {
        fprintf(stderr,
            "SSIDCONNECT: association succeeded, but DHCP preparation/launch failed at %s for %s (OS/2 rc %lu).\n",
            dhcp_program, opt.iface, os2_rc);
        return EXIT_DHCP;
    }

    if (!opt.quiet) {
        if (opt.dhcp == DHCP_NONE)
            printf("SSIDCONNECT: DHCP launch suppressed for %s.\n", opt.iface);
        else
            printf("SSIDCONNECT: started %s for %s (session %lu).\n",
                   dhcp_program, opt.iface, session_id);
    }
    return 0;
}
