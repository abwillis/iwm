#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "iwm_pmf.h"

int main(void)
{
    static const uint8_t key[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    uint8_t frame[64], protected_frame[96], ipn[6] = { 1,0,0,0,0,0 };
    struct iwm_bip_key k;
    uint16_t n;
    memset(frame, 0, sizeof(frame));
    frame[0] = 0xc0;                         /* deauthentication */
    memset(frame + 4, 0xff, 6);              /* group addressed */
    frame[10] = 0x48; frame[11] = 0x91;
    memcpy(frame + 16, frame + 10, 6);
    frame[24] = 3;                           /* reason: leaving */
    n = iwm_bip_protect(key, 4, ipn, frame, 26, protected_frame,
                        sizeof(protected_frame));
    assert(n == 44);
    assert(protected_frame[26] == IWM_BIP_MMIE_ID);
    iwm_bip_init(&k);
    { uint8_t zero[6] = { 0 }; assert(iwm_bip_install(&k, 4, key, zero) == IWM_OK); }
    assert(iwm_bip_verify(&k, protected_frame, n) == IWM_OK);
    assert(iwm_bip_verify(&k, protected_frame, n) == IWM_ESTATE); /* replay */
    ++protected_frame[24];
    ipn[0] = 2;
    n = iwm_bip_protect(key, 4, ipn, frame, 26, protected_frame,
                        sizeof(protected_frame));
    protected_frame[24] ^= 1;                 /* MIC failure */
    assert(iwm_bip_verify(&k, protected_frame, n) == IWM_EFORMAT);
    iwm_bip_clear(&k);
    assert(!k.valid && k.key[0] == 0);

    /* d135: protected beacon (BIGTK id 6).  The MIC is computed with the
     * Timestamp zeroed, so a different timestamp still verifies; any other
     * body byte does not.  Known answer from an independent Python
     * implementation (cryptography CMAC, AAD per IEEE 802.11 BIP). */
    {
        static const uint8_t bcn[41] = {
            0x80,0x00,0x00,0x00, 0xff,0xff,0xff,0xff,0xff,0xff,
            0x48,0x91,0xd5,0x5f,0x32,0xa0, 0x48,0x91,0xd5,0x5f,0x32,0xa0,
            0x10,0x00,
            0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,   /* Timestamp */
            0x64,0x00, 0x11,0x04, 0x00,0x03,'l','a','b'
        };
        static const uint8_t kat_mic[8] = {
            0xef,0x0c,0x9b,0x6d,0x6a,0xdf,0x2c,0xb8
        };
        uint8_t b[96], ipn6[6] = { 1,0,0,0,0,0 }, zero[6] = { 0 };
        n = iwm_bip_protect(key, 6, ipn6, bcn, sizeof(bcn), b, sizeof(b));
        assert(n == 59 && memcmp(b + 51, kat_mic, 8) == 0);
        iwm_bip_init(&k);
        assert(iwm_bip_install(&k, 6, key, zero) == IWM_OK);
        b[24] ^= 0x5a;                       /* AP rewrote the timestamp */
        b[31] ^= 0xa5;
        assert(iwm_bip_verify(&k, b, n) == IWM_OK);
        ipn6[0] = 2;
        n = iwm_bip_protect(key, 6, ipn6, bcn, sizeof(bcn), b, sizeof(b));
        b[32] ^= 1;                          /* beacon interval: covered */
        assert(iwm_bip_verify(&k, b, n) == IWM_EFORMAT);
        iwm_bip_clear(&k);
    }
    puts("pmf BIP tests passed");
    return 0;
}
