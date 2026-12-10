// se-pkcs11 - PKCS#11 module that exposes Secure Enclave EC keys to OpenSSH.
//
// macOS can generate EC keys inside the Secure Enclave and keep them as
// CryptoTokenKit identities (`sc_auth create-ctk-identity`). Apple's
// /usr/lib/ssh-keychain.dylib hands such keys to OpenSSH only as P-256
// security keys (sk-ecdsa-sha2-nistp256@openssh.com). This module serves them
// over plain PKCS#11 instead, so OpenSSH sees ordinary ecdsa-sha2-nistp256,
// -nistp384 and -nistp521 keys. Private keys never leave the token: signing
// goes through SecKeyCreateSignature, and a key that requires Touch ID asks
// for it at every signature.
//
// Build with the Makefile next to this file (pkcs11.h is vendored from
// openssh-portable).
//
// Which keys are exposed
//   Token  Keys of tokens whose ID starts with $SE_PKCS11_TOKEN. The default,
//          "com.apple.ctkcard", is where sc_auth puts its identities.
//          SE_PKCS11_TOKEN='*' accepts every token, smart cards included.
//   Keys   An optional list of public key hashes, taken from the first of
//            $SE_PKCS11_KEYS       the list itself
//            $SE_PKCS11_KEYS_FILE  a file with the list
//            ~/.ssh/se-pkcs11.conf
//          A hash is the 40-hex-digit "Public Key Hash" that
//          `sc_auth list-ctk-identities` prints (not the -t ssh variant).
//          Entries are separated by whitespace, ';' or ','; '#' starts a
//          comment that runs to the end of the line. An empty variable counts
//          as unset.
//          No list, or an empty one, exposes every EC key of the token. A list
//          that is given but unusable (unreadable file, no valid entry)
//          exposes no keys at all. Problems are reported on stderr.
//   Touch ID
//          A key that requires Touch ID asks for it at every signature. The
//          entry "touch-id-reuse=SECONDS" in the key list lets one approval
//          cover further signatures with the same key for that many seconds.
//          That only matters in a process that signs more than once, such as
//          ssh-agent.
//
// Only what OpenSSH needs is implemented: one slot holding one token, a single
// find or sign operation at a time, CKM_ECDSA signatures. Every other PKCS#11
// function returns CKR_FUNCTION_NOT_SUPPORTED.

#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include "pkcs11.h"

#define LIB_VERSION_MAJOR   0
#define LIB_VERSION_MINOR   5
#define MANUFACTURER        "se-pkcs11"
#define TOKEN_LABEL         "Secure Enclave"

#define ENV_TOKEN           "SE_PKCS11_TOKEN"
#define ENV_KEYS            "SE_PKCS11_KEYS"
#define ENV_KEYS_FILE       "SE_PKCS11_KEYS_FILE"
#define DEFAULT_TOKEN       "com.apple.ctkcard"
#define DEFAULT_KEYS_FILE   ".ssh/se-pkcs11.conf"     // relative to $HOME
#define ANY_TOKEN           "*"
#define OPTION_TOUCH_ID_REUSE "touch-id-reuse="
#define MAX_TOUCH_ID_REUSE  86400       // seconds

#define SLOT_ID             1
#define MAX_KEYS            16          // keys exposed, and hashes in the key list
#define MAX_TEMPLATE        16          // attributes in one C_FindObjectsInit template
#define MAX_ATTR_LEN        160         // longest attribute value stored or produced
#define MAX_LABEL_LEN       128
#define KEY_ID_LEN          20          // SHA-1 of the public key, i.e. sc_auth's "Public Key Hash"
#define KEY_ID_HEX_LEN      (2 * KEY_ID_LEN)
#define MAX_EC_POINT_LEN    133         // uncompressed P-521 point: 0x04 || X || Y
#define MAX_KEYS_FILE_SIZE  (1024 * 1024)

_Static_assert(MAX_ATTR_LEN >= MAX_EC_POINT_LEN + 3, "CKA_EC_POINT must fit into MAX_ATTR_LEN");

typedef struct {
    unsigned char id[KEY_ID_LEN];           // CKA_ID of both objects of the key
    char          label[MAX_LABEL_LEN];     // CKA_LABEL: the identity's label
    unsigned char point[MAX_EC_POINT_LEN];  // public key: 0x04 || X || Y
    size_t        point_len;
    size_t        field_len;                // 32 (P-256), 48 (P-384) or 66 (P-521)
} se_key;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
#define LOCK()   pthread_mutex_lock(&g_lock)
#define UNLOCK() pthread_mutex_unlock(&g_lock)

// Configuration, read by C_Initialize.
static char          g_token[256] = DEFAULT_TOKEN;
static unsigned char g_wanted[MAX_KEYS][KEY_ID_LEN];
static int           g_nwanted;             // 0: no key list, expose every key
static int           g_list_broken;         // a key list was given but cannot be used
static long          g_touch_id_reuse;      // seconds one Touch ID approval lasts; 0: ask every time

// Keys found on the token, reloaded by C_Initialize and C_OpenSession.
static se_key g_keys[MAX_KEYS];
static size_t g_nkeys;

static CK_ULONG g_next_session = 1;

// State of C_FindObjects*. OpenSSH runs one operation at a time, so all
// sessions share it.
static struct {
    CK_ATTRIBUTE_TYPE type;
    CK_ULONG          len;
    unsigned char     val[MAX_ATTR_LEN];
} g_find[MAX_TEMPLATE];
static CK_ULONG g_nfind, g_find_next;
static int      g_finding;

// State of C_SignInit / C_Sign.
static se_key g_sign_key;
static int    g_signing;

// Authentication contexts that were approved and may be reused, one per key
// (see touch-id-reuse).
static struct {
    unsigned char id[KEY_ID_LEN];
    CFTypeRef     context;                  // NULL: unused
    time_t        expires;                  // on the monotonic clock
} g_approved[MAX_KEYS];

static void forget_approvals(void);

// ---------- configuration ----------

// Problems go to stderr: the terminal for ssh and ssh-keygen, the agent's
// stderr when ssh-agent loads the module.
__attribute__((format(printf, 1, 2)))
static void report(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs(MANUFACTURER ": ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int is_separator(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f' ||
           c == ';' || c == ',';
}

// A key list entry is valid if it is exactly 40 hex digits.
static int parse_key_id(const char *s, size_t len, unsigned char id[KEY_ID_LEN]) {
    if (len != KEY_ID_HEX_LEN) return 0;
    for (size_t i = 0; i < KEY_ID_LEN; i++) {
        int hi = hexval((unsigned char)s[2 * i]), lo = hexval((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        id[i] = (unsigned char)(hi << 4 | lo);
    }
    return 1;
}

static int key_listed(const unsigned char id[KEY_ID_LEN]) {
    for (int i = 0; i < g_nwanted; i++)
        if (memcmp(g_wanted[i], id, KEY_ID_LEN) == 0) return 1;
    return 0;
}

// Copies the start of an entry for a message, replacing unprintable bytes.
static void quote_entry(char *dst, size_t size, const char *s, size_t len) {
    size_t n = 0;
    for (; n < len && n + 4 < size; n++)              // keep room for "..." and NUL
        dst[n] = (s[n] >= 0x20 && s[n] < 0x7f) ? s[n] : '?';
    if (n < len) { memcpy(dst + n, "...", 3); n += 3; }
    dst[n] = 0;
}

// Is this entry the touch-id-reuse option? If so, sets g_touch_id_reuse; a bad
// value is reported and leaves it alone.
static int parse_option(const char *s, size_t len, const char *source) {
    size_t name_len = strlen(OPTION_TOUCH_ID_REUSE);
    if (len < name_len || memcmp(s, OPTION_TOUCH_ID_REUSE, name_len) != 0) return 0;
    long seconds = 0;
    int ok = len > name_len;
    for (size_t i = name_len; ok && i < len; i++) {
        ok = s[i] >= '0' && s[i] <= '9';
        if (ok) seconds = seconds * 10 + (s[i] - '0');
        if (seconds > MAX_TOUCH_ID_REUSE) ok = 0;
    }
    if (ok) {
        g_touch_id_reuse = seconds;
    } else {
        char text[52];
        quote_entry(text, sizeof text, s, len);
        report("%s: ignoring \"%s\": expected a number of seconds up to %d",
               source, text, MAX_TOUCH_ID_REUSE);
    }
    return 1;
}

// Adds the hashes of a key list to g_wanted and applies its options; invalid
// entries are reported and skipped. `source` names the list in messages.
// Returns the number of key entries, valid or not.
static int parse_key_list(const char *s, size_t len, const char *source) {
    int entries = 0, overflow = 0;
    size_t i = 0;
    while (i < len) {
        if (s[i] == '#') {                            // comment up to the end of the line
            while (i < len && s[i] != '\n') i++;
            continue;
        }
        if (is_separator(s[i])) { i++; continue; }

        size_t start = i;
        while (i < len && !is_separator(s[i]) && s[i] != '#') i++;
        if (parse_option(s + start, i - start, source)) continue;
        entries++;

        unsigned char id[KEY_ID_LEN];
        if (!parse_key_id(s + start, i - start, id)) {
            char text[52];
            quote_entry(text, sizeof text, s + start, i - start);
            report("%s: ignoring \"%s\": %s", source, text,
                   memchr(s + start, '=', i - start) ? "unknown option"
                                                     : "not a 40-digit hex key hash");
            continue;
        }
        if (key_listed(id)) continue;
        if (g_nwanted == MAX_KEYS) {
            if (!overflow) report("%s: more than %d keys listed, ignoring the rest", source, MAX_KEYS);
            overflow = 1;
            continue;
        }
        memcpy(g_wanted[g_nwanted++], id, KEY_ID_LEN);
    }
    return entries;
}

static void use_key_list(const char *s, size_t len, const char *source) {
    if (parse_key_list(s, len, source) > 0 && g_nwanted == 0) {
        report("%s: no valid key hash, exposing no keys", source);
        g_list_broken = 1;
    }
}

// Reads a whole key list file into a malloc'ed buffer. Returns NULL with
// errno set on failure.
static char *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    char *buf = NULL;
    size_t used = 0, cap = 0;
    int err = 0;
    for (;;) {
        if (used == cap) {
            if (cap >= MAX_KEYS_FILE_SIZE) { err = EFBIG; break; }
            cap = cap ? 2 * cap : 4096;
            char *bigger = realloc(buf, cap);
            if (!bigger) { err = ENOMEM; break; }
            buf = bigger;
        }
        size_t n = fread(buf + used, 1, cap - used, f);
        used += n;
        if (n == 0) {
            if (ferror(f)) err = errno ? errno : EIO;
            break;
        }
    }
    fclose(f);
    if (err) { free(buf); errno = err; return NULL; }
    *len = used;
    return buf;
}

// Fills g_wanted from the first key list source that is set, or leaves it
// empty (every key), and applies the options found there. Sets g_list_broken
// when a given list cannot be used.
static void load_key_list(void) {
    const char *keys = getenv(ENV_KEYS);
    if (keys && *keys) {
        use_key_list(keys, strlen(keys), ENV_KEYS);
        return;
    }

    const char *file = getenv(ENV_KEYS_FILE);
    char *default_file = NULL;
    int explicit = file && *file;
    if (!explicit) {
        const char *home = getenv("HOME");
        if (!home) return;
        if (asprintf(&default_file, "%s/%s", home, DEFAULT_KEYS_FILE) < 0) {
            report("out of memory, exposing no keys");
            g_list_broken = 1;
            return;
        }
        file = default_file;
    }

    size_t len = 0;
    char *text = read_file(file, &len);
    if (text) {
        use_key_list(text, len, file);
        free(text);
    } else if (explicit || (errno != ENOENT && errno != ENOTDIR)) {
        report("cannot read %s: %s, exposing no keys", file, strerror(errno));
        g_list_broken = 1;
    }                                                 // else: no default file, no list
    free(default_file);
}

static void load_config(void) {
    const char *token = getenv(ENV_TOKEN);
    snprintf(g_token, sizeof g_token, "%s", (token && *token) ? token : DEFAULT_TOKEN);

    g_nwanted = 0;
    g_list_broken = 0;
    g_touch_id_reuse = 0;
    forget_approvals();
    load_key_list();
}

static int key_wanted(const unsigned char id[KEY_ID_LEN]) {
    if (g_list_broken) return 0;
    return g_nwanted == 0 || key_listed(id);
}

static int token_matches(CFDictionaryRef item) {
    if (strcmp(g_token, ANY_TOKEN) == 0) return 1;
    CFStringRef token = (CFStringRef)CFDictionaryGetValue(item, kSecAttrTokenID);
    char buf[256];
    if (!token || CFGetTypeID(token) != CFStringGetTypeID() ||
        !CFStringGetCString(token, buf, sizeof buf, kCFStringEncodingUTF8))
        return 0;
    return strncmp(buf, g_token, strlen(g_token)) == 0;
}

// ---------- keys on the token ----------

// A new LocalAuthentication context (an LAContext object), or NULL if there
// is none to be had. A key looked up with a context of its own asks for Touch
// ID again; keys looked up without one ask only once per process.
static CFTypeRef copy_auth_context(void) {
    Class cls = objc_getClass("LAContext");
    if (!cls) return NULL;
    id (*send)(id, SEL) = (id (*)(id, SEL))objc_msgSend;
    return (CFTypeRef)send((id)cls, sel_registerName("new"));
}

// All private keys of all CryptoTokenKit tokens, with attributes and
// references. The references use auth_context unless it is NULL.
static CFArrayRef copy_token_keys(CFTypeRef auth_context) {
    const void *k[] = { kSecClass, kSecAttrKeyClass, kSecAttrAccessGroup, kSecReturnRef,
                        kSecReturnAttributes, kSecMatchLimit, kSecUseAuthenticationContext };
    const void *v[] = { kSecClassKey, kSecAttrKeyClassPrivate, kSecAttrAccessGroupToken, kCFBooleanTrue,
                        kCFBooleanTrue, kSecMatchLimitAll, auth_context };
    CFIndex n = (CFIndex)(sizeof k / sizeof k[0]) - (auth_context ? 0 : 1);
    CFDictionaryRef query = CFDictionaryCreate(NULL, k, v, n,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!query) return NULL;
    CFTypeRef out = NULL;
    OSStatus st = SecItemCopyMatching(query, &out);
    CFRelease(query);
    if (st != errSecSuccess || !out) return NULL;
    if (CFGetTypeID(out) != CFArrayGetTypeID()) { CFRelease(out); return NULL; }
    return (CFArrayRef)out;
}

// Fills k from a keychain item if it is an EC key of the selected token. If
// ref is not NULL, also returns the private key reference, retained.
static int read_key(CFDictionaryRef item, se_key *k, SecKeyRef *ref) {
    if (!token_matches(item)) return 0;

    SecKeyRef priv = (SecKeyRef)CFDictionaryGetValue(item, kSecValueRef);
    CFDataRef id = (CFDataRef)CFDictionaryGetValue(item, kSecAttrApplicationLabel);
    if (!priv || CFGetTypeID(priv) != SecKeyGetTypeID() ||
        !id || CFGetTypeID(id) != CFDataGetTypeID() || CFDataGetLength(id) != KEY_ID_LEN)
        return 0;

    SecKeyRef pub = SecKeyCopyPublicKey(priv);
    if (!pub) return 0;
    CFDataRef point = SecKeyCopyExternalRepresentation(pub, NULL);
    CFRelease(pub);
    if (!point) return 0;

    // An EC public key exports as an uncompressed point of 65, 97 or 133
    // bytes (P-256, P-384, P-521).
    CFIndex len = CFDataGetLength(point);
    const UInt8 *p = CFDataGetBytePtr(point);
    int ok = (len == 65 || len == 97 || len == MAX_EC_POINT_LEN) && p[0] == 0x04;
    if (ok) {
        memset(k, 0, sizeof *k);
        memcpy(k->id, CFDataGetBytePtr(id), KEY_ID_LEN);
        memcpy(k->point, p, (size_t)len);
        k->point_len = (size_t)len;
        k->field_len = ((size_t)len - 1) / 2;

        CFStringRef label = (CFStringRef)CFDictionaryGetValue(item, kSecAttrLabel);
        if (!label || CFGetTypeID(label) != CFStringGetTypeID() ||
            !CFStringGetCString(label, k->label, sizeof k->label, kCFStringEncodingUTF8))
            snprintf(k->label, sizeof k->label, "se-key");

        if (ref) { CFRetain(priv); *ref = priv; }
    }
    CFRelease(point);
    return ok;
}

static void reload_keys(void) {
    g_nkeys = 0;
    CFArrayRef items = copy_token_keys(NULL);
    if (!items) return;
    for (CFIndex i = 0; i < CFArrayGetCount(items) && g_nkeys < MAX_KEYS; i++) {
        se_key k;
        if (read_key((CFDictionaryRef)CFArrayGetValueAtIndex(items, i), &k, NULL) &&
            key_wanted(k.id))
            g_keys[g_nkeys++] = k;
    }
    CFRelease(items);
}

// Looks the private key up again right before signing, by its CKA_ID.
static SecKeyRef copy_private_key(const unsigned char id[KEY_ID_LEN], CFTypeRef auth_context) {
    CFArrayRef items = copy_token_keys(auth_context);
    if (!items) return NULL;
    SecKeyRef found = NULL;
    for (CFIndex i = 0; i < CFArrayGetCount(items) && !found; i++) {
        se_key k;
        SecKeyRef ref = NULL;
        if (read_key((CFDictionaryRef)CFArrayGetValueAtIndex(items, i), &k, &ref)) {
            if (memcmp(k.id, id, KEY_ID_LEN) == 0) found = ref;
            else CFRelease(ref);
        }
    }
    CFRelease(items);
    return found;
}

// ---------- objects ----------
// Key i is exposed as two objects: handle 2i+1 is its public key, 2i+2 its
// private key. Both carry the same CKA_ID, which is how OpenSSH pairs them.

static int handle_valid(CK_OBJECT_HANDLE h)         { return h >= 1 && h <= 2 * g_nkeys; }
static int handle_is_private(CK_OBJECT_HANDLE h)    { return (h - 1) % 2 == 1; }
static const se_key *handle_key(CK_OBJECT_HANDLE h) { return &g_keys[(h - 1) / 2]; }

// DER-encoded OIDs of the named curves.
static const unsigned char OID_P256[] = { 0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07 };
static const unsigned char OID_P384[] = { 0x06,0x05,0x2B,0x81,0x04,0x00,0x22 };
static const unsigned char OID_P521[] = { 0x06,0x05,0x2B,0x81,0x04,0x00,0x23 };

// CKA_EC_PARAMS: the curve's OID.
static int ec_params(const se_key *k, const void **val, CK_ULONG *len) {
    switch (k->field_len) {
    case 32: *val = OID_P256; *len = sizeof OID_P256; return 1;
    case 48: *val = OID_P384; *len = sizeof OID_P384; return 1;
    case 66: *val = OID_P521; *len = sizeof OID_P521; return 1;
    }
    return 0;
}

// CKA_EC_POINT: the uncompressed point wrapped in a DER OCTET STRING.
static CK_ULONG encode_ec_point(const se_key *k, unsigned char *out) {
    size_t n = 0;
    out[n++] = 0x04;                                  // OCTET STRING
    if (k->point_len >= 128) out[n++] = 0x81;         // long-form length (P-521)
    out[n++] = (unsigned char)k->point_len;
    memcpy(out + n, k->point, k->point_len);
    return n + k->point_len;
}

// Looks up one attribute of object h. *val may point into scratch
// (MAX_ATTR_LEN bytes), so use it before scratch goes away.
static int get_attribute(CK_OBJECT_HANDLE h, CK_ATTRIBUTE_TYPE type,
                         const void **val, CK_ULONG *len, unsigned char *scratch) {
    // Returned by pointer, so they must outlive the call.
    static const CK_BBOOL        BOOL_TRUE = CK_TRUE, BOOL_FALSE = CK_FALSE;
    static const CK_OBJECT_CLASS CLASS_PUBLIC = CKO_PUBLIC_KEY, CLASS_PRIVATE = CKO_PRIVATE_KEY;
    static const CK_KEY_TYPE     KEY_TYPE_EC = CKK_EC;

    if (!handle_valid(h)) return 0;
    const se_key *k = handle_key(h);
    int priv = handle_is_private(h);

    switch (type) {
    case CKA_CLASS:     *val = priv ? &CLASS_PRIVATE : &CLASS_PUBLIC; *len = sizeof(CK_OBJECT_CLASS); return 1;
    case CKA_KEY_TYPE:  *val = &KEY_TYPE_EC; *len = sizeof KEY_TYPE_EC; return 1;
    case CKA_TOKEN:     *val = &BOOL_TRUE;   *len = sizeof(CK_BBOOL);   return 1;
    case CKA_PRIVATE:   *val = &BOOL_FALSE;  *len = sizeof(CK_BBOOL);   return 1;
    case CKA_ID:        *val = k->id;        *len = KEY_ID_LEN;         return 1;
    case CKA_LABEL:     *val = k->label;     *len = strlen(k->label);   return 1;
    case CKA_SIGN:      *val = priv ? &BOOL_TRUE : &BOOL_FALSE; *len = sizeof(CK_BBOOL); return 1;
    case CKA_VERIFY:    *val = priv ? &BOOL_FALSE : &BOOL_TRUE; *len = sizeof(CK_BBOOL); return 1;
    case CKA_EC_PARAMS: return ec_params(k, val, len);
    case CKA_EC_POINT:  *val = scratch; *len = encode_ec_point(k, scratch); return 1;
    // Private keys only. OpenSSH reads CKA_ALWAYS_AUTHENTICATE after every C_SignInit.
    case CKA_SENSITIVE:
        if (!priv) return 0;
        *val = &BOOL_TRUE; *len = sizeof(CK_BBOOL); return 1;
    case CKA_EXTRACTABLE:
    case CKA_ALWAYS_AUTHENTICATE:
        if (!priv) return 0;
        *val = &BOOL_FALSE; *len = sizeof(CK_BBOOL); return 1;
    default:
        return 0;
    }
}

// ---------- signatures ----------
// SecKeyCreateSignature returns DER, SEQUENCE { INTEGER r, INTEGER s }, while
// PKCS#11 wants r || s with both halves left-padded to the field size.

static int der_read_length(const unsigned char **p, const unsigned char *end, size_t *len) {
    if (*p >= end) return 0;
    unsigned b = *(*p)++;
    if (b < 0x80) { *len = b; return 1; }
    int n = b & 0x7f;
    if (n < 1 || n > 2) return 0;
    size_t v = 0;
    while (n--) {
        if (*p >= end) return 0;
        v = (v << 8) | *(*p)++;
    }
    *len = v;
    return 1;
}

static int ecdsa_der_to_raw(const unsigned char *der, size_t der_len,
                            unsigned char *out, size_t field_len) {
    const unsigned char *p = der, *end = der + der_len;
    size_t len;
    if (p >= end || *p++ != 0x30 || !der_read_length(&p, end, &len)) return 0;
    for (int i = 0; i < 2; i++) {
        if (p >= end || *p++ != 0x02 || !der_read_length(&p, end, &len) ||
            len > (size_t)(end - p))
            return 0;
        const unsigned char *v = p;
        p += len;
        while (len > 0 && *v == 0) { v++; len--; }   // sign byte and leading zeros
        if (len > field_len) return 0;
        unsigned char *dst = out + (size_t)i * field_len;
        memset(dst, 0, field_len);
        memcpy(dst + (field_len - len), v, len);
    }
    return 1;
}

// OpenSSH passes the digest, not the message, so its length names the hash.
static SecKeyAlgorithm digest_algorithm(CK_ULONG len) {
    switch (len) {
    case 32: return kSecKeyAlgorithmECDSASignatureDigestX962SHA256;
    case 48: return kSecKeyAlgorithmECDSASignatureDigestX962SHA384;
    case 64: return kSecKeyAlgorithmECDSASignatureDigestX962SHA512;
    default: return kSecKeyAlgorithmECDSASignatureDigestX962;
    }
}

// Seconds on a clock that never jumps and keeps running while the Mac sleeps.
static time_t monotonic_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

// The functions below manage g_approved and need the lock.

static void forget_approval(size_t slot) {
    if (g_approved[slot].context) CFRelease(g_approved[slot].context);
    g_approved[slot].context = NULL;
}

static void forget_approvals(void) {
    for (size_t i = 0; i < MAX_KEYS; i++) forget_approval(i);
}

static void forget_key_approval(const unsigned char id[KEY_ID_LEN]) {
    for (size_t i = 0; i < MAX_KEYS; i++)
        if (g_approved[i].context && memcmp(g_approved[i].id, id, KEY_ID_LEN) == 0) forget_approval(i);
}

// The approved context of a key, retained, or NULL if there is none or its
// time is up. Forgets every context whose time is up.
static CFTypeRef copy_approved_context(const unsigned char id[KEY_ID_LEN], time_t now) {
    CFTypeRef found = NULL;
    for (size_t i = 0; i < MAX_KEYS; i++) {
        if (!g_approved[i].context) continue;
        if (now >= g_approved[i].expires) forget_approval(i);
        else if (memcmp(g_approved[i].id, id, KEY_ID_LEN) == 0) found = CFRetain(g_approved[i].context);
    }
    return found;
}

// Remembers the context a signature was just approved with, for
// g_touch_id_reuse seconds from now. Does nothing if reuse is off.
static void keep_approved_context(const unsigned char id[KEY_ID_LEN], CFTypeRef context, time_t now) {
    if (g_touch_id_reuse <= 0 || !context) return;
    size_t slot = MAX_KEYS;
    for (size_t i = 0; i < MAX_KEYS && slot == MAX_KEYS; i++)           // the key's own slot,
        if (g_approved[i].context && memcmp(g_approved[i].id, id, KEY_ID_LEN) == 0) slot = i;
    for (size_t i = 0; i < MAX_KEYS && slot == MAX_KEYS; i++)           // or a free one,
        if (!g_approved[i].context) slot = i;
    if (slot == MAX_KEYS) {                                             // or the first to expire
        slot = 0;
        for (size_t i = 1; i < MAX_KEYS; i++)
            if (g_approved[i].expires < g_approved[slot].expires) slot = i;
    }
    forget_approval(slot);
    memcpy(g_approved[slot].id, id, KEY_ID_LEN);
    g_approved[slot].context = CFRetain(context);
    g_approved[slot].expires = now + (time_t)g_touch_id_reuse;
}

// Signs with the private key of k, looked up with auth_context.
static CK_RV sign_with_context(const se_key *k, CFDataRef digest, SecKeyAlgorithm algorithm,
                               CFTypeRef auth_context, CK_BYTE *sig) {
    SecKeyRef key = copy_private_key(k->id, auth_context);
    if (!key) return CKR_KEY_HANDLE_INVALID;
    CFErrorRef err = NULL;
    CFDataRef der = SecKeyCreateSignature(key, algorithm, digest, &err);
    CFRelease(key);
    if (!der) {
        if (err) CFRelease(err);
        return CKR_FUNCTION_FAILED;
    }
    int ok = ecdsa_der_to_raw(CFDataGetBytePtr(der), (size_t)CFDataGetLength(der), sig, k->field_len);
    CFRelease(der);
    return ok ? CKR_OK : CKR_FUNCTION_FAILED;
}

// Signs a digest with the private key of k and writes r || s to sig. May wait
// for Touch ID, so it runs without the lock.
static CK_RV sign_digest(const se_key *k, const CK_BYTE *digest, CK_ULONG len, CK_BYTE *sig) {
    CFDataRef data = CFDataCreate(NULL, digest, (CFIndex)len);
    if (!data) return CKR_HOST_MEMORY;
    SecKeyAlgorithm algorithm = digest_algorithm(len);
    CK_RV rv = CKR_FUNCTION_FAILED;

    // With touch-id-reuse, first try the context of a recent approval.
    LOCK();
    CFTypeRef context = copy_approved_context(k->id, monotonic_seconds());
    UNLOCK();
    if (context) {
        rv = sign_with_context(k, data, algorithm, context, sig);
        CFRelease(context);
        if (rv != CKR_OK) {                           // it stopped working: ask again below
            LOCK();
            forget_key_approval(k->id);
            UNLOCK();
        }
    }

    // Otherwise the signature gets a context of its own, so a key that needs
    // Touch ID asks for it, also in a long-lived process such as ssh-agent's
    // helper.
    if (rv != CKR_OK) {
        context = copy_auth_context();
        rv = sign_with_context(k, data, algorithm, context, sig);
        if (rv == CKR_OK) {
            LOCK();
            keep_approved_context(k->id, context, monotonic_seconds());
            UNLOCK();
        }
        if (context) CFRelease(context);
    }
    CFRelease(data);
    return rv;
}

// ---------- PKCS#11 functions ----------

static void pad_field(unsigned char *dst, size_t size, const char *s) {
    memset(dst, ' ', size);
    size_t n = strlen(s);
    memcpy(dst, s, n < size ? n : size);
}

static CK_RV se_Initialize(CK_VOID_PTR args) {
    (void)args;
    LOCK();
    load_config();
    reload_keys();
    UNLOCK();
    return CKR_OK;
}

static CK_RV se_Finalize(CK_VOID_PTR reserved) {
    (void)reserved;
    LOCK();
    forget_approvals();
    UNLOCK();
    return CKR_OK;
}

static CK_RV se_GetInfo(CK_INFO_PTR info) {
    if (!info) return CKR_ARGUMENTS_BAD;
    memset(info, 0, sizeof *info);
    info->cryptokiVersion.major = 2;
    info->cryptokiVersion.minor = 20;
    pad_field(info->manufacturerID, sizeof info->manufacturerID, MANUFACTURER);
    pad_field(info->libraryDescription, sizeof info->libraryDescription, "Secure Enclave EC keys");
    info->libraryVersion.major = LIB_VERSION_MAJOR;
    info->libraryVersion.minor = LIB_VERSION_MINOR;
    return CKR_OK;
}

static CK_RV se_GetSlotList(CK_BBOOL present, CK_SLOT_ID_PTR list, CK_ULONG_PTR count) {
    (void)present;
    if (!count) return CKR_ARGUMENTS_BAD;
    if (!list) { *count = 1; return CKR_OK; }
    if (*count < 1) { *count = 1; return CKR_BUFFER_TOO_SMALL; }
    list[0] = SLOT_ID;
    *count = 1;
    return CKR_OK;
}

static CK_RV se_GetSlotInfo(CK_SLOT_ID slot, CK_SLOT_INFO_PTR info) {
    if (slot != SLOT_ID) return CKR_SLOT_ID_INVALID;
    if (!info) return CKR_ARGUMENTS_BAD;
    memset(info, 0, sizeof *info);
    pad_field(info->slotDescription, sizeof info->slotDescription, TOKEN_LABEL);
    pad_field(info->manufacturerID, sizeof info->manufacturerID, MANUFACTURER);
    info->flags = CKF_TOKEN_PRESENT | CKF_HW_SLOT;
    return CKR_OK;
}

static CK_RV se_GetTokenInfo(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR info) {
    if (slot != SLOT_ID) return CKR_SLOT_ID_INVALID;
    if (!info) return CKR_ARGUMENTS_BAD;
    memset(info, 0, sizeof *info);
    pad_field(info->label, sizeof info->label, TOKEN_LABEL);
    pad_field(info->manufacturerID, sizeof info->manufacturerID, MANUFACTURER);
    pad_field(info->model, sizeof info->model, "SecureEnclave");
    pad_field(info->serialNumber, sizeof info->serialNumber, "1");
    // There is no PIN: the system asks for Touch ID itself when a key needs
    // it. PROTECTED_AUTHENTICATION_PATH says so, and keeps OpenSSH from
    // prompting for a PIN when no key matches. Never set CKF_LOGIN_REQUIRED.
    info->flags = CKF_TOKEN_INITIALIZED | CKF_WRITE_PROTECTED | CKF_PROTECTED_AUTHENTICATION_PATH;
    return CKR_OK;
}

static CK_RV se_OpenSession(CK_SLOT_ID slot, CK_FLAGS flags, CK_VOID_PTR app,
                            CK_NOTIFY notify, CK_SESSION_HANDLE_PTR session) {
    (void)app; (void)notify;
    if (slot != SLOT_ID) return CKR_SLOT_ID_INVALID;
    if (!(flags & CKF_SERIAL_SESSION)) return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
    if (!session) return CKR_ARGUMENTS_BAD;
    // Read-write sessions are accepted on purpose: OpenSSH asks for them.
    LOCK();
    reload_keys();                                   // keys may have been added or deleted
    *session = g_next_session++;
    UNLOCK();
    return CKR_OK;
}

static CK_RV se_CloseSession(CK_SESSION_HANDLE s)  { (void)s; return CKR_OK; }
static CK_RV se_CloseAllSessions(CK_SLOT_ID slot)  { (void)slot; return CKR_OK; }

static CK_RV se_Login(CK_SESSION_HANDLE s, CK_USER_TYPE user, CK_UTF8CHAR_PTR pin, CK_ULONG len) {
    (void)s; (void)user; (void)pin; (void)len;
    return CKR_OK;                                   // nothing to log in to, see se_GetTokenInfo
}

static CK_RV se_Logout(CK_SESSION_HANDLE s) { (void)s; return CKR_OK; }

static CK_RV se_GetAttributeValue(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h,
                                  CK_ATTRIBUTE_PTR tmpl, CK_ULONG n) {
    (void)s;
    if (n && !tmpl) return CKR_ARGUMENTS_BAD;
    LOCK();
    if (!handle_valid(h)) { UNLOCK(); return CKR_OBJECT_HANDLE_INVALID; }
    CK_RV rv = CKR_OK;
    unsigned char scratch[MAX_ATTR_LEN];
    for (CK_ULONG i = 0; i < n; i++) {
        const void *val;
        CK_ULONG len;
        if (!get_attribute(h, tmpl[i].type, &val, &len, scratch)) {
            tmpl[i].ulValueLen = CK_UNAVAILABLE_INFORMATION;
            rv = CKR_ATTRIBUTE_TYPE_INVALID;
        } else if (!tmpl[i].pValue) {
            tmpl[i].ulValueLen = len;                 // size query
        } else if (tmpl[i].ulValueLen < len) {
            tmpl[i].ulValueLen = CK_UNAVAILABLE_INFORMATION;
            rv = CKR_BUFFER_TOO_SMALL;
        } else {
            memcpy(tmpl[i].pValue, val, len);
            tmpl[i].ulValueLen = len;
        }
    }
    UNLOCK();
    return rv;
}

// Does object h match the template saved by C_FindObjectsInit?
static int object_matches(CK_OBJECT_HANDLE h) {
    unsigned char scratch[MAX_ATTR_LEN];
    for (CK_ULONG i = 0; i < g_nfind; i++) {
        const void *val;
        CK_ULONG len;
        if (!get_attribute(h, g_find[i].type, &val, &len, scratch) ||
            len != g_find[i].len || memcmp(val, g_find[i].val, len) != 0)
            return 0;
    }
    return 1;
}

static CK_RV se_FindObjectsInit(CK_SESSION_HANDLE s, CK_ATTRIBUTE_PTR tmpl, CK_ULONG n) {
    (void)s;
    if (n > MAX_TEMPLATE || (n && !tmpl)) return CKR_ARGUMENTS_BAD;
    LOCK();
    for (CK_ULONG i = 0; i < n; i++) {
        g_find[i].type = tmpl[i].type;
        if (tmpl[i].pValue && tmpl[i].ulValueLen <= MAX_ATTR_LEN) {
            g_find[i].len = tmpl[i].ulValueLen;
            memcpy(g_find[i].val, tmpl[i].pValue, tmpl[i].ulValueLen);
        } else {
            g_find[i].len = CK_UNAVAILABLE_INFORMATION;  // can never match
        }
    }
    g_nfind = n;
    g_find_next = 1;
    g_finding = 1;
    UNLOCK();
    return CKR_OK;
}

static CK_RV se_FindObjects(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE_PTR out,
                            CK_ULONG max, CK_ULONG_PTR count) {
    (void)s;
    if (!count || (max && !out)) return CKR_ARGUMENTS_BAD;
    LOCK();
    if (!g_finding) { UNLOCK(); return CKR_OPERATION_NOT_INITIALIZED; }
    CK_ULONG found = 0;
    while (found < max && handle_valid(g_find_next)) {
        CK_OBJECT_HANDLE h = g_find_next++;
        if (object_matches(h)) out[found++] = h;
    }
    *count = found;
    UNLOCK();
    return CKR_OK;
}

static CK_RV se_FindObjectsFinal(CK_SESSION_HANDLE s) {
    (void)s;
    LOCK();
    g_finding = 0;
    UNLOCK();
    return CKR_OK;
}

static CK_RV se_SignInit(CK_SESSION_HANDLE s, CK_MECHANISM_PTR mech, CK_OBJECT_HANDLE key) {
    (void)s;
    if (!mech || mech->mechanism != CKM_ECDSA) return CKR_MECHANISM_INVALID;
    LOCK();
    if (!handle_valid(key) || !handle_is_private(key)) {
        UNLOCK();
        return CKR_KEY_HANDLE_INVALID;
    }
    g_sign_key = *handle_key(key);                   // a copy: C_OpenSession may reload g_keys
    g_signing = 1;
    UNLOCK();
    return CKR_OK;
}

static CK_RV se_Sign(CK_SESSION_HANDLE s, CK_BYTE_PTR data, CK_ULONG len,
                     CK_BYTE_PTR sig, CK_ULONG_PTR siglen) {
    (void)s;
    if (!siglen || (len && !data)) return CKR_ARGUMENTS_BAD;

    LOCK();
    if (!g_signing) { UNLOCK(); return CKR_OPERATION_NOT_INITIALIZED; }
    CK_ULONG need = 2 * g_sign_key.field_len;
    // A size query or a short buffer keeps the operation active.
    if (!sig) { *siglen = need; UNLOCK(); return CKR_OK; }
    if (*siglen < need) { *siglen = need; UNLOCK(); return CKR_BUFFER_TOO_SMALL; }
    se_key k = g_sign_key;
    g_signing = 0;
    UNLOCK();                                        // don't hold the lock during Touch ID

    CK_RV rv = sign_digest(&k, data, len, sig);
    if (rv == CKR_OK) *siglen = need;
    return rv;
}

// ---------- function table ----------

// Everything else. The parameter types follow pkcs11.h: putting a stub with a
// wrong signature into the table is a compile error.
#define UNSUPPORTED_FUNCTIONS(X) \
    X(GetMechanismList,    CK_SLOT_ID, CK_MECHANISM_TYPE_PTR, CK_ULONG_PTR) \
    X(GetMechanismInfo,    CK_SLOT_ID, CK_MECHANISM_TYPE, CK_MECHANISM_INFO_PTR) \
    X(InitToken,           CK_SLOT_ID, CK_UTF8CHAR_PTR, CK_ULONG, CK_UTF8CHAR_PTR) \
    X(InitPIN,             CK_SESSION_HANDLE, CK_UTF8CHAR_PTR, CK_ULONG) \
    X(SetPIN,              CK_SESSION_HANDLE, CK_UTF8CHAR_PTR, CK_ULONG, CK_UTF8CHAR_PTR, CK_ULONG) \
    X(GetSessionInfo,      CK_SESSION_HANDLE, CK_SESSION_INFO_PTR) \
    X(GetOperationState,   CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(SetOperationState,   CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE) \
    X(CreateObject,        CK_SESSION_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR) \
    X(CopyObject,          CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG, \
                           CK_OBJECT_HANDLE_PTR) \
    X(DestroyObject,       CK_SESSION_HANDLE, CK_OBJECT_HANDLE) \
    X(GetObjectSize,       CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ULONG_PTR) \
    X(SetAttributeValue,   CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, CK_ULONG) \
    X(EncryptInit,         CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE) \
    X(Encrypt,             CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(EncryptUpdate,       CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(EncryptFinal,        CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(DecryptInit,         CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE) \
    X(Decrypt,             CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(DecryptUpdate,       CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(DecryptFinal,        CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(DigestInit,          CK_SESSION_HANDLE, CK_MECHANISM_PTR) \
    X(Digest,              CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(DigestUpdate,        CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG) \
    X(DigestKey,           CK_SESSION_HANDLE, CK_OBJECT_HANDLE) \
    X(DigestFinal,         CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(SignUpdate,          CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG) \
    X(SignFinal,           CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(SignRecoverInit,     CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE) \
    X(SignRecover,         CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(VerifyInit,          CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE) \
    X(Verify,              CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG) \
    X(VerifyUpdate,        CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG) \
    X(VerifyFinal,         CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG) \
    X(VerifyRecoverInit,   CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE) \
    X(VerifyRecover,       CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(DigestEncryptUpdate, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(DecryptDigestUpdate, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(SignEncryptUpdate,   CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(DecryptVerifyUpdate, CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR) \
    X(GenerateKey,         CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_ATTRIBUTE_PTR, CK_ULONG, \
                           CK_OBJECT_HANDLE_PTR) \
    X(GenerateKeyPair,     CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_ATTRIBUTE_PTR, CK_ULONG, \
                           CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR, CK_OBJECT_HANDLE_PTR) \
    X(WrapKey,             CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE, \
                           CK_BYTE_PTR, CK_ULONG_PTR) \
    X(UnwrapKey,           CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_BYTE_PTR, \
                           CK_ULONG, CK_ATTRIBUTE_PTR, CK_ULONG, CK_OBJECT_HANDLE_PTR) \
    X(DeriveKey,           CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_ATTRIBUTE_PTR, \
                           CK_ULONG, CK_OBJECT_HANDLE_PTR) \
    X(SeedRandom,          CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG) \
    X(GenerateRandom,      CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG) \
    X(GetFunctionStatus,   CK_SESSION_HANDLE) \
    X(CancelFunction,      CK_SESSION_HANDLE) \
    X(WaitForSlotEvent,    CK_FLAGS, CK_SLOT_ID_PTR, CK_VOID_PTR)

#define DEFINE_STUB(name, ...) \
    static CK_RV se_##name(__VA_ARGS__) { return CKR_FUNCTION_NOT_SUPPORTED; }
UNSUPPORTED_FUNCTIONS(DEFINE_STUB)

#define TABLE_ENTRY(name, ...) .C_##name = se_##name,

static CK_FUNCTION_LIST g_function_list = {
    .version             = { 2, 20 },
    .C_Initialize        = se_Initialize,
    .C_Finalize          = se_Finalize,
    .C_GetInfo           = se_GetInfo,
    .C_GetFunctionList   = C_GetFunctionList,
    .C_GetSlotList       = se_GetSlotList,
    .C_GetSlotInfo       = se_GetSlotInfo,
    .C_GetTokenInfo      = se_GetTokenInfo,
    .C_OpenSession       = se_OpenSession,
    .C_CloseSession      = se_CloseSession,
    .C_CloseAllSessions  = se_CloseAllSessions,
    .C_Login             = se_Login,
    .C_Logout            = se_Logout,
    .C_GetAttributeValue = se_GetAttributeValue,
    .C_FindObjectsInit   = se_FindObjectsInit,
    .C_FindObjects       = se_FindObjects,
    .C_FindObjectsFinal  = se_FindObjectsFinal,
    .C_SignInit          = se_SignInit,
    .C_Sign              = se_Sign,
    UNSUPPORTED_FUNCTIONS(TABLE_ENTRY)
};

// The only exported symbol.
__attribute__((visibility("default")))
CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR list) {
    if (!list) return CKR_ARGUMENTS_BAD;
    *list = &g_function_list;
    return CKR_OK;
}
