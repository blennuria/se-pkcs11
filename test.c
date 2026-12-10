// Tests for se-pkcs11.c. Run by `make test`.
//
//   se-pkcs11-test [path/to/se-pkcs11.dylib]
//
// The module source is included to reach its static functions; the built
// dylib, when given, is also loaded and checked through C_GetFunctionList.
// Nothing here creates, deletes or signs with a key, so Touch ID never
// prompts, and the tests pass on machines without any Secure Enclave keys
// (such as CI runners). HOME points to a temporary directory throughout, so
// ~/.ssh is never read.

#include "se-pkcs11.c"

#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <sys/stat.h>
#include <unistd.h>

static int t_checks, t_failures;

#define CHECK(cond) t_check((cond), #cond, __LINE__)

static void t_check(int ok, const char *what, int line) {
    t_checks++;
    if (!ok) {
        t_failures++;
        fprintf(stderr, "test.c:%d: FAILED: %s\n", line, what);
    }
}

// Made-up hashes; only their format matters.
#define H1 "0123456789ABCDEF0123456789ABCDEF01234567"
#define H2 "fedcba9876543210fedcba9876543210fedcba98"
#define H3 "1111111111111111111111111111111111111111"
#define SHA256_HEX "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

static void t_id(const char *hex, unsigned char id[KEY_ID_LEN]) {
    for (int i = 0; i < KEY_ID_LEN; i++) sscanf(hex + 2 * i, "%2hhx", &id[i]);
}

static int t_only(const char *hex) {
    unsigned char id[KEY_ID_LEN];
    t_id(hex, id);
    return g_nwanted == 1 && !g_list_broken && memcmp(g_wanted[0], id, KEY_ID_LEN) == 0;
}

static int t_all_keys(void) { return g_nwanted == 0 && !g_list_broken; }

// ---------- temporary files and captured stderr ----------

static char t_dir[PATH_MAX];       // temporary HOME
static char t_ssh_dir[PATH_MAX];   // $HOME/.ssh
static char t_conf[PATH_MAX];      // $HOME/.ssh/se-pkcs11.conf
static char t_other[PATH_MAX];     // a file for SE_PKCS11_KEYS_FILE
static char t_err_file[PATH_MAX];  // captured stderr
static char t_err[16384];          // what the last captured call printed

static void t_write(const char *path, const char *text) {
    FILE *f = fopen(path, "w");
    if (!f || fputs(text, f) < 0 || fclose(f) != 0) { perror(path); exit(2); }
}

static int t_saved_stderr = -1;

static void t_capture_begin(void) {
    fflush(stderr);
    t_saved_stderr = dup(STDERR_FILENO);
    int fd = open(t_err_file, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (t_saved_stderr < 0 || fd < 0) { perror("capture"); exit(2); }
    dup2(fd, STDERR_FILENO);
    close(fd);
}

static void t_capture_end(void) {
    fflush(stderr);
    dup2(t_saved_stderr, STDERR_FILENO);
    close(t_saved_stderr);
    FILE *f = fopen(t_err_file, "r");
    size_t n = f ? fread(t_err, 1, sizeof t_err - 1, f) : 0;
    if (f) fclose(f);
    t_err[n] = 0;
}

static int t_parse(const char *s) {
    g_nwanted = 0;
    g_list_broken = 0;
    g_touch_id_reuse = 0;
    t_capture_begin();
    int entries = parse_key_list(s, strlen(s), "test");
    t_capture_end();
    return entries;
}

static void t_load(void) {
    t_capture_begin();
    load_config();
    t_capture_end();
}

// ---------- configuration ----------

static void test_parse_key_list(void) {
    puts("key list parsing");
    unsigned char id1[KEY_ID_LEN], id2[KEY_ID_LEN];
    t_id(H1, id1);
    t_id(H2, id2);

    CHECK(t_parse(H1) == 1 && t_only(H1) && !*t_err);
    CHECK(t_parse(H2) == 1 && t_only(H2));                     // lower case
    CHECK(t_parse(H1 ";" H2) == 2 && g_nwanted == 2);
    CHECK(t_parse(H1 "," H2) == 2 && g_nwanted == 2);
    CHECK(t_parse(" \t" H1 "\r\n\v\f" H2 "\n") == 2 && g_nwanted == 2 && !*t_err);
    CHECK(memcmp(g_wanted[0], id1, KEY_ID_LEN) == 0 && memcmp(g_wanted[1], id2, KEY_ID_LEN) == 0);

    // Comments run to the end of the line.
    CHECK(t_parse("# " H1 "\n" H2) == 1 && t_only(H2));
    CHECK(t_parse(H1 " # " H2) == 1 && t_only(H1));
    CHECK(t_parse(H1 "# no space before the comment") == 1 && t_only(H1) && !*t_err);

    // Empty lists.
    CHECK(t_parse("") == 0 && g_nwanted == 0);
    CHECK(t_parse(" \n# only a comment\n\n") == 0 && g_nwanted == 0 && !*t_err);

    // Anything but exactly 40 hex digits is reported and skipped.
    CHECK(t_parse(H1 "0") == 1 && g_nwanted == 0 && strstr(t_err, "not a 40-digit hex key hash"));
    CHECK(t_parse(&H1[1]) == 1 && g_nwanted == 0 && strstr(t_err, "ignoring"));   // 39 digits
    CHECK(t_parse(SHA256_HEX) == 1 && g_nwanted == 0);
    CHECK(t_parse("0x" H1) == 1 && g_nwanted == 0);
    CHECK(t_parse("0123456789ABCDEF0123456789ABCDEF0123456g") == 1 && g_nwanted == 0);
    CHECK(t_parse(H1 " my-key-label") == 2 && t_only(H1) &&
          strstr(t_err, "se-pkcs11: test: ignoring \"my-key-label\""));

    // Duplicates count once; more than MAX_KEYS are cut off with a message.
    CHECK(t_parse(H1 " " H1) == 2 && t_only(H1));
    char many[(MAX_KEYS + 1) * (KEY_ID_HEX_LEN + 1) + 1] = "";
    for (int i = 0; i <= MAX_KEYS; i++) {
        char hex[KEY_ID_HEX_LEN + 2];
        snprintf(hex, sizeof hex, "%040X ", i);
        strcat(many, hex);
    }
    CHECK(t_parse(many) == MAX_KEYS + 1 && g_nwanted == MAX_KEYS && strstr(t_err, "more than 16 keys"));

    // Messages shorten long entries and hide control characters.
    CHECK(t_parse("\x1b[31m" "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz") == 1);
    CHECK(strstr(t_err, "\"?[31mzzz") && strstr(t_err, "...\"") && !strchr(t_err, '\x1b'));
}

static void test_options(void) {
    puts("options");
    // An option is not a key entry: on its own it leaves the list empty.
    CHECK(t_parse("touch-id-reuse=30") == 0 && g_touch_id_reuse == 30 && g_nwanted == 0 && !*t_err);
    CHECK(t_parse(H1 "\ntouch-id-reuse=5 # comment\n") == 1 && t_only(H1) && g_touch_id_reuse == 5);
    CHECK(t_parse("touch-id-reuse=0") == 0 && g_touch_id_reuse == 0 && !*t_err);
    CHECK(t_parse("touch-id-reuse=86400") == 0 && g_touch_id_reuse == 86400 && !*t_err);
    CHECK(t_parse("touch-id-reuse=10;touch-id-reuse=20") == 0 && g_touch_id_reuse == 20);   // the last one wins

    // A bad value is reported and changes nothing.
    static const char *const bad[] = { "touch-id-reuse=", "touch-id-reuse=86401", "touch-id-reuse=abc",
                                       "touch-id-reuse=-5", "touch-id-reuse=1.5", "touch-id-reuse=1x",
                                       "touch-id-reuse=99999999999999999999999999" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        CHECK(t_parse(bad[i]) == 0 && g_touch_id_reuse == 0 && strstr(t_err, "expected a number of seconds"));
    CHECK(t_parse("touch-id-reuse=30 touch-id-reuse=oops") == 0 && g_touch_id_reuse == 30);

    // Anything else with '=' counts as an invalid key entry, so a typo cannot
    // turn a list into "every key".
    CHECK(t_parse("touch-id-reuze=30") == 1 && g_touch_id_reuse == 0 && strstr(t_err, "unknown option"));
    CHECK(t_parse("Touch-ID-Reuse=30") == 1 && g_touch_id_reuse == 0 && strstr(t_err, "unknown option"));
    CHECK(t_parse("2jmj7l5rSw0yVb/vlWAYkK/YBwk=") == 1 && g_nwanted == 0);     // a base64 hash
}

static void test_load_config(void) {
    puts("configuration sources");
    unsetenv(ENV_TOKEN);
    unsetenv(ENV_KEYS);
    unsetenv(ENV_KEYS_FILE);
    setenv("HOME", t_dir, 1);

    // SE_PKCS11_TOKEN
    t_load();
    CHECK(strcmp(g_token, DEFAULT_TOKEN) == 0);
    setenv(ENV_TOKEN, "", 1);
    t_load();
    CHECK(strcmp(g_token, DEFAULT_TOKEN) == 0);
    setenv(ENV_TOKEN, "*", 1);
    t_load();
    CHECK(strcmp(g_token, "*") == 0);
    setenv(ENV_TOKEN, "com.apple.pivtoken", 1);
    t_load();
    CHECK(strcmp(g_token, "com.apple.pivtoken") == 0);
    unsetenv(ENV_TOKEN);

    // The default file.
    unlink(t_conf);
    t_load();
    CHECK(t_all_keys() && !*t_err);                            // no file: every key
    t_write(t_conf, H1 "\n");
    t_load();
    CHECK(t_only(H1) && !*t_err);
    t_write(t_conf, "");
    t_load();
    CHECK(t_all_keys() && !*t_err);
    t_write(t_conf, "# " H1 "\n");
    t_load();
    CHECK(t_all_keys() && !*t_err);                            // commented out: every key
    t_write(t_conf, "not-a-hash\n");
    t_load();
    CHECK(g_list_broken && strstr(t_err, t_conf) && strstr(t_err, "exposing no keys"));

    // Longer than the old 4 KB buffer, with the hash at the very end.
    {
        static char big[16384];
        size_t n = 0;
        while (n < sizeof big - 200) n += (size_t)snprintf(big + n, sizeof big - n, "# filler line %zu\n", n);
        snprintf(big + n, sizeof big - n, "%s\n", H2);
        t_write(t_conf, big);
        t_load();
        CHECK(t_only(H2));
    }

    // A file over the size limit is refused.
    {
        FILE *f = fopen(t_conf, "w");
        for (long written = 0; f && written <= MAX_KEYS_FILE_SIZE; )
            written += fprintf(f, "# filler to go over the size limit\n");
        if (f) fclose(f);
        t_load();
        CHECK(g_list_broken && strstr(t_err, "cannot read"));
    }

    // An unreadable default file is an error, not a missing one.
    if (geteuid() != 0) {
        t_write(t_conf, H1);
        chmod(t_conf, 0);
        t_load();
        CHECK(g_list_broken && strstr(t_err, "cannot read") && strstr(t_err, "exposing no keys"));
        chmod(t_conf, 0600);
    }
    unlink(t_conf);
    mkdir(t_conf, 0700);
    t_load();
    CHECK(g_list_broken && strstr(t_err, "cannot read"));      // a directory
    rmdir(t_conf);

    // No usable HOME: no default file, every key.
    setenv("HOME", "/dev/null", 1);                            // .../.ssh: ENOTDIR
    t_load();
    CHECK(t_all_keys() && !*t_err);
    unsetenv("HOME");
    t_load();
    CHECK(t_all_keys() && !*t_err);
    setenv("HOME", t_dir, 1);

    // SE_PKCS11_KEYS_FILE replaces the default file.
    t_write(t_conf, H1);
    t_write(t_other, H2 " # comment\n");
    setenv(ENV_KEYS_FILE, t_other, 1);
    t_load();
    CHECK(t_only(H2));
    setenv(ENV_KEYS_FILE, "", 1);                              // empty counts as unset
    t_load();
    CHECK(t_only(H1));
    setenv(ENV_KEYS_FILE, "/dev/null", 1);                     // an explicit empty list
    t_load();
    CHECK(t_all_keys() && !*t_err);
    char missing[PATH_MAX];
    snprintf(missing, sizeof missing, "%s/missing.conf", t_dir);
    setenv(ENV_KEYS_FILE, missing, 1);
    t_load();
    CHECK(g_list_broken && strstr(t_err, missing) && strstr(t_err, "exposing no keys"));

    // SE_PKCS11_KEYS wins over both files.
    setenv(ENV_KEYS_FILE, t_other, 1);
    setenv(ENV_KEYS, H3, 1);
    t_load();
    CHECK(t_only(H3));
    setenv(ENV_KEYS, "", 1);                                   // empty counts as unset
    t_load();
    CHECK(t_only(H2));
    setenv(ENV_KEYS, "not-a-hash", 1);
    t_load();
    CHECK(g_list_broken && strstr(t_err, ENV_KEYS ": ignoring") && strstr(t_err, "exposing no keys"));
    setenv(ENV_KEYS, H3 ";junk", 1);
    t_load();
    CHECK(t_only(H3) && strstr(t_err, "\"junk\""));
    setenv(ENV_KEYS, "  # nothing", 1);
    t_load();
    CHECK(t_all_keys() && !*t_err);

    // Options come from the same source as the key list.
    setenv(ENV_KEYS, H3 ";touch-id-reuse=7", 1);
    t_load();
    CHECK(t_only(H3) && g_touch_id_reuse == 7 && !*t_err);
    unsetenv(ENV_KEYS);
    unsetenv(ENV_KEYS_FILE);
    t_write(t_conf, "touch-id-reuse=30\n");
    t_load();
    CHECK(t_all_keys() && g_touch_id_reuse == 30 && !*t_err);           // no keys listed: every key
    t_write(t_conf, H1 "  # my key\ntouch-id-reuse=45\n");
    t_load();
    CHECK(t_only(H1) && g_touch_id_reuse == 45 && !*t_err);
    t_write(t_conf, H1 "\n");
    t_load();
    CHECK(t_only(H1) && g_touch_id_reuse == 0);                         // gone from the file: off again
    t_write(t_conf, "touch-id-reuze=30\n");
    t_load();
    CHECK(g_list_broken && g_touch_id_reuse == 0 && strstr(t_err, "unknown option"));

    unlink(t_conf);
    unlink(t_other);
}

static void test_key_wanted(void) {
    puts("key selection");
    unsigned char id1[KEY_ID_LEN], id2[KEY_ID_LEN];
    t_id(H1, id1);
    t_id(H2, id2);
    g_nwanted = 0;
    g_list_broken = 0;
    CHECK(key_wanted(id1) && key_wanted(id2));
    g_list_broken = 1;
    CHECK(!key_wanted(id1));
    g_list_broken = 0;
    memcpy(g_wanted[0], id1, KEY_ID_LEN);
    g_nwanted = 1;
    CHECK(key_wanted(id1) && !key_wanted(id2));
    g_nwanted = 0;
}

static CFDictionaryRef t_item(CFTypeRef token_id) {
    const void *k[] = { kSecAttrTokenID }, *v[] = { token_id };
    return CFDictionaryCreate(NULL, k, v, token_id ? 1 : 0,
                              &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}

static void test_token_matches(void) {
    puts("token selection");
    CFDictionaryRef ctk = t_item(CFSTR("com.apple.ctkcard:user"));
    CFDictionaryRef piv = t_item(CFSTR("com.apple.pivtoken:0123ABCD"));
    CFDictionaryRef none = t_item(NULL), number = t_item(kCFBooleanTrue);

    snprintf(g_token, sizeof g_token, "%s", DEFAULT_TOKEN);
    CHECK(token_matches(ctk) && !token_matches(piv) && !token_matches(none) && !token_matches(number));
    snprintf(g_token, sizeof g_token, "%s", ANY_TOKEN);
    CHECK(token_matches(ctk) && token_matches(piv) && token_matches(none));
    snprintf(g_token, sizeof g_token, "com.apple.pivtoken");
    CHECK(!token_matches(ctk) && token_matches(piv));

    CFRelease(ctk); CFRelease(piv); CFRelease(none); CFRelease(number);
    snprintf(g_token, sizeof g_token, "%s", DEFAULT_TOKEN);
}

static void test_auth_context(void) {
    puts("authentication context");
    CFTypeRef a = copy_auth_context(), b = copy_auth_context();
    CHECK(a != NULL && b != NULL && a != b);
    CFArrayRef plain = copy_token_keys(NULL), with_context = copy_token_keys(a);
    CHECK((plain ? CFArrayGetCount(plain) : 0) == (with_context ? CFArrayGetCount(with_context) : 0));
    if (plain) CFRelease(plain);
    if (with_context) CFRelease(with_context);
    if (a) CFRelease(a);
    if (b) CFRelease(b);
}

// Any CF object can stand in for a context here: they are only retained and released.
static CFTypeRef t_context(void) { return CFArrayCreateMutable(NULL, 0, NULL); }

static int t_approvals(void) {
    int n = 0;
    for (size_t i = 0; i < MAX_KEYS; i++) n += g_approved[i].context != NULL;
    return n;
}

static void test_approvals(void) {
    puts("approved contexts");
    unsigned char a[KEY_ID_LEN], b[KEY_ID_LEN];
    t_id(H1, a);
    t_id(H2, b);
    CFTypeRef c1 = t_context(), c2 = t_context(), got;
    forget_approvals();

    // Off by default: nothing is kept.
    g_touch_id_reuse = 0;
    keep_approved_context(a, c1, 100);
    CHECK(t_approvals() == 0 && copy_approved_context(a, 100) == NULL && CFGetRetainCount(c1) == 1);

    // On: an approval is kept for its key until the time is up.
    g_touch_id_reuse = 10;
    keep_approved_context(a, c1, 100);
    CHECK(t_approvals() == 1 && CFGetRetainCount(c1) == 2);
    got = copy_approved_context(a, 109);
    CHECK(got == c1 && CFGetRetainCount(c1) == 3);
    if (got) CFRelease(got);
    CHECK(copy_approved_context(b, 109) == NULL);                       // another key asks for itself
    CHECK(copy_approved_context(a, 110) == NULL && t_approvals() == 0 && CFGetRetainCount(c1) == 1);
    keep_approved_context(a, NULL, 100);                                // no context: nothing to keep
    CHECK(t_approvals() == 0);

    // A new approval replaces the old one. Reusing an approval does not extend it.
    keep_approved_context(a, c1, 200);
    keep_approved_context(a, c2, 205);
    CHECK(t_approvals() == 1 && CFGetRetainCount(c1) == 1 && CFGetRetainCount(c2) == 2);
    got = copy_approved_context(a, 214);
    CHECK(got == c2);
    if (got) CFRelease(got);
    CHECK(copy_approved_context(a, 215) == NULL);

    // An expired approval of one key goes away when another key is looked up.
    keep_approved_context(a, c1, 300);
    CHECK(copy_approved_context(b, 400) == NULL && t_approvals() == 0);

    // Forgetting one key, then all of them.
    keep_approved_context(a, c1, 500);
    keep_approved_context(b, c2, 500);
    forget_key_approval(a);
    CHECK(copy_approved_context(a, 501) == NULL && t_approvals() == 1);
    got = copy_approved_context(b, 501);
    CHECK(got == c2);
    if (got) CFRelease(got);
    forget_approvals();
    CHECK(t_approvals() == 0 && CFGetRetainCount(c1) == 1 && CFGetRetainCount(c2) == 1);

    // A full table drops the approval that expires first.
    CFTypeRef many[MAX_KEYS + 1];
    for (int i = 0; i <= MAX_KEYS; i++) {
        unsigned char id[KEY_ID_LEN] = { (unsigned char)(i + 1) };
        many[i] = t_context();
        keep_approved_context(id, many[i], 600 + i);
    }
    CHECK(t_approvals() == MAX_KEYS && CFGetRetainCount(many[0]) == 1 &&
          CFGetRetainCount(many[1]) == 2 && CFGetRetainCount(many[MAX_KEYS]) == 2);

    // Reloading the configuration and C_Finalize forget everything.
    t_load();
    CHECK(t_approvals() == 0 && g_touch_id_reuse == 0 && CFGetRetainCount(many[MAX_KEYS]) == 1);
    g_touch_id_reuse = 10;
    keep_approved_context(a, c1, 700);
    CHECK(se_Finalize(NULL) == CKR_OK && t_approvals() == 0 && CFGetRetainCount(c1) == 1);
    g_touch_id_reuse = 0;

    for (int i = 0; i <= MAX_KEYS; i++) CFRelease(many[i]);
    CFRelease(c1);
    CFRelease(c2);
}

// ---------- signatures ----------

// DER SEQUENCE { INTEGER r, INTEGER s } from the given content octets.
static size_t t_der(unsigned char *out, const unsigned char *r, size_t rlen,
                    const unsigned char *s, size_t slen) {
    size_t body = 2 + rlen + 2 + slen, n = 0;
    out[n++] = 0x30;
    if (body >= 128) out[n++] = 0x81;
    out[n++] = (unsigned char)body;
    out[n++] = 0x02; out[n++] = (unsigned char)rlen; memcpy(out + n, r, rlen); n += rlen;
    out[n++] = 0x02; out[n++] = (unsigned char)slen; memcpy(out + n, s, slen); n += slen;
    return n;
}

static int t_all(const unsigned char *p, size_t n, unsigned char v) {
    for (size_t i = 0; i < n; i++) if (p[i] != v) return 0;
    return 1;
}

static void test_ecdsa_der_to_raw(void) {
    puts("signature conversion");
    unsigned char der[300], raw[2 * 66], r[67], s[67];
    size_t n;

    // Short integers are left-padded.
    const unsigned char one[] = { 1 }, two[] = { 2 };
    n = t_der(der, one, 1, two, 1);
    CHECK(ecdsa_der_to_raw(der, n, raw, 32));
    CHECK(t_all(raw, 31, 0) && raw[31] == 1 && t_all(raw + 32, 31, 0) && raw[63] == 2);

    // A leading zero (sign byte) is dropped: 33 bytes for a full 32-byte value.
    r[0] = 0; memset(r + 1, 0xFF, 32);
    s[0] = 0; s[1] = 0x80; memset(s + 2, 0x11, 31);
    n = t_der(der, r, 33, s, 33);
    CHECK(ecdsa_der_to_raw(der, n, raw, 32));
    CHECK(t_all(raw, 32, 0xFF) && raw[32] == 0x80 && t_all(raw + 33, 31, 0x11));

    // Zero.
    const unsigned char zero[] = { 0 };
    n = t_der(der, zero, 1, zero, 1);
    CHECK(ecdsa_der_to_raw(der, n, raw, 48) && t_all(raw, 96, 0));

    // P-521: 66-byte halves, long-form SEQUENCE length.
    r[0] = 0x01; memset(r + 1, 0xAA, 65);
    s[0] = 0x01; memset(s + 1, 0xBB, 65);
    n = t_der(der, r, 66, s, 66);
    CHECK(der[1] == 0x81 && ecdsa_der_to_raw(der, n, raw, 66));
    CHECK(raw[0] == 0x01 && t_all(raw + 1, 65, 0xAA) && raw[66] == 0x01 && t_all(raw + 67, 65, 0xBB));

    // Malformed input.
    memset(r, 0x7F, 33);
    n = t_der(der, r, 33, two, 1);
    CHECK(!ecdsa_der_to_raw(der, n, raw, 32));                 // r longer than the field
    n = t_der(der, one, 1, two, 1);
    CHECK(!ecdsa_der_to_raw(der, n - 1, raw, 32));             // truncated
    CHECK(!ecdsa_der_to_raw(der, 0, raw, 32));                 // empty
    der[0] = 0x31;
    CHECK(!ecdsa_der_to_raw(der, n, raw, 32));                 // not a SEQUENCE
    n = t_der(der, one, 1, two, 1);
    der[2] = 0x03;
    CHECK(!ecdsa_der_to_raw(der, n, raw, 32));                 // not an INTEGER
    n = t_der(der, one, 1, two, 1);
    der[3] = 0x10;
    CHECK(!ecdsa_der_to_raw(der, n, raw, 32));                 // length past the end
    const unsigned char three_byte_len[] = { 0x30, 0x83, 0x00, 0x00, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02 };
    CHECK(!ecdsa_der_to_raw(three_byte_len, sizeof three_byte_len, raw, 32));
}

static void test_digest_algorithm(void) {
    puts("digest algorithms");
    CHECK(CFEqual(digest_algorithm(32), kSecKeyAlgorithmECDSASignatureDigestX962SHA256));
    CHECK(CFEqual(digest_algorithm(48), kSecKeyAlgorithmECDSASignatureDigestX962SHA384));
    CHECK(CFEqual(digest_algorithm(64), kSecKeyAlgorithmECDSASignatureDigestX962SHA512));
    CHECK(CFEqual(digest_algorithm(20), kSecKeyAlgorithmECDSASignatureDigestX962));
}

// ---------- objects, with made-up keys ----------

static const char *const T_LABELS[] = { "fake-p256", "fake-p384", "fake-p521" };

static void t_fake_keys(void) {
    static const size_t fields[] = { 32, 48, 66 };
    g_nkeys = 0;
    for (size_t i = 0; i < 3; i++) {
        se_key *k = &g_keys[g_nkeys++];
        memset(k, 0, sizeof *k);
        memset(k->id, 0xA0 + (int)i, KEY_ID_LEN);
        snprintf(k->label, sizeof k->label, "%s", T_LABELS[i]);
        k->field_len = fields[i];
        k->point_len = 1 + 2 * fields[i];
        k->point[0] = 0x04;
        for (size_t j = 1; j < k->point_len; j++) k->point[j] = (unsigned char)j;
    }
}

static int t_attr_is(CK_OBJECT_HANDLE h, CK_ATTRIBUTE_TYPE type, const void *want, CK_ULONG want_len) {
    unsigned char scratch[MAX_ATTR_LEN];
    const void *val;
    CK_ULONG len;
    return get_attribute(h, type, &val, &len, scratch) && len == want_len && memcmp(val, want, len) == 0;
}

static int t_point_is(CK_OBJECT_HANDLE h, const unsigned char *prefix, size_t prefix_len, size_t point_len) {
    unsigned char scratch[MAX_ATTR_LEN];
    const void *val;
    CK_ULONG len;
    if (!get_attribute(h, CKA_EC_POINT, &val, &len, scratch)) return 0;
    const unsigned char *p = val;
    if (len != prefix_len + point_len || memcmp(p, prefix, prefix_len) != 0) return 0;
    for (size_t j = 1; j < point_len; j++) if (p[prefix_len + j] != (unsigned char)j) return 0;
    return p[prefix_len] == 0x04;
}

// Runs a find with the given template; returns the handles as "1,3,5".
static const char *t_find(CK_ATTRIBUTE *tmpl, CK_ULONG n, CK_ULONG batch) {
    static char out[128];
    out[0] = 0;
    if (se_FindObjectsInit(0, tmpl, n) != CKR_OK) return "init failed";
    CK_OBJECT_HANDLE h[16];
    CK_ULONG count;
    while (se_FindObjects(0, h, batch, &count) == CKR_OK && count > 0)
        for (CK_ULONG i = 0; i < count; i++)
            snprintf(out + strlen(out), sizeof out - strlen(out), "%s%lu", *out ? "," : "", h[i]);
    se_FindObjectsFinal(0);
    return out;
}

static void test_objects(void) {
    puts("objects and attributes");
    t_fake_keys();
    const CK_OBJECT_CLASS pub = CKO_PUBLIC_KEY, priv = CKO_PRIVATE_KEY;
    const CK_KEY_TYPE ec = CKK_EC;
    const CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
    unsigned char id1[KEY_ID_LEN];
    memset(id1, 0xA1, KEY_ID_LEN);

    // Handles: key i has public 2i+1 and private 2i+2.
    CHECK(t_attr_is(1, CKA_CLASS, &pub, sizeof pub) && t_attr_is(2, CKA_CLASS, &priv, sizeof priv));
    CHECK(t_attr_is(6, CKA_CLASS, &priv, sizeof priv) && t_attr_is(5, CKA_CLASS, &pub, sizeof pub));
    CHECK(t_attr_is(3, CKA_ID, id1, KEY_ID_LEN) && t_attr_is(4, CKA_ID, id1, KEY_ID_LEN));
    CHECK(t_attr_is(4, CKA_LABEL, "fake-p384", 9) && t_attr_is(1, CKA_KEY_TYPE, &ec, sizeof ec));
    CHECK(t_attr_is(1, CKA_TOKEN, &yes, 1) && t_attr_is(2, CKA_PRIVATE, &no, 1));
    CHECK(t_attr_is(2, CKA_SIGN, &yes, 1) && t_attr_is(1, CKA_SIGN, &no, 1));
    CHECK(t_attr_is(1, CKA_VERIFY, &yes, 1) && t_attr_is(2, CKA_VERIFY, &no, 1));
    CHECK(t_attr_is(2, CKA_SENSITIVE, &yes, 1) && t_attr_is(2, CKA_EXTRACTABLE, &no, 1));
    CHECK(t_attr_is(2, CKA_ALWAYS_AUTHENTICATE, &no, 1));

    unsigned char scratch[MAX_ATTR_LEN];
    const void *val;
    CK_ULONG len;
    CHECK(!get_attribute(1, CKA_SENSITIVE, &val, &len, scratch));       // private only
    CHECK(!get_attribute(1, CKA_ALWAYS_AUTHENTICATE, &val, &len, scratch));
    CHECK(!get_attribute(2, CKA_MODULUS, &val, &len, scratch));         // not an EC attribute
    CHECK(!get_attribute(0, CKA_CLASS, &val, &len, scratch) && !get_attribute(7, CKA_CLASS, &val, &len, scratch));

    // Curves and points.
    const unsigned char p256[] = { 0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07 };
    const unsigned char p384[] = { 0x06,0x05,0x2B,0x81,0x04,0x00,0x22 };
    const unsigned char p521[] = { 0x06,0x05,0x2B,0x81,0x04,0x00,0x23 };
    CHECK(t_attr_is(1, CKA_EC_PARAMS, p256, sizeof p256) && t_attr_is(4, CKA_EC_PARAMS, p384, sizeof p384));
    CHECK(t_attr_is(5, CKA_EC_PARAMS, p521, sizeof p521));
    const unsigned char hdr256[] = { 0x04, 65 }, hdr384[] = { 0x04, 97 }, hdr521[] = { 0x04, 0x81, 133 };
    CHECK(t_point_is(1, hdr256, sizeof hdr256, 65));
    CHECK(t_point_is(3, hdr384, sizeof hdr384, 97));
    CHECK(t_point_is(6, hdr521, sizeof hdr521, 133));

    // C_GetAttributeValue: size queries, short buffers, unknown attributes.
    unsigned char buf[MAX_ATTR_LEN];
    CK_ATTRIBUTE a = { CKA_EC_POINT, NULL, 0 };
    CHECK(se_GetAttributeValue(0, 5, &a, 1) == CKR_OK && a.ulValueLen == 136);
    a.pValue = buf;
    CHECK(se_GetAttributeValue(0, 5, &a, 1) == CKR_OK && a.ulValueLen == 136 && buf[3] == 0x04);
    a.ulValueLen = 135;
    CHECK(se_GetAttributeValue(0, 5, &a, 1) == CKR_BUFFER_TOO_SMALL && a.ulValueLen == CK_UNAVAILABLE_INFORMATION);
    CK_KEY_TYPE kt = 0;
    CK_ATTRIBUTE two[] = { { CKA_KEY_TYPE, &kt, sizeof kt }, { CKA_MODULUS, NULL, 0 } };
    CHECK(se_GetAttributeValue(0, 1, two, 2) == CKR_ATTRIBUTE_TYPE_INVALID && kt == CKK_EC);
    CHECK(two[1].ulValueLen == CK_UNAVAILABLE_INFORMATION);
    CHECK(se_GetAttributeValue(0, 7, &a, 1) == CKR_OBJECT_HANDLE_INVALID);
    CHECK(se_GetAttributeValue(0, 1, NULL, 1) == CKR_ARGUMENTS_BAD);

    // Finding objects, the way OpenSSH does.
    CK_ATTRIBUTE by_class[] = { { CKA_CLASS, (void *)&pub, sizeof pub } };
    CK_ATTRIBUTE by_id[] = { { CKA_CLASS, (void *)&priv, sizeof priv }, { CKA_ID, id1, KEY_ID_LEN },
                             { CKA_SIGN, (void *)&yes, sizeof yes } };
    CK_ATTRIBUTE no_value[] = { { CKA_CLASS, NULL, 0 } };
    CK_ATTRIBUTE unknown[] = { { CKA_MODULUS, buf, 4 } };
    CHECK(strcmp(t_find(NULL, 0, 16), "1,2,3,4,5,6") == 0);
    CHECK(strcmp(t_find(NULL, 0, 1), "1,2,3,4,5,6") == 0);
    CHECK(strcmp(t_find(by_class, 1, 16), "1,3,5") == 0);
    CHECK(strcmp(t_find(by_id, 3, 16), "4") == 0);
    CHECK(strcmp(t_find(no_value, 1, 16), "") == 0);
    CHECK(strcmp(t_find(unknown, 1, 16), "") == 0);
    CK_ATTRIBUTE too_many[MAX_TEMPLATE + 1];
    CHECK(se_FindObjectsInit(0, too_many, MAX_TEMPLATE + 1) == CKR_ARGUMENTS_BAD);
    CK_OBJECT_HANDLE h;
    CK_ULONG count;
    CHECK(se_FindObjects(0, &h, 1, &count) == CKR_OPERATION_NOT_INITIALIZED);

    // C_SignInit / C_Sign, without ever reaching a real key.
    CK_MECHANISM ecdsa = { CKM_ECDSA, NULL, 0 }, rsa = { CKM_RSA_PKCS, NULL, 0 };
    unsigned char digest[48] = { 0 }, sig[2 * 66];
    CK_ULONG siglen = 0;
    CHECK(se_SignInit(0, &ecdsa, 1) == CKR_KEY_HANDLE_INVALID);          // public key
    CHECK(se_SignInit(0, &ecdsa, 7) == CKR_KEY_HANDLE_INVALID);
    CHECK(se_SignInit(0, &rsa, 2) == CKR_MECHANISM_INVALID);
    CHECK(se_SignInit(0, NULL, 2) == CKR_MECHANISM_INVALID);
    CHECK(se_SignInit(0, &ecdsa, 2) == CKR_OK);
    CHECK(se_Sign(0, digest, 32, NULL, &siglen) == CKR_OK && siglen == 64);
    siglen = 10;
    CHECK(se_Sign(0, digest, 32, sig, &siglen) == CKR_BUFFER_TOO_SMALL && siglen == 64);
    CHECK(se_Sign(0, digest, 32, sig, NULL) == CKR_ARGUMENTS_BAD);
    CHECK(se_SignInit(0, &ecdsa, 6) == CKR_OK);
    CHECK(se_Sign(0, digest, 48, NULL, &siglen) == CKR_OK && siglen == 132);
    // The made-up key is not in the keychain: the lookup fails before any
    // signing, and the operation ends.
    siglen = sizeof sig;
    CHECK(se_Sign(0, digest, 48, sig, &siglen) == CKR_KEY_HANDLE_INVALID);
    CHECK(se_Sign(0, digest, 48, sig, &siglen) == CKR_OPERATION_NOT_INITIALIZED);

    // With touch-id-reuse on, a failed signature leaves no approval behind,
    // and a stale approval is forgotten.
    g_touch_id_reuse = 60;
    CHECK(se_SignInit(0, &ecdsa, 2) == CKR_OK);
    siglen = sizeof sig;
    CHECK(se_Sign(0, digest, 32, sig, &siglen) == CKR_KEY_HANDLE_INVALID && t_approvals() == 0);
    CFTypeRef stale = copy_auth_context();          // a real one: the lookup hands it to the system
    keep_approved_context(g_keys[0].id, stale, monotonic_seconds());
    CHECK(t_approvals() == 1 && se_SignInit(0, &ecdsa, 2) == CKR_OK);
    siglen = sizeof sig;
    CHECK(se_Sign(0, digest, 32, sig, &siglen) == CKR_KEY_HANDLE_INVALID && t_approvals() == 0);
    CHECK(stale && CFGetRetainCount(stale) == 1);
    if (stale) CFRelease(stale);
    g_touch_id_reuse = 0;

    g_nkeys = 0;
}

// ---------- the PKCS#11 interface ----------

static void test_function_list(CK_FUNCTION_LIST_PTR fl) {
    // Every slot is filled.
    size_t first = offsetof(CK_FUNCTION_LIST, C_Initialize), slots = 0, filled = 0;
    for (size_t off = first; off + sizeof(void (*)(void)) <= sizeof *fl; off += sizeof(void (*)(void))) {
        void (*fn)(void);
        memcpy(&fn, (const char *)fl + off, sizeof fn);
        slots++;
        filled += fn != NULL;
    }
    CHECK(slots == 68 && filled == 68);
    CHECK(fl->version.major == 2 && fl->version.minor == 20);
    CK_ULONG n = 0;
    CHECK(fl->C_GetMechanismList(SLOT_ID, NULL, &n) == CKR_FUNCTION_NOT_SUPPORTED);
    CHECK(fl->C_GenerateKeyPair(0, NULL, NULL, 0, NULL, 0, NULL, NULL) == CKR_FUNCTION_NOT_SUPPORTED);
    CHECK(fl->C_WaitForSlotEvent(0, NULL, NULL) == CKR_FUNCTION_NOT_SUPPORTED);

    CHECK(fl->C_Initialize(NULL) == CKR_OK);
    CK_INFO info;
    CHECK(fl->C_GetInfo(&info) == CKR_OK && memcmp(info.manufacturerID, "se-pkcs11 ", 10) == 0);
    CHECK(info.libraryVersion.major == LIB_VERSION_MAJOR && info.libraryVersion.minor == LIB_VERSION_MINOR);
    CK_SLOT_ID slot = 0;
    n = 1;
    CHECK(fl->C_GetSlotList(CK_TRUE, &slot, &n) == CKR_OK && n == 1 && slot == SLOT_ID);
    CK_TOKEN_INFO ti;
    CHECK(fl->C_GetTokenInfo(SLOT_ID, &ti) == CKR_OK && memcmp(ti.label, "Secure Enclave ", 15) == 0);
    CHECK((ti.flags & CKF_TOKEN_INITIALIZED) && (ti.flags & CKF_PROTECTED_AUTHENTICATION_PATH));
    CHECK(!(ti.flags & CKF_LOGIN_REQUIRED));
    CHECK(fl->C_GetTokenInfo(SLOT_ID + 1, &ti) == CKR_SLOT_ID_INVALID);

    CK_SESSION_HANDLE s = 0;
    CHECK(fl->C_OpenSession(SLOT_ID, CKF_RW_SESSION, NULL, NULL, &s) == CKR_SESSION_PARALLEL_NOT_SUPPORTED);
    CHECK(fl->C_OpenSession(SLOT_ID, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &s) == CKR_OK);
    CHECK(fl->C_Login(s, CKU_USER, NULL, 0) == CKR_OK);

    // Whatever keys this machine has: each private key must describe itself.
    CK_OBJECT_CLASS priv = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE tmpl[] = { { CKA_CLASS, &priv, sizeof priv } };
    CK_OBJECT_HANDLE h[MAX_KEYS];
    CK_ULONG found = 0;
    CHECK(fl->C_FindObjectsInit(s, tmpl, 1) == CKR_OK);
    CHECK(fl->C_FindObjects(s, h, MAX_KEYS, &found) == CKR_OK);
    CHECK(fl->C_FindObjectsFinal(s) == CKR_OK);
    for (CK_ULONG i = 0; i < found; i++) {
        CK_KEY_TYPE kt = 0;
        unsigned char id[KEY_ID_LEN], params[16], point[MAX_ATTR_LEN];
        CK_ATTRIBUTE a[] = { { CKA_KEY_TYPE, &kt, sizeof kt }, { CKA_ID, id, sizeof id },
                             { CKA_EC_PARAMS, params, sizeof params }, { CKA_EC_POINT, point, sizeof point } };
        CHECK(fl->C_GetAttributeValue(s, h[i], a, 4) == CKR_OK && kt == CKK_EC);
    }
    printf("  %lu key(s) visible\n", found);
    CHECK(fl->C_CloseSession(s) == CKR_OK);
    CHECK(fl->C_Finalize(NULL) == CKR_OK);
}

static void test_dylib(const char *path) {
    printf("dylib %s\n", path);
    void *lib = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    CHECK(lib != NULL);
    if (!lib) { fprintf(stderr, "%s\n", dlerror()); return; }
    void *sym = dlsym(lib, "C_GetFunctionList");
    CK_C_GetFunctionList get = NULL;
    memcpy(&get, &sym, sizeof get);
    CK_FUNCTION_LIST_PTR fl = NULL;
    CHECK(get && get(&fl) == CKR_OK && fl);
    CHECK(fl != &g_function_list);                             // really the dylib's copy
    if (fl) test_function_list(fl);
    dlclose(lib);
}

int main(int argc, char **argv) {
    const char *tmp = getenv("TMPDIR");
    snprintf(t_dir, sizeof t_dir, "%s/se-pkcs11-test.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(t_dir)) { perror("mkdtemp"); return 2; }
    snprintf(t_ssh_dir, sizeof t_ssh_dir, "%s/.ssh", t_dir);
    snprintf(t_conf, sizeof t_conf, "%s/se-pkcs11.conf", t_ssh_dir);
    snprintf(t_other, sizeof t_other, "%s/other.conf", t_dir);
    snprintf(t_err_file, sizeof t_err_file, "%s/stderr", t_dir);
    mkdir(t_ssh_dir, 0700);
    setenv("HOME", t_dir, 1);
    unsetenv(ENV_TOKEN);
    unsetenv(ENV_KEYS);
    unsetenv(ENV_KEYS_FILE);

    test_parse_key_list();
    test_options();
    test_load_config();
    test_key_wanted();
    test_token_matches();
    test_auth_context();
    test_approvals();
    test_ecdsa_der_to_raw();
    test_digest_algorithm();
    test_objects();
    puts("function table (built in)");
    test_function_list(&g_function_list);
    if (argc > 1) test_dylib(argv[1]);

    unlink(t_err_file);
    rmdir(t_ssh_dir);
    rmdir(t_dir);
    printf("%d checks, %d failed\n", t_checks, t_failures);
    return t_failures ? 1 : 0;
}
