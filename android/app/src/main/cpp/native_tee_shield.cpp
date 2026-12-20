#include <jni.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include "aes256_gcm.hpp"
#include "crypto_primitives.hpp"

#ifndef __NR_memfd_create
#if defined(__aarch64__)
#define __NR_memfd_create 279
#elif defined(__arm__)
#define __NR_memfd_create 385
#endif
#endif

#ifndef __NR_openat
#if defined(__aarch64__)
#define __NR_openat 56
#elif defined(__arm__)
#define __NR_openat 322
#endif
#endif

#ifndef __NR_read
#if defined(__aarch64__)
#define __NR_read 63
#elif defined(__arm__)
#define __NR_read 3
#endif
#endif

#ifndef __NR_close
#if defined(__aarch64__)
#define __NR_close 57
#elif defined(__arm__)
#define __NR_close 6
#endif
#endif

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

template <size_t N>
static void xdec(const uint8_t (&enc)[N], uint8_t key, char (&out)[N]) {
    for (size_t i = 0; i < N - 1; ++i) {
        out[i] = static_cast<char>(enc[i] ^ key);
    }
    out[N - 1] = '\0';
}

#define XSTR_2(c, k) (static_cast<uint8_t>((c) ^ (k)))

// Opaque predicates & volatile state-machine macros to resist decompilers (IDA/Ghidra)
static volatile uint32_t g_opaque_seed = 0x9E3779B9U;
#define OPAQUE_TRUE() ((((g_opaque_seed | 1U) * ((g_opaque_seed | 1U) - 1U)) & 1U) == 0U)
#define OPAQUE_FALSE() (!OPAQUE_TRUE())
#define CFF_STEP(v, next) do { (v) = ((next) ^ 0x5A3C19E7U); } while (0)
#define CFF_NEXT(v) ((v) ^ 0x5A3C19E7U)

// Direct Linux syscalls to bypass libc open/fopen/read hooks (Frida/LSPosed)
static inline int sys_openat_ro(const char* path) {
    return static_cast<int>(syscall(__NR_openat, AT_FDCWD, path, O_RDONLY, 0));
}

static inline ssize_t sys_read(int fd, void* buf, size_t len) {
    return static_cast<ssize_t>(syscall(__NR_read, fd, buf, len));
}

static inline int sys_close(int fd) {
    return static_cast<int>(syscall(__NR_close, fd));
}

static bool sys_read_all(const char* path, char* buf, size_t cap, size_t* outLen) {
    int fd = sys_openat_ro(path);
    if (fd < 0) return false;
    size_t total = 0;
    while (total + 1 < cap) {
        ssize_t n = sys_read(fd, buf + total, cap - 1 - total);
        if (n <= 0) break;
        total += static_cast<size_t>(n);
    }
    sys_close(fd);
    buf[total] = '\0';
    if (outLen) *outLen = total;
    return total > 0;
}

static bool sys_urandom(uint8_t* out, size_t len) {
    char p[13];
    const uint8_t enc[13] = {
        XSTR_2('/',0x6b), XSTR_2('d',0x6b), XSTR_2('e',0x6b), XSTR_2('v',0x6b),
        XSTR_2('/',0x6b), XSTR_2('u',0x6b), XSTR_2('r',0x6b), XSTR_2('a',0x6b),
        XSTR_2('n',0x6b), XSTR_2('d',0x6b), XSTR_2('o',0x6b), XSTR_2('m',0x6b), 0
    };
    xdec(enc, 0x6b, p);
    int fd = sys_openat_ro(p);
    fg::secure_wipe(p, sizeof(p));
    if (fd < 0) return false;
    size_t got = 0;
    while (got < len) {
        ssize_t n = sys_read(fd, out + got, len - got);
        if (n <= 0) break;
        got += static_cast<size_t>(n);
    }
    sys_close(fd);
    return got == len;
}

static int create_memfd_anon() {
#ifdef __NR_memfd_create
    char nm[5];
    const uint8_t enc[5] = {XSTR_2('m',0x5a), XSTR_2('_',0x5a), XSTR_2('r',0x5a), XSTR_2('t',0x5a), 0};
    xdec(enc, 0x5a, nm);
    int fd = static_cast<int>(syscall(__NR_memfd_create, nm, MFD_CLOEXEC));
    fg::secure_wipe(nm, sizeof(nm));
    return fd;
#else
    return -1;
#endif
}

static bool check_tracer_pid() {
    char path[18];
    const uint8_t p_enc[18] = {
        XSTR_2('/',0x37), XSTR_2('p',0x37), XSTR_2('r',0x37), XSTR_2('o',0x37), XSTR_2('c',0x37),
        XSTR_2('/',0x37), XSTR_2('s',0x37), XSTR_2('e',0x37), XSTR_2('l',0x37), XSTR_2('f',0x37),
        XSTR_2('/',0x37), XSTR_2('s',0x37), XSTR_2('t',0x37), XSTR_2('a',0x37), XSTR_2('t',0x37),
        XSTR_2('u',0x37), XSTR_2('s',0x37), 0
    };
    xdec(p_enc, 0x37, path);
    char buf[4096];
    size_t len = 0;
    bool ok = sys_read_all(path, buf, sizeof(buf), &len);
    fg::secure_wipe(path, sizeof(path));
    if (!ok) return false;

    char key[11];
    const uint8_t k_enc[11] = {
        XSTR_2('T',0x41), XSTR_2('r',0x41), XSTR_2('a',0x41), XSTR_2('c',0x41), XSTR_2('e',0x41),
        XSTR_2('r',0x41), XSTR_2('P',0x41), XSTR_2('i',0x41), XSTR_2('d',0x41), XSTR_2(':',0x41), 0
    };
    xdec(k_enc, 0x41, key);

    bool traced = false;
    const char* hit = std::strstr(buf, key);
    if (hit) {
        if (std::atoi(hit + 10) > 0) traced = true;
    }
    fg::secure_wipe(key, sizeof(key));
    fg::secure_wipe(buf, sizeof(buf));
    return traced;
}

static bool check_suspicious_maps() {
    char path[16];
    const uint8_t p_enc[16] = {
        XSTR_2('/',0x29), XSTR_2('p',0x29), XSTR_2('r',0x29), XSTR_2('o',0x29), XSTR_2('c',0x29),
        XSTR_2('/',0x29), XSTR_2('s',0x29), XSTR_2('e',0x29), XSTR_2('l',0x29), XSTR_2('f',0x29),
        XSTR_2('/',0x29), XSTR_2('m',0x29), XSTR_2('a',0x29), XSTR_2('p',0x29), XSTR_2('s',0x29), 0
    };
    xdec(p_enc, 0x29, path);
    int fd = sys_openat_ro(path);
    fg::secure_wipe(path, sizeof(path));
    if (fd < 0) return false;

    char s1[6], s2[7], s3[7], s4[8];
    const uint8_t e1[6] = {XSTR_2('f',0x63), XSTR_2('r',0x63), XSTR_2('i',0x63), XSTR_2('d',0x63), XSTR_2('a',0x63), 0};
    const uint8_t e2[7] = {XSTR_2('x',0x64), XSTR_2('p',0x64), XSTR_2('o',0x64), XSTR_2('s',0x64), XSTR_2('e',0x64), XSTR_2('d',0x64), 0};
    const uint8_t e3[7] = {XSTR_2('g',0x65), XSTR_2('a',0x65), XSTR_2('d',0x65), XSTR_2('g',0x65), XSTR_2('e',0x65), XSTR_2('t',0x65), 0};
    const uint8_t e4[8] = {XSTR_2('l',0x66), XSTR_2('s',0x66), XSTR_2('p',0x66), XSTR_2('o',0x66), XSTR_2('s',0x66), XSTR_2('e',0x66), XSTR_2('d',0x66), 0};
    xdec(e1, 0x63, s1);
    xdec(e2, 0x64, s2);
    xdec(e3, 0x65, s3);
    xdec(e4, 0x66, s4);

    char chunk[4096];
    bool found = false;
    ssize_t n;
    while ((n = sys_read(fd, chunk, sizeof(chunk) - 1)) > 0) {
        chunk[n] = '\0';
        if (std::strstr(chunk, s1) || std::strstr(chunk, s2) || std::strstr(chunk, s3) || std::strstr(chunk, s4)) {
            found = true;
            break;
        }
    }
    sys_close(fd);
    fg::secure_wipe(s1, sizeof(s1));
    fg::secure_wipe(s2, sizeof(s2));
    fg::secure_wipe(s3, sizeof(s3));
    fg::secure_wipe(s4, sizeof(s4));
    fg::secure_wipe(chunk, sizeof(chunk));
    return found;
}

static bool is_tampered() {
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    volatile uint32_t st = 0x11U ^ 0x5A3C19E7U;
    bool res = false;
    while (st != (0xFFU ^ 0x5A3C19E7U)) {
        switch (CFF_NEXT(st)) {
            case 0x11U:
                if (OPAQUE_FALSE()) { res = true; CFF_STEP(st, 0xFFU); break; }
                if (check_tracer_pid()) { res = true; CFF_STEP(st, 0xFFU); break; }
                CFF_STEP(st, OPAQUE_TRUE() ? 0x22U : 0x33U);
                break;
            case 0x22U:
                if (check_suspicious_maps()) { res = true; }
                CFF_STEP(st, 0xFFU);
                break;
            case 0x33U:
                g_opaque_seed ^= 0x12345678U;
                CFF_STEP(st, 0x11U);
                break;
            default:
                CFF_STEP(st, 0xFFU);
                break;
        }
    }
    return res;
}

// Native-only ephemeral X25519 + master key state (never exposed to Java)
static std::mutex g_key_mu;
static uint8_t g_eph_sk[32] = {0};
static bool g_has_eph = false;
static uint8_t g_master_key[32] = {0};
static bool g_has_master = false;

static jboolean rt_check(JNIEnv*, jclass) {
    return is_tampered() ? JNI_TRUE : JNI_FALSE;
}

static void rt_wipe(JNIEnv* env, jclass, jbyteArray arr) {
    if (!arr) return;
    jsize len = env->GetArrayLength(arr);
    if (len <= 0) return;
    jbyte* ptr = env->GetByteArrayElements(arr, nullptr);
    if (ptr) {
        fg::secure_wipe(ptr, static_cast<size_t>(len));
        env->ReleaseByteArrayElements(arr, ptr, 0);
    }
}

static jbyteArray rt_begin_kex(JNIEnv* env, jclass) {
    if (is_tampered()) return nullptr;
    std::lock_guard<std::mutex> lk(g_key_mu);
    fg::secure_wipe(g_eph_sk, sizeof(g_eph_sk));
    fg::secure_wipe(g_master_key, sizeof(g_master_key));
    g_has_eph = false;
    g_has_master = false;

    if (!sys_urandom(g_eph_sk, 32)) return nullptr;
    g_has_eph = true;

    uint8_t pk[32];
    fg::x25519_base(pk, g_eph_sk);
    jbyteArray out = env->NewByteArray(32);
    if (out) {
        env->SetByteArrayRegion(out, 0, 32, reinterpret_cast<const jbyte*>(pk));
    }
    fg::secure_wipe(pk, sizeof(pk));
    return out;
}

static jboolean rt_unwrap_key(
    JNIEnv* env, jclass,
    jbyteArray srvPubArr, jbyteArray ivArr, jbyteArray ctArr, jbyteArray tagArr, jbyteArray ticketArr
) {
    if (is_tampered() || !srvPubArr || !ivArr || !ctArr || !tagArr || !ticketArr) return JNI_FALSE;
    if (env->GetArrayLength(srvPubArr) != 32 || env->GetArrayLength(ivArr) != 12 ||
        env->GetArrayLength(ctArr) != 32 || env->GetArrayLength(tagArr) != 16) {
        return JNI_FALSE;
    }
    std::lock_guard<std::mutex> lk(g_key_mu);
    if (!g_has_eph) return JNI_FALSE;

    uint8_t srvPub[32], iv[12], ct[32], tag[16], shared[32], wrapKey[32];
    env->GetByteArrayRegion(srvPubArr, 0, 32, reinterpret_cast<jbyte*>(srvPub));
    env->GetByteArrayRegion(ivArr, 0, 12, reinterpret_cast<jbyte*>(iv));
    env->GetByteArrayRegion(ctArr, 0, 32, reinterpret_cast<jbyte*>(ct));
    env->GetByteArrayRegion(tagArr, 0, 16, reinterpret_cast<jbyte*>(tag));

    fg::x25519(shared, g_eph_sk, srvPub);
    fg::secure_wipe(g_eph_sk, sizeof(g_eph_sk));
    g_has_eph = false;

    jsize tLen = env->GetArrayLength(ticketArr);
    uint8_t* hashIn = new uint8_t[32 + 11 + static_cast<size_t>(tLen)];
    std::memcpy(hashIn, shared, 32);
    const uint8_t domain[11] = {'f','g','w','-','w','r','a','p','-','v','1'};
    std::memcpy(hashIn + 32, domain, 11);
    if (tLen > 0) {
        env->GetByteArrayRegion(ticketArr, 0, tLen, reinterpret_cast<jbyte*>(hashIn + 43));
    }
    fg::sha256(hashIn, 43 + static_cast<size_t>(tLen), wrapKey);

    bool ok = fg::aes256_gcm_decrypt(
        wrapKey, iv,
        tLen > 0 ? hashIn + 43 : nullptr, static_cast<size_t>(tLen),
        ct, 32, tag, g_master_key
    );
    g_has_master = ok;

    fg::secure_wipe(hashIn, 43 + static_cast<size_t>(tLen));
    delete[] hashIn;
    fg::secure_wipe(srvPub, sizeof(srvPub));
    fg::secure_wipe(iv, sizeof(iv));
    fg::secure_wipe(ct, sizeof(ct));
    fg::secure_wipe(tag, sizeof(tag));
    fg::secure_wipe(shared, sizeof(shared));
    fg::secure_wipe(wrapKey, sizeof(wrapKey));
    return ok ? JNI_TRUE : JNI_FALSE;
}

static void rt_clear_key(JNIEnv*, jclass) {
    std::lock_guard<std::mutex> lk(g_key_mu);
    fg::secure_wipe(g_eph_sk, sizeof(g_eph_sk));
    fg::secure_wipe(g_master_key, sizeof(g_master_key));
    g_has_eph = false;
    g_has_master = false;
}

static jstring write_memfd_and_dlopen(JNIEnv* env, void* lockedBuf, size_t outLen) {
    int fd = create_memfd_anon();
    if (fd < 0) {
        fg::secure_wipe(lockedBuf, outLen);
        munlock(lockedBuf, outLen);
        munmap(lockedBuf, outLen);
        return nullptr;
    }
    const uint8_t* outBytes = reinterpret_cast<const uint8_t*>(lockedBuf);
    size_t written = 0;
    while (written < outLen) {
        ssize_t n = write(fd, outBytes + written, outLen - written);
        if (n <= 0) break;
        written += static_cast<size_t>(n);
    }
    fg::secure_wipe(lockedBuf, outLen);
    munlock(lockedBuf, outLen);
    munmap(lockedBuf, outLen);

    if (written != outLen) {
        sys_close(fd);
        return nullptr;
    }

    char fdFmt[17];
    const uint8_t f_enc[17] = {
        XSTR_2('/',0x1e), XSTR_2('p',0x1e), XSTR_2('r',0x1e), XSTR_2('o',0x1e), XSTR_2('c',0x1e),
        XSTR_2('/',0x1e), XSTR_2('s',0x1e), XSTR_2('e',0x1e), XSTR_2('l',0x1e), XSTR_2('f',0x1e),
        XSTR_2('/',0x1e), XSTR_2('f',0x1e), XSTR_2('d',0x1e), XSTR_2('/',0x1e), XSTR_2('%',0x1e),
        XSTR_2('d',0x1e), 0
    };
    xdec(f_enc, 0x1e, fdFmt);
    char fdPath[64];
    std::snprintf(fdPath, sizeof(fdPath), fdFmt, fd);
    fg::secure_wipe(fdFmt, sizeof(fdFmt));

    void* handle = dlopen(fdPath, RTLD_NOW);
    if (!handle) {
        sys_close(fd);
        return nullptr;
    }
    return env->NewStringUTF(fdPath);
}

static void* decrypt_fgpk_locked(
    JNIEnv* env,
    jbyteArray elfBytes, jlong secOffset, jlong secSize,
    jbyteArray nonceArr, jbyteArray tagArr, jbyteArray aadArr, jbyteArray saltArr,
    size_t* outTotalLen
) {
    *outTotalLen = 0;
    if (is_tampered() || !elfBytes || !nonceArr || !tagArr || !saltArr) return nullptr;
    jsize totalLen = env->GetArrayLength(elfBytes);
    if (totalLen < 64 || secOffset < 0 || secSize <= 0) return nullptr;
    if (static_cast<uint64_t>(secOffset) > static_cast<uint64_t>(totalLen) ||
        static_cast<uint64_t>(secSize) > static_cast<uint64_t>(totalLen) - static_cast<uint64_t>(secOffset)) {
        return nullptr;
    }
    if (env->GetArrayLength(nonceArr) != 12 || env->GetArrayLength(tagArr) != 16) {
        return nullptr;
    }

    uint8_t derivedKey[32];
    {
        std::lock_guard<std::mutex> lk(g_key_mu);
        if (!g_has_master) return nullptr;
        jsize sLen = env->GetArrayLength(saltArr);
        jbyte* sPtr = sLen > 0 ? env->GetByteArrayElements(saltArr, nullptr) : nullptr;
        const uint8_t info[13] = {'f','g','p','a','c','k','-','e','l','f','-','v','1'};
        fg::hkdf_sha512(g_master_key, 32, reinterpret_cast<const uint8_t*>(sPtr), static_cast<size_t>(sLen), info, sizeof(info), derivedKey);
        if (sPtr) env->ReleaseByteArrayElements(saltArr, sPtr, JNI_ABORT);
    }

    void* lockedBuf = mmap(nullptr, static_cast<size_t>(totalLen), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (lockedBuf == MAP_FAILED) {
        fg::secure_wipe(derivedKey, sizeof(derivedKey));
        return nullptr;
    }
    mlock(lockedBuf, static_cast<size_t>(totalLen));
    uint8_t* outBytes = reinterpret_cast<uint8_t*>(lockedBuf);

    jbyte* ePtr = env->GetByteArrayElements(elfBytes, nullptr);
    std::memcpy(outBytes, ePtr, static_cast<size_t>(totalLen));
    env->ReleaseByteArrayElements(elfBytes, ePtr, JNI_ABORT);

    uint8_t nonce[12], tag[16];
    env->GetByteArrayRegion(nonceArr, 0, 12, reinterpret_cast<jbyte*>(nonce));
    env->GetByteArrayRegion(tagArr, 0, 16, reinterpret_cast<jbyte*>(tag));

    jsize aadLen = aadArr ? env->GetArrayLength(aadArr) : 0;
    jbyte* aPtr = aadLen > 0 ? env->GetByteArrayElements(aadArr, nullptr) : nullptr;

    uint8_t* secPtr = outBytes + static_cast<size_t>(secOffset);
    bool ok = fg::aes256_gcm_decrypt(
        derivedKey, nonce,
        reinterpret_cast<const uint8_t*>(aPtr), static_cast<size_t>(aadLen),
        secPtr, static_cast<size_t>(secSize), tag, secPtr
    );
    fg::secure_wipe(derivedKey, sizeof(derivedKey));
    fg::secure_wipe(nonce, sizeof(nonce));
    fg::secure_wipe(tag, sizeof(tag));
    if (aPtr) env->ReleaseByteArrayElements(aadArr, aPtr, JNI_ABORT);

    if (!ok) {
        fg::secure_wipe(lockedBuf, static_cast<size_t>(totalLen));
        munlock(lockedBuf, static_cast<size_t>(totalLen));
        munmap(lockedBuf, static_cast<size_t>(totalLen));
        return nullptr;
    }
    *outTotalLen = static_cast<size_t>(totalLen);
    return lockedBuf;
}

static jstring rt_load_fgpk_session(
    JNIEnv* env, jclass,
    jbyteArray elfBytes, jlong secOffset, jlong secSize,
    jbyteArray nonceArr, jbyteArray tagArr, jbyteArray aadArr, jbyteArray saltArr
) {
    size_t totalLen = 0;
    void* lockedBuf = decrypt_fgpk_locked(env, elfBytes, secOffset, secSize, nonceArr, tagArr, aadArr, saltArr, &totalLen);
    if (!lockedBuf) return nullptr;
    return write_memfd_and_dlopen(env, lockedBuf, totalLen);
}

static jint rt_decrypt_fgpk_to_memfd(
    JNIEnv* env, jclass,
    jbyteArray elfBytes, jlong secOffset, jlong secSize,
    jbyteArray nonceArr, jbyteArray tagArr, jbyteArray aadArr, jbyteArray saltArr
) {
    size_t totalLen = 0;
    void* lockedBuf = decrypt_fgpk_locked(env, elfBytes, secOffset, secSize, nonceArr, tagArr, aadArr, saltArr, &totalLen);
    if (!lockedBuf) return -1;
    int fd = static_cast<int>(syscall(__NR_memfd_create, "fg_plugin", 1U));
    if (fd < 0) {
        fg::secure_wipe(lockedBuf, totalLen);
        munlock(lockedBuf, totalLen);
        munmap(lockedBuf, totalLen);
        return -1;
    }
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(lockedBuf);
    size_t written = 0;
    while (written < totalLen) {
        ssize_t n = write(fd, bytes + written, totalLen - written);
        if (n <= 0) break;
        written += static_cast<size_t>(n);
    }
    fg::secure_wipe(lockedBuf, totalLen);
    munlock(lockedBuf, totalLen);
    munmap(lockedBuf, totalLen);
    if (written != totalLen) {
        sys_close(fd);
        return -1;
    }
    lseek(fd, 0, SEEK_SET);
    return static_cast<jint>(fd);
}

static void* decrypt_aar_entry_locked(
    JNIEnv* env,
    jbyteArray ctArr, jbyteArray nonceArr, jbyteArray tagArr, jbyteArray aadArr, jbyteArray saltArr,
    size_t* outLen
) {
    *outLen = 0;
    if (is_tampered() || !ctArr || !nonceArr || !tagArr || !saltArr) return nullptr;
    jsize ctLen = env->GetArrayLength(ctArr);
    if (ctLen <= 0 || env->GetArrayLength(nonceArr) != 12 || env->GetArrayLength(tagArr) != 16) {
        return nullptr;
    }

    uint8_t derivedKey[32];
    {
        std::lock_guard<std::mutex> lk(g_key_mu);
        if (!g_has_master) return nullptr;
        jsize sLen = env->GetArrayLength(saltArr);
        jbyte* sPtr = sLen > 0 ? env->GetByteArrayElements(saltArr, nullptr) : nullptr;
        const uint8_t info[13] = {'f','g','p','a','c','k','-','a','a','r','-','v','1'};
        fg::hkdf_sha512(g_master_key, 32, reinterpret_cast<const uint8_t*>(sPtr), static_cast<size_t>(sLen), info, sizeof(info), derivedKey);
        if (sPtr) env->ReleaseByteArrayElements(saltArr, sPtr, JNI_ABORT);
    }

    uint8_t nonce[12], tag[16];
    env->GetByteArrayRegion(nonceArr, 0, 12, reinterpret_cast<jbyte*>(nonce));
    env->GetByteArrayRegion(tagArr, 0, 16, reinterpret_cast<jbyte*>(tag));
    jbyte* ctPtr = env->GetByteArrayElements(ctArr, nullptr);
    jsize aadLen = aadArr ? env->GetArrayLength(aadArr) : 0;
    jbyte* aPtr = aadLen > 0 ? env->GetByteArrayElements(aadArr, nullptr) : nullptr;

    size_t len = static_cast<size_t>(ctLen);
    void* lockedBuf = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (lockedBuf == MAP_FAILED) {
        fg::secure_wipe(derivedKey, sizeof(derivedKey));
        fg::secure_wipe(nonce, sizeof(nonce));
        fg::secure_wipe(tag, sizeof(tag));
        env->ReleaseByteArrayElements(ctArr, ctPtr, JNI_ABORT);
        if (aPtr) env->ReleaseByteArrayElements(aadArr, aPtr, JNI_ABORT);
        return nullptr;
    }
    mlock(lockedBuf, len);

    bool ok = fg::aes256_gcm_decrypt(
        derivedKey, nonce,
        reinterpret_cast<const uint8_t*>(aPtr), static_cast<size_t>(aadLen),
        reinterpret_cast<const uint8_t*>(ctPtr), len, tag,
        reinterpret_cast<uint8_t*>(lockedBuf)
    );
    fg::secure_wipe(derivedKey, sizeof(derivedKey));
    fg::secure_wipe(nonce, sizeof(nonce));
    fg::secure_wipe(tag, sizeof(tag));
    env->ReleaseByteArrayElements(ctArr, ctPtr, JNI_ABORT);
    if (aPtr) env->ReleaseByteArrayElements(aadArr, aPtr, JNI_ABORT);

    if (!ok) {
        fg::secure_wipe(lockedBuf, len);
        munlock(lockedBuf, len);
        munmap(lockedBuf, len);
        return nullptr;
    }
    *outLen = len;
    return lockedBuf;
}

static jbyteArray rt_decrypt_aar_session(
    JNIEnv* env, jclass,
    jbyteArray ctArr, jbyteArray nonceArr, jbyteArray tagArr, jbyteArray aadArr, jbyteArray saltArr
) {
    size_t len = 0;
    void* lockedBuf = decrypt_aar_entry_locked(env, ctArr, nonceArr, tagArr, aadArr, saltArr, &len);
    if (!lockedBuf) return nullptr;
    jbyteArray res = env->NewByteArray(static_cast<jsize>(len));
    if (res) env->SetByteArrayRegion(res, 0, static_cast<jsize>(len), reinterpret_cast<const jbyte*>(lockedBuf));
    fg::secure_wipe(lockedBuf, len);
    munlock(lockedBuf, len);
    munmap(lockedBuf, len);
    return res;
}

static jint rt_decrypt_aar_to_memfd(
    JNIEnv* env, jclass,
    jstring nameStr, jbyteArray ctArr, jbyteArray nonceArr, jbyteArray tagArr, jbyteArray aadArr, jbyteArray saltArr
) {
    size_t len = 0;
    void* lockedBuf = decrypt_aar_entry_locked(env, ctArr, nonceArr, tagArr, aadArr, saltArr, &len);
    if (!lockedBuf) return -1;

    const char* name = nameStr ? env->GetStringUTFChars(nameStr, nullptr) : "fgmem";
    int fd = static_cast<int>(syscall(__NR_memfd_create, name ? name : "fgmem", MFD_CLOEXEC));
    if (nameStr && name) env->ReleaseStringUTFChars(nameStr, name);
    if (fd < 0) {
        fg::secure_wipe(lockedBuf, len);
        munlock(lockedBuf, len);
        munmap(lockedBuf, len);
        return -1;
    }

    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(lockedBuf);
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, bytes + written, len - written);
        if (n <= 0) break;
        written += static_cast<size_t>(n);
    }
    fg::secure_wipe(lockedBuf, len);
    munlock(lockedBuf, len);
    munmap(lockedBuf, len);

    if (written != len) {
        sys_close(fd);
        return -1;
    }
    lseek(fd, 0, SEEK_SET);
    return static_cast<jint>(fd);
}

static jstring rt_endpoint(JNIEnv* env, jclass) {
    volatile uint32_t st = 0x01U ^ 0x5A3C19E7U;
    jstring res = nullptr;
    char buf[44] = {0};
    while (st != (0x99U ^ 0x5A3C19E7U)) {
        switch (CFF_NEXT(st)) {
            case 0x01U:
                if (is_tampered()) { CFF_STEP(st, 0x99U); break; }
                CFF_STEP(st, OPAQUE_TRUE() ? 0x02U : 0x04U);
                break;
            case 0x02U: {
                const uint8_t enc[44] = {
                    XSTR_2('h',0x53), XSTR_2('t',0x53), XSTR_2('t',0x53), XSTR_2('p',0x53), XSTR_2('s',0x53),
                    XSTR_2(':',0x53), XSTR_2('/',0x53), XSTR_2('/',0x53), XSTR_2('f',0x53), XSTR_2('e',0x53),
                    XSTR_2('a',0x53), XSTR_2('t',0x53), XSTR_2('u',0x53), XSTR_2('r',0x53), XSTR_2('e',0x53),
                    XSTR_2('s',0x53), XSTR_2('t',0x53), XSTR_2('i',0x53), XSTR_2('c',0x53), XSTR_2('-',0x53),
                    XSTR_2('s',0x53), XSTR_2('h',0x53), XSTR_2('i',0x53), XSTR_2('e',0x53), XSTR_2('l',0x53),
                    XSTR_2('d',0x53), XSTR_2('-',0x53), XSTR_2('p',0x53), XSTR_2('a',0x53), XSTR_2('n',0x53),
                    XSTR_2('e',0x53), XSTR_2('l',0x53), XSTR_2('.',0x53), XSTR_2('v',0x53), XSTR_2('e',0x53),
                    XSTR_2('r',0x53), XSTR_2('c',0x53), XSTR_2('e',0x53), XSTR_2('l',0x53), XSTR_2('.',0x53),
                    XSTR_2('a',0x53), XSTR_2('p',0x53), XSTR_2('p',0x53), 0
                };
                xdec(enc, 0x53, buf);
                CFF_STEP(st, 0x03U);
                break;
            }
            case 0x03U:
                res = env->NewStringUTF(buf);
                fg::secure_wipe(buf, sizeof(buf));
                CFF_STEP(st, 0x99U);
                break;
            case 0x04U:
                fg::secure_wipe(buf, sizeof(buf));
                CFF_STEP(st, 0x02U);
                break;
            default:
                CFF_STEP(st, 0x99U);
                break;
        }
    }
    return res;
}

static jint rt_create_memfd(JNIEnv* env, jclass, jstring nameStr, jbyteArray dataArr) {
    if (!dataArr) return -1;
    jsize len = env->GetArrayLength(dataArr);
    if (len <= 0) return -1;
    const char* name = nameStr ? env->GetStringUTFChars(nameStr, nullptr) : "fgmem";
    int fd = static_cast<int>(syscall(__NR_memfd_create, name ? name : "fgmem", MFD_CLOEXEC));
    if (nameStr && name) env->ReleaseStringUTFChars(nameStr, name);
    if (fd < 0) return -1;

    jbyte* ptr = env->GetByteArrayElements(dataArr, nullptr);
    if (!ptr) { sys_close(fd); return -1; }
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(ptr);
    size_t written = 0;
    while (written < static_cast<size_t>(len)) {
        ssize_t n = write(fd, bytes + written, static_cast<size_t>(len) - written);
        if (n <= 0) break;
        written += static_cast<size_t>(n);
    }
    fg::secure_wipe(ptr, static_cast<size_t>(len));
    env->ReleaseByteArrayElements(dataArr, ptr, 0);
    if (written != static_cast<size_t>(len)) {
        sys_close(fd);
        return -1;
    }
    lseek(fd, 0, SEEK_SET);
    return static_cast<jint>(fd);
}

#include <dlfcn.h>
#include <signal.h>
#include <ucontext.h>
#include <atomic>
#include <cstdio>

static std::atomic<int> g_sample_done{0};
static uintptr_t g_sample_pc = 0;
static uintptr_t g_sample_lr = 0;
static uintptr_t g_sample_sp = 0;

static void sample_sigusr2_handler(int, siginfo_t*, void* uctx) {
#if defined(__aarch64__)
    if (uctx) {
        auto* uc = reinterpret_cast<ucontext_t*>(uctx);
        g_sample_pc = static_cast<uintptr_t>(uc->uc_mcontext.pc);
        g_sample_lr = static_cast<uintptr_t>(uc->uc_mcontext.regs[30]);
        g_sample_sp = static_cast<uintptr_t>(uc->uc_mcontext.sp);
    }
#endif
    g_sample_done.store(1, std::memory_order_release);
}

static jstring JNICALL rt_sample_thread(JNIEnv* env, jclass, jint tid) {
    struct sigaction sa{}, old_sa{};
    sa.sa_sigaction = sample_sigusr2_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    g_sample_pc = 0;
    g_sample_lr = 0;
    g_sample_sp = 0;
    g_sample_done.store(0, std::memory_order_release);
    if (sigaction(SIGUSR2, &sa, &old_sa) != 0) {
        return env->NewStringUTF("sigaction failed");
    }
    syscall(__NR_tgkill, getpid(), static_cast<pid_t>(tid), SIGUSR2);
    for (int i = 0; i < 50 && !g_sample_done.load(std::memory_order_acquire); ++i) {
        usleep(10000);
    }
    sigaction(SIGUSR2, &old_sa, nullptr);
    if (!g_sample_done.load(std::memory_order_acquire)) {
        return env->NewStringUTF("sample timeout (SIGUSR2 masked?)");
    }
    Dl_info dpc{}, dlr{};
    dladdr(reinterpret_cast<void*>(g_sample_pc), &dpc);
    dladdr(reinterpret_cast<void*>(g_sample_lr), &dlr);
    char buf[1024];
    snprintf(buf, sizeof(buf),
             "pc=0x%lx (%s %s+0x%lx)\nlr=0x%lx (%s %s+0x%lx)\nsp=0x%lx",
             static_cast<unsigned long>(g_sample_pc),
             dpc.dli_fname ? dpc.dli_fname : "?",
             dpc.dli_sname ? dpc.dli_sname : "?",
             dpc.dli_fbase ? static_cast<unsigned long>(g_sample_pc - reinterpret_cast<uintptr_t>(dpc.dli_fbase)) : 0UL,
             static_cast<unsigned long>(g_sample_lr),
             dlr.dli_fname ? dlr.dli_fname : "?",
             dlr.dli_sname ? dlr.dli_sname : "?",
             dlr.dli_fbase ? static_cast<unsigned long>(g_sample_lr - reinterpret_cast<uintptr_t>(dlr.dli_fbase)) : 0UL,
             static_cast<unsigned long>(g_sample_sp));
    return env->NewStringUTF(buf);
}

static char g_crash_out_path[512] = {0};
static struct sigaction g_old_crash_sa[5];
static const int kCrashSignals[5] = {SIGSEGV, SIGABRT, SIGBUS, SIGFPE, SIGILL};
static std::atomic<int> g_crash_handling{0};
static stack_t g_alt_stack{};

static void on_fatal_signal(int sig, siginfo_t* info, void* ctx) {
    if (g_crash_handling.exchange(1, std::memory_order_acq_rel) == 0 && g_crash_out_path[0] != '\0') {
        int fd = open(g_crash_out_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            uintptr_t pc = 0, lr = 0, sp = 0;
#if defined(__aarch64__)
            if (ctx) {
                auto* uc = reinterpret_cast<ucontext_t*>(ctx);
                pc = static_cast<uintptr_t>(uc->uc_mcontext.pc);
                lr = static_cast<uintptr_t>(uc->uc_mcontext.regs[30]);
                sp = static_cast<uintptr_t>(uc->uc_mcontext.sp);
            }
#endif
            Dl_info dpc{}, dlr{};
            if (pc) dladdr(reinterpret_cast<void*>(pc), &dpc);
            if (lr) dladdr(reinterpret_cast<void*>(lr), &dlr);

            char out[1536];
            int n = snprintf(
                out, sizeof(out),
                "sig=%d code=%d fault_addr=%p pid=%d tid=%d\n"
                "pc=0x%lx (%s %s+0x%lx)\n"
                "lr=0x%lx (%s %s+0x%lx)\n"
                "sp=0x%lx\n",
                sig, info ? info->si_code : 0, info ? info->si_addr : nullptr,
                static_cast<int>(getpid()), static_cast<int>(syscall(__NR_gettid)),
                static_cast<unsigned long>(pc),
                dpc.dli_fname ? dpc.dli_fname : "?",
                dpc.dli_sname ? dpc.dli_sname : "?",
                dpc.dli_fbase ? static_cast<unsigned long>(pc - reinterpret_cast<uintptr_t>(dpc.dli_fbase)) : 0UL,
                static_cast<unsigned long>(lr),
                dlr.dli_fname ? dlr.dli_fname : "?",
                dlr.dli_sname ? dlr.dli_sname : "?",
                dlr.dli_fbase ? static_cast<unsigned long>(lr - reinterpret_cast<uintptr_t>(dlr.dli_fbase)) : 0UL,
                static_cast<unsigned long>(sp)
            );
            if (n > 0) {
                write(fd, out, static_cast<size_t>(n < static_cast<int>(sizeof(out)) ? n : static_cast<int>(sizeof(out)) - 1));
            }
            int mfd = open("/proc/self/maps", O_RDONLY);
            if (mfd >= 0) {
                const char* hdr = "--- /proc/self/maps (tail) ---\n";
                write(fd, hdr, 31);
                char mbuf[2048];
                ssize_t r;
                size_t written = 0;
                while ((r = read(mfd, mbuf, sizeof(mbuf))) > 0 && written < 16384) {
                    write(fd, mbuf, static_cast<size_t>(r));
                    written += static_cast<size_t>(r);
                }
                close(mfd);
            }
            close(fd);
        }
    }
    for (int i = 0; i < 5; ++i) {
        if (kCrashSignals[i] == sig) {
            sigaction(sig, &g_old_crash_sa[i], nullptr);
            break;
        }
    }
    raise(sig);
}

static void JNICALL rt_install_crash_handler(JNIEnv* env, jclass, jstring outPath) {
    if (!outPath) return;
    const char* s = env->GetStringUTFChars(outPath, nullptr);
    if (s) {
        snprintf(g_crash_out_path, sizeof(g_crash_out_path), "%s", s);
        env->ReleaseStringUTFChars(outPath, s);
    }
    if (!g_alt_stack.ss_sp) {
        g_alt_stack.ss_sp = mmap(nullptr, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (g_alt_stack.ss_sp != MAP_FAILED) {
            g_alt_stack.ss_size = 65536;
            g_alt_stack.ss_flags = 0;
            sigaltstack(&g_alt_stack, nullptr);
        } else {
            g_alt_stack.ss_sp = nullptr;
        }
    }
    struct sigaction sa{};
    sa.sa_sigaction = on_fatal_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESETHAND;
    for (int i = 0; i < 5; ++i) {
        sigaction(kCrashSignals[i], &sa, &g_old_crash_sa[i]);
    }
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || !env) {
        return JNI_ERR;
    }
    jclass cls = env->FindClass("com/onecore/loader/security/NativeShield");
    if (!cls) return JNI_ERR;

    static const JNINativeMethod methods[] = {
        {"nativeIsDebuggerAttached", "()Z", reinterpret_cast<void*>(rt_check)},
        {"nativeWipeArray", "([B)V", reinterpret_cast<void*>(rt_wipe)},
        {"nativeGetEndpoint", "()Ljava/lang/String;", reinterpret_cast<void*>(rt_endpoint)},
        {"nativeBeginKeyExchange", "()[B", reinterpret_cast<void*>(rt_begin_kex)},
        {"nativeUnwrapSessionKey", "([B[B[B[B[B)Z", reinterpret_cast<void*>(rt_unwrap_key)},
        {"nativeClearSessionKey", "()V", reinterpret_cast<void*>(rt_clear_key)},
        {"nativeLoadFgpkSoWithSession", "([BJJ[B[B[B[B)Ljava/lang/String;", reinterpret_cast<void*>(rt_load_fgpk_session)},
        {"nativeDecryptFgpkSoToMemfd", "([BJJ[B[B[B[B)I", reinterpret_cast<void*>(rt_decrypt_fgpk_to_memfd)},
        {"nativeDecryptAarEntryWithSession", "([B[B[B[B[B)[B", reinterpret_cast<void*>(rt_decrypt_aar_session)},
        {"nativeDecryptAarEntryToMemfd", "(Ljava/lang/String;[B[B[B[B[B)I", reinterpret_cast<void*>(rt_decrypt_aar_to_memfd)},
        {"nativeCreateMemfd", "(Ljava/lang/String;[B)I", reinterpret_cast<void*>(rt_create_memfd)},
        {"nativeSampleThread", "(I)Ljava/lang/String;", reinterpret_cast<void*>(rt_sample_thread)},
        {"nativeInstallCrashHandler", "(Ljava/lang/String;)V", reinterpret_cast<void*>(rt_install_crash_handler)}
    };
    if (env->RegisterNatives(cls, methods, 13) != JNI_OK) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}
