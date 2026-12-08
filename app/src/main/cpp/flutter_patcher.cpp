#include <jni.h>
#include <android/log.h>
#include <dlfcn.h>
#include <errno.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <elf.h>

#define TAG "LocWanPatcher"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

// ---------------------------------------------------------------------------
// Memory protection helpers
// ---------------------------------------------------------------------------

static bool make_writable(void* addr, size_t len) {
    uintptr_t pg = (uintptr_t)addr & ~(uintptr_t)(getpagesize()-1);
    return mprotect((void*)pg, len + getpagesize(), PROT_READ|PROT_WRITE|PROT_EXEC) == 0;
}

static bool make_executable(void* addr, size_t len) {
    uintptr_t pg = (uintptr_t)addr & ~(uintptr_t)(getpagesize()-1);
    return mprotect((void*)pg, len + getpagesize(), PROT_READ|PROT_EXEC) == 0;
}

// Write MOV W0,#1; RET — for ssl_crypto_x509_session_verify_cert_chain (returns 1=ok)
static void write_ret_one(void* target) {
    uint32_t patch[2] = { 0x52800020u, 0xD65F03C0u };
    memcpy(target, patch, sizeof(patch));
    __builtin___clear_cache((char*)target, (char*)target + sizeof(patch));
}

// Write RET only — turns SSL_CTX_set_custom_verify into a no-op.
// When this function does nothing, no custom_verify_callback is registered,
// so BoringSSL falls back to the x509 path (which write_ret_one already bypasses).
static void write_nop_ret(void* target, size_t func_size) {
    uint32_t* p = (uint32_t*)target;
    uint32_t nop = 0xD503201Fu; // NOP
    uint32_t ret = 0xD65F03C0u; // RET
    // Fill with NOPs then end with RET (keep at least last instruction as RET)
    size_t ninsn = func_size / 4;
    for (size_t i = 0; i < ninsn && i < 32; i++)
        p[i] = (i == 0) ? ret : nop; // put RET first so any code-path hits it
    __builtin___clear_cache((char*)target, (char*)target + func_size);
}

// ---------------------------------------------------------------------------
// libflutter.so base address
// ---------------------------------------------------------------------------

static uintptr_t get_library_base(const char* libname) {
    FILE* fp = fopen("/proc/self/maps", "r");
    if (!fp) return 0;
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, libname) && strstr(line, "r--p")) {
            sscanf(line, "%lx", &base);
            break;
        }
    }
    if (!base) {
        rewind(fp);
        while (fgets(line, sizeof(line), fp)) {
            if (strstr(line, libname) && strstr(line, "r-xp")) {
                sscanf(line, "%lx", &base);
                break;
            }
        }
    }
    fclose(fp);
    return base;
}

// ---------------------------------------------------------------------------
// EH-frame based function scanner
// Returns a list of (func_addr, func_size) pairs within text_start..text_end
// ---------------------------------------------------------------------------

struct FuncEntry { uintptr_t addr; uint32_t size; };

static int scan_eh_frame(uintptr_t base, FuncEntry* out, int max_out) {
    auto* ehdr = (Elf64_Ehdr*)base;
    if (memcmp(ehdr->e_ident, ELFMAG, 4) != 0) return 0;

    auto* phdr = (Elf64_Phdr*)(base + ehdr->e_phoff);

    uintptr_t eh_hdr = 0, text_start = 0, text_end = 0;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type == 0x6474e550u) // PT_GNU_EH_FRAME
            eh_hdr = base + phdr[i].p_vaddr;
        if (phdr[i].p_type == PT_LOAD && (phdr[i].p_flags & PF_X)) {
            text_start = base + phdr[i].p_vaddr;
            text_end   = text_start + phdr[i].p_filesz;
        }
    }
    if (!eh_hdr || !text_start) return 0;

    uint8_t* p = (uint8_t*)eh_hdr + 4; // skip version(1)+enc(1)+fde_cnt_enc(1)+table_enc(1)
    p += 4;                              // skip eh_frame_ptr (sdata4)
    uint32_t fde_count = *(uint32_t*)p; p += 4;
    uint8_t* table = p;
    uintptr_t table_vaddr = (uintptr_t)table;

    // find table_end
    uintptr_t table_end = 0;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type == 0x6474e550u) {
            table_end = base + phdr[i].p_vaddr + phdr[i].p_memsz;
            break;
        }
    }
    if (!table_end) table_end = table_vaddr + (uintptr_t)fde_count * 8 + 64;

    int n = 0;
    for (uint32_t i = 0; i < fde_count && i < 200000 && n < max_out; i++) {
        uintptr_t ep = table_vaddr + (uintptr_t)i * 8;
        if (ep + 8 > table_end) break;
        int32_t pc_rel = *(int32_t*)ep;
        uintptr_t func_addr = ep + pc_rel;
        if (func_addr < text_start || func_addr >= text_end) continue;

        uintptr_t func_end = text_end;
        uintptr_t nep = ep + 8;
        if (i + 1 < fde_count && nep + 8 <= table_end) {
            int32_t nrel = *(int32_t*)nep;
            uintptr_t next = (table_vaddr + (uintptr_t)(i+1)*8) + nrel;
            if (next > func_addr && next <= text_end) func_end = next;
        }
        uint32_t sz = (uint32_t)(func_end - func_addr);
        if (func_addr + sz > text_end) sz = (uint32_t)(text_end - func_addr);
        out[n++] = {func_addr, sz};
    }
    return n;
}

// ---------------------------------------------------------------------------
// ARM64 instruction helpers
// ---------------------------------------------------------------------------

static inline bool is_ret(uint32_t i)   { return i == 0xD65F03C0u; }
static inline bool is_nop(uint32_t i)   { return i == 0xD503201Fu; }
static inline bool is_bl(uint32_t i)    { return (i & 0xFC000000u) == 0x94000000u; }
static inline bool is_blr(uint32_t i)   { return (i & 0xFFFFFC1Fu) == 0xD63F0000u; }
static inline bool is_str(uint32_t i)   { return (i & 0xBFC00000u) == 0xB9000000u; } // STR/STRB/STRH (imm)
static inline bool is_str_x(uint32_t i) { return (i & 0xFFC00000u) == 0xF9000000u; } // STR Xn (unsigned imm)
static inline bool is_str_w(uint32_t i) { return (i & 0xFFC00000u) == 0xB9000000u; } // STR Wn (unsigned imm)
static inline bool is_stp(uint32_t i)   { return (i & 0x7FC00000u) == 0x29000000u; }
static inline bool is_ldp(uint32_t i)   { return (i & 0x7FC00000u) == 0x28400000u; }
static inline bool is_cbz(uint32_t i)   { return (i & 0x7F000000u) == 0x34000000u; }
static inline bool is_cbnz(uint32_t i)  { return (i & 0x7F000000u) == 0x35000000u; }
static inline bool is_ldr(uint32_t i)   { return (i & 0xBF400000u) == 0xB9400000u; }

static inline int reg_rd(uint32_t i)  { return (int)(i & 0x1Fu); }
static inline int reg_rn(uint32_t i)  { return (int)((i >> 5) & 0x1Fu); }
static inline int reg_rt2(uint32_t i) { return (int)((i >> 10) & 0x1Fu); }

// ---------------------------------------------------------------------------
// Scan for ssl_crypto_x509_session_verify_cert_chain (primary x509 bypass)
// and SSL_CTX_set_custom_verify (nullify custom verifier registration)
// ---------------------------------------------------------------------------

// Score a function as ssl_crypto_x509_session_verify_cert_chain:
// - size 300-3000 bytes, has frame, many BL calls, many CBZ/CBNZ, early return paths
static int score_x509_verify(uintptr_t addr, uint32_t size) {
    if (size < 300 || size > 3000) return 0;
    uint32_t* code = (uint32_t*)addr;
    int n = size / 4;
    int bl=0, blr=0, cbz=0, ret=0, stp=0, ldr=0;
    bool has_frame = false;
    for (int i = 0; i < n; i++) {
        uint32_t ins = code[i];
        if (is_bl(ins)) bl++;
        if (is_blr(ins)) blr++;
        if (is_cbz(ins)||is_cbnz(ins)) cbz++;
        if (is_ret(ins)) ret++;
        if (is_stp(ins) && i < 3) { has_frame = true; stp++; }
        if (is_ldr(ins)) ldr++;
    }
    if (!has_frame || ret < 2) return 0;
    int score = 0;
    if (bl >= 5)  score += 20;
    if (bl >= 10) score += 20;
    if (cbz >= 5) score += 15;
    if (cbz >= 10) score += 10;
    if (ret >= 3) score += 10;
    if (blr == 0) score += 10; // x509 uses only direct calls
    if (size >= 500 && size <= 2000) score += 10;
    return score;
}

// Score a function as SSL_CTX_set_custom_verify:
// - Tiny (8-80 bytes), no or minimal frame
// - Stores X2 (function pointer) and W1 (mode) into struct at X0
// - Returns void (no return-value manipulation before RET)
// - At most 1 BL call (or zero)
static int score_set_custom_verify(uintptr_t addr, uint32_t size) {
    if (size < 8 || size > 80) return 0;
    uint32_t* code = (uint32_t*)addr;
    int n = size / 4;
    int str_x0_base = 0; // STR Xn, [X0, ...] storing a 64-bit value
    int str_w0_base = 0; // STR Wn, [X0, ...] storing a 32-bit value
    int bl = 0, ret = 0;
    bool ends_ret = (n > 0 && is_ret(code[n-1]));
    for (int i = 0; i < n; i++) {
        uint32_t ins = code[i];
        if (is_ret(ins)) ret++;
        if (is_bl(ins)) bl++;
        // STR Xn, [X0, #imm] — Rn=X0=0, 64-bit
        if (is_str_x(ins) && reg_rn(ins) == 0) str_x0_base++;
        // STR Wn, [X0, #imm] — Rn=X0=0, 32-bit
        if (is_str_w(ins) && reg_rn(ins) == 0) str_w0_base++;
    }
    if (!ends_ret || ret != 1 || bl > 1) return 0;
    int score = 0;
    // Must store both a pointer (X2) and an int (W1) into X0's struct
    if (str_x0_base >= 1) score += 30;
    if (str_w0_base >= 1) score += 30;
    if (str_x0_base >= 1 && str_w0_base >= 1) score += 20; // both present
    if (size <= 32) score += 15; // tiny functions score higher
    if (bl == 0) score += 5;    // no BL calls = simpler/smaller
    return score;
}

// ---------------------------------------------------------------------------
// Connect() GOT hook — redirect port 443 → 127.0.0.1:19443
// ---------------------------------------------------------------------------

static int (*real_connect)(int, const struct sockaddr*, socklen_t) = nullptr;

static int my_connect(int sockfd, const struct sockaddr* addr, socklen_t addrlen) {
    if (addr) {
        if (addr->sa_family == AF_INET) {
            const struct sockaddr_in* sin = (const struct sockaddr_in*)addr;
            if (ntohs(sin->sin_port) == 443) {
                struct sockaddr_in proxy = {};
                proxy.sin_family = AF_INET;
                proxy.sin_port = htons(19443);
                proxy.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                int r = real_connect(sockfd, (const struct sockaddr*)&proxy, sizeof(proxy));
                LOGI("connect() port 443 → 127.0.0.1:19443 (ret=%d)", r);
                return r;
            }
        } else if (addr->sa_family == AF_INET6) {
            const struct sockaddr_in6* sin6 = (const struct sockaddr_in6*)addr;
            if (ntohs(sin6->sin6_port) == 443) {
                struct sockaddr_in6 proxy = {};
                proxy.sin6_family = AF_INET6;
                proxy.sin6_port = htons(19443);
                proxy.sin6_addr = in6addr_loopback;
                int r = real_connect(sockfd, (const struct sockaddr*)&proxy, sizeof(proxy));
                LOGI("connect6() port 443 → [::1]:19443 (ret=%d)", r);
                return r;
            }
        }
    }
    return real_connect(sockfd, addr, addrlen);
}

// Find symbol in libflutter.so GOT via PT_DYNAMIC
static void** find_got_entry(uintptr_t base, const char* sym_name) {
    auto* ehdr = (Elf64_Ehdr*)base;
    auto* phdr = (Elf64_Phdr*)(base + ehdr->e_phoff);
    Elf64_Dyn* dyn = nullptr;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type == PT_DYNAMIC) {
            dyn = (Elf64_Dyn*)(base + phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return nullptr;

    Elf64_Rela* jmprel  = nullptr;
    size_t      pltrelsz = 0;
    Elf64_Sym*  symtab  = nullptr;
    char*       strtab  = nullptr;
    for (Elf64_Dyn* d = dyn; d->d_tag != DT_NULL; d++) {
        switch (d->d_tag) {
            case DT_JMPREL:   jmprel   = (Elf64_Rela*)(base + d->d_un.d_ptr); break;
            case DT_PLTRELSZ: pltrelsz = d->d_un.d_val;                        break;
            case DT_SYMTAB:   symtab   = (Elf64_Sym*)(base  + d->d_un.d_ptr); break;
            case DT_STRTAB:   strtab   = (char*)(base        + d->d_un.d_ptr); break;
        }
    }
    if (!jmprel || !symtab || !strtab || pltrelsz == 0) return nullptr;
    size_t count = pltrelsz / sizeof(Elf64_Rela);
    for (size_t i = 0; i < count; i++) {
        uint32_t sym_idx = ELF64_R_SYM(jmprel[i].r_info);
        const char* name = strtab + symtab[sym_idx].st_name;
        if (strcmp(name, sym_name) == 0)
            return (void**)(base + jmprel[i].r_offset);
    }
    return nullptr;
}

static bool hook_connect(uintptr_t base) {
    real_connect = (int (*)(int, const struct sockaddr*, socklen_t))
                       dlsym(RTLD_DEFAULT, "connect");
    if (!real_connect) { LOGE("dlsym(connect) failed"); return false; }

    void** got = find_got_entry(base, "connect");
    if (!got) return false;

    uintptr_t pg = (uintptr_t)got & ~((uintptr_t)getpagesize()-1);
    if (mprotect((void*)pg, (size_t)getpagesize(), PROT_READ|PROT_WRITE) != 0) {
        LOGE("mprotect GOT failed: %s", strerror(errno));
        return false;
    }
    *got = (void*)my_connect;
    mprotect((void*)pg, (size_t)getpagesize(), PROT_READ);
    LOGI("connect() GOT hooked → my_connect");
    return true;
}

// ---------------------------------------------------------------------------
// JNI entry: findAndPatch()  — called from FlutterPatcher.java
// Returns offset of x509 candidate on success, negative on failure
// ---------------------------------------------------------------------------

static const int MAX_FUNCS = 200000;
static FuncEntry g_funcs[MAX_FUNCS];

extern "C" JNIEXPORT jlong JNICALL
Java_tpl_wan_xposed_FlutterPatcher_findAndPatch(JNIEnv*, jclass) {
    uintptr_t base = get_library_base("libflutter.so");
    if (!base) { LOGE("libflutter.so not mapped yet"); return -1; }
    LOGI("libflutter.so base=0x%lx", base);

    int nfuncs = scan_eh_frame(base, g_funcs, MAX_FUNCS);
    LOGI("EH frame: %d functions scanned", nfuncs);
    if (nfuncs == 0) return -2;

    uintptr_t x509_candidate = 0;
    int x509_score = 0;
    uintptr_t set_cv_candidate = 0;
    int set_cv_score = 0;
    uint32_t set_cv_size = 0;

    for (int i = 0; i < nfuncs; i++) {
        uintptr_t addr = g_funcs[i].addr;
        uint32_t  sz   = g_funcs[i].size;

        int sx = score_x509_verify(addr, sz);
        if (sx > x509_score) { x509_score = sx; x509_candidate = addr; }

        int sc = score_set_custom_verify(addr, sz);
        if (sc > set_cv_score) {
            set_cv_score = sc;
            set_cv_candidate = addr;
            set_cv_size = sz;
        }
    }

    // --- Patch 1: ssl_crypto_x509_session_verify_cert_chain → return 1 ---
    if (x509_candidate && x509_score >= 40) {
        LOGI("x509 candidate: 0x%lx score=%d offset=0x%lx",
             x509_candidate, x509_score, x509_candidate - base);
        if (make_writable((void*)x509_candidate, 8)) {
            write_ret_one((void*)x509_candidate);
            make_executable((void*)x509_candidate, 8);
            LOGI("x509 patch applied OK");
        } else {
            LOGE("mprotect failed for x509 candidate");
        }
    } else {
        LOGE("x509 candidate not found (score=%d)", x509_score);
    }

    // --- Patch 2: SSL_CTX_set_custom_verify → no-op (RET immediately) ---
    // This prevents Dart from registering a custom TLS verifier, so BoringSSL
    // falls back to the x509 path which Patch 1 already bypasses.
    if (set_cv_candidate && set_cv_score >= 60) {
        LOGI("SSL_CTX_set_custom_verify candidate: 0x%lx score=%d size=%u offset=0x%lx",
             set_cv_candidate, set_cv_score, set_cv_size, set_cv_candidate - base);
        if (make_writable((void*)set_cv_candidate, set_cv_size)) {
            write_nop_ret((void*)set_cv_candidate, set_cv_size);
            make_executable((void*)set_cv_candidate, set_cv_size);
            LOGI("SSL_CTX_set_custom_verify no-op patch applied OK");
        } else {
            LOGE("mprotect failed for set_custom_verify candidate");
        }
    } else {
        LOGE("SSL_CTX_set_custom_verify not found (score=%d) — custom verifier still active",
             set_cv_score);
    }

    // --- Hook connect() GOT to redirect port 443 to our proxy ---
    hook_connect(base);

    return (x509_candidate ? (jlong)(x509_candidate - base) : -3);
}
