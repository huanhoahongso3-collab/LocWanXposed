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

static bool make_writable(void* addr, size_t len) {
    uintptr_t pg = (uintptr_t)addr & ~(getpagesize()-1);
    return mprotect((void*)pg, len + getpagesize(), PROT_READ|PROT_WRITE|PROT_EXEC) == 0;
}

static bool make_executable(void* addr, size_t len) {
    uintptr_t pg = (uintptr_t)addr & ~(getpagesize()-1);
    return mprotect((void*)pg, len + getpagesize(), PROT_READ|PROT_EXEC) == 0;
}

static void write_ret_one(void* target) {
    uint32_t patch[2] = {
        0x52800020, // MOV W0, #1  — ssl_crypto_x509_session_verify_cert_chain returns 1 = OK
        0xD65F03C0  // RET
    };
    memcpy(target, patch, sizeof(patch));
    __builtin___clear_cache((char*)target, (char*)target + sizeof(patch));
}

// ssl_verify_peer_cert returns ssl_verify_result_t: 0=ok, 1=invalid, 2=retry.
// Patch it to return 0 so Dart's custom_verify path accepts any cert including our proxy cert.
static void write_ret_zero(void* target) {
    uint32_t patch[2] = {
        0x52800000, // MOV W0, #0  — ssl_verify_peer_cert returns 0 = ssl_verify_ok
        0xD65F03C0  // RET
    };
    memcpy(target, patch, sizeof(patch));
    __builtin___clear_cache((char*)target, (char*)target + sizeof(patch));
}

// Get base address of a loaded .so from /proc/self/maps
static uintptr_t get_module_base(const char* name) {
    char line[512];
    FILE* fp = fopen("/proc/self/maps", "r");
    if (!fp) return 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, name) && strstr(line, "r-xp")) {
            uintptr_t base = 0;
            sscanf(line, "%lx", &base);
            fclose(fp);
            return base;
        }
    }
    fclose(fp);
    return 0;
}

// Parse EH frame header to enumerate all function start addresses.
// Returns the ssl_crypto_x509_session_verify_cert_chain candidate offset
// by scoring each function in the .text range.
static uintptr_t find_ssl_verify_via_ehframe(uintptr_t base, size_t map_size) {
    auto* ehdr = (Elf64_Ehdr*)base;
    if (memcmp(ehdr->e_ident, ELFMAG, 4) != 0) {
        LOGE("Not a valid ELF");
        return 0;
    }

    // Find .eh_frame_hdr program header (PT_GNU_EH_FRAME = 0x6474e550)
    auto* phdr = (Elf64_Phdr*)(base + ehdr->e_phoff);
    uintptr_t eh_frame_hdr = 0;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type == 0x6474e550) {
            eh_frame_hdr = base + phdr[i].p_vaddr;
            break;
        }
    }
    if (!eh_frame_hdr) {
        LOGE("No PT_GNU_EH_FRAME");
        return 0;
    }

    // Parse EH frame header
    uint8_t* p = (uint8_t*)eh_frame_hdr;
    // version(1) + eh_frame_ptr_enc(1) + fde_count_enc(1) + table_enc(1)
    p += 4;
    // skip eh_frame_ptr (4 bytes, pcrel sdata4)
    p += 4;
    // fde_count (4 bytes, udata4)
    uint32_t fde_count = *(uint32_t*)p; p += 4;
    // table starts here - each entry is (initial_pc_pcrel_sdata4, fde_ptr_pcrel_sdata4)
    uint8_t* table = p;
    uintptr_t table_vaddr = (uintptr_t)table;

    LOGI("EH frame: %u functions", fde_count);

    // Find .text bounds via executable PT_LOAD segment.
    // Section headers are NOT mapped into memory at runtime (Android only maps
    // PT_LOAD segments), so using base+e_shoff crashes. Use phdr instead.
    uintptr_t text_start = 0, text_end = 0;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type == PT_LOAD && (phdr[i].p_flags & PF_X)) {
            text_start = base + phdr[i].p_vaddr;
            text_end   = text_start + phdr[i].p_filesz;
            break;
        }
    }
    if (!text_start) {
        LOGE("No executable PT_LOAD segment");
        return 0;
    }
    LOGI(".text: 0x%lx - 0x%lx", text_start, text_end);

    // Determine safe table bounds — don't read past the EH frame program header
    uintptr_t table_end = 0;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type == 0x6474e550) {
            table_end = base + phdr[i].p_vaddr + phdr[i].p_memsz;
            break;
        }
    }
    if (!table_end) table_end = table_vaddr + (uintptr_t)fde_count * 8 + 64;

    uintptr_t best_candidate = 0;
    int best_score = 0;
    // Secondary: ssl_verify_peer_cert — dispatches to custom_verify or x509 path.
    // Dart uses SSL_CTX_set_custom_verify which bypasses ssl_crypto_x509_session_verify_cert_chain.
    // ssl_verify_peer_cert calls the custom callback via BLR (indirect function pointer call).
    uintptr_t best_peer_candidate = 0;
    int best_peer_score = 0;

    for (uint32_t i = 0; i < fde_count && i < 100000; i++) {
        uintptr_t entry_ptr = (uintptr_t)(table + i * 8);
        if (entry_ptr + 8 > table_end) break;

        int32_t pc_rel = *(int32_t*)entry_ptr;
        uintptr_t entry_vaddr = table_vaddr + i * 8;
        uintptr_t func_addr = entry_vaddr + pc_rel;

        if (func_addr < text_start || func_addr >= text_end) continue;

        uintptr_t func_end = text_end;
        uintptr_t next_entry_ptr = entry_ptr + 8;
        if (i + 1 < fde_count && next_entry_ptr + 8 <= table_end) {
            int32_t next_pc_rel = *(int32_t*)next_entry_ptr;
            uintptr_t next_vaddr = table_vaddr + (i+1) * 8;
            uintptr_t next_addr = next_vaddr + next_pc_rel;
            if (next_addr > func_addr && next_addr <= text_end)
                func_end = next_addr;
        }
        uint32_t func_size = (uint32_t)(func_end - func_addr);
        if (func_addr + func_size > text_end)
            func_size = (uint32_t)(text_end - func_addr);

        if (func_size < 60 || func_size > 800) continue;

        int score = 0;
        int bl_count = 0;
        int blr_count = 0;   // indirect calls via register (function pointer)
        int early_cbz_ptr = 0; // CBZ/CBNZ on 64-bit reg in first 20 insns (null checks)
        bool has_ret0 = false, has_ret1 = false;
        bool has_frame = false;

        uint32_t* code = (uint32_t*)func_addr;
        uint32_t n_insns = func_size / 4;

        for (uint32_t j = 0; j < n_insns; j++) {
            uint32_t instr = code[j];

            // BL (direct call)
            if ((instr & 0xFC000000) == 0x94000000) bl_count++;

            // BLR Xn (indirect call via register = function pointer)
            if ((instr & 0xFFFFFC1F) == 0xD63F0000) blr_count++;

            // CBZ/CBNZ on 64-bit register (pointer null check) in first 20 insns
            if (j < 20 && ((instr >> 24) == 0xB4 || (instr >> 24) == 0xB5))
                early_cbz_ptr++;

            // RET
            if (instr == 0xD65F03C0 && j > 0) {
                uint32_t prev = code[j-1];
                if (prev == 0x52800000 || prev == 0x2A1F03E0) has_ret0 = true;
                if (prev == 0x52800020) has_ret1 = true;
                if (j > 1) {
                    uint32_t prev2 = code[j-2];
                    if (prev2 == 0x52800000 || prev2 == 0x2A1F03E0) has_ret0 = true;
                    if (prev2 == 0x52800020) has_ret1 = true;
                }
            }
        }

        // STP X29, X30, [SP, #-N]!  — standard non-leaf function prologue
        if (n_insns > 0 && (code[0] & 0xFFC07FFF) == 0xA9007BFD) has_frame = true;

        // --- Primary scoring: ssl_crypto_x509_session_verify_cert_chain ---
        // Large function (100-800 bytes), many BL calls, returns 0 and 1 explicitly.
        if (func_size >= 100) {
            if (has_ret0) score += 10;
            if (has_ret1) score += 10;
            if (bl_count >= 3) score += 5;
            if (bl_count >= 5) score += 5;
            if (func_size >= 150 && func_size <= 500) score += 3;
            if (n_insns > 0) {
                uint32_t first = code[0];
                if ((first & 0xFFC0001F) == 0xF9400008 ||
                    (first & 0xFFC0001F) == 0xB9400008) score += 2;
            }
            if (score > best_score) {
                best_score = score;
                best_candidate = func_addr;
            }
        }

        // --- Secondary scoring: ssl_verify_peer_cert ---
        // Dispatches to custom_verify (via BLR function pointer) or x509 path.
        // Dart registers custom_verify via SSL_CTX_set_custom_verify, bypassing
        // ssl_crypto_x509_session_verify_cert_chain entirely.
        // Characteristics: shorter (80-450 bytes), has BLR, has early CBZ pointer checks,
        // has stack frame (non-leaf), few direct BL calls.
        if (func_size >= 80 && func_size <= 450 && has_frame && blr_count >= 1) {
            int peer_score = 0;
            if (has_ret0)      peer_score += 10;
            if (blr_count >= 1) peer_score += 15;
            if (blr_count <= 2) peer_score += 5;  // exactly 1-2 indirect calls
            if (early_cbz_ptr >= 1) peer_score += 10;
            if (early_cbz_ptr >= 2) peer_score += 5;
            if (bl_count <= 3)  peer_score += 5;
            if (func_size >= 100 && func_size <= 350) peer_score += 5;
            if (peer_score > best_peer_score) {
                best_peer_score = peer_score;
                best_peer_candidate = func_addr;
            }
        }
    }

    if (best_candidate) {
        LOGI("Best SSL verify candidate: 0x%lx (score=%d, offset=0x%lx)",
             best_candidate, best_score, best_candidate - base);
    }
    if (best_peer_candidate && best_peer_candidate != best_candidate) {
        LOGI("Best ssl_verify_peer_cert candidate: 0x%lx (score=%d, offset=0x%lx)",
             best_peer_candidate, best_peer_score, best_peer_candidate - base);
    }

    // Apply secondary patch: ssl_verify_peer_cert must return 0 (ssl_verify_ok).
    // Dart uses SSL_CTX_set_custom_verify which invokes ssl_verify_peer_cert instead of
    // ssl_crypto_x509_session_verify_cert_chain, so we must patch both.
    // Safety gates: require score >= 50 AND a standard ARM64 non-leaf prologue
    // (STP x29, x30, [sp, #imm]) to avoid patching the wrong function.
    // Mask 0xFF007FFF: byte3=0xA9 (64-bit STP), bits14-0=0x7BFD (Rt2=x30, Rn=sp, Rt=x29).
    if (best_peer_candidate && best_peer_candidate != best_candidate && best_peer_score >= 50) {
        uint32_t prologue = *(uint32_t*)best_peer_candidate;
        bool valid_prologue = ((prologue & 0xFF007FFF) == 0xA9007BFD);
        LOGI("ssl_verify_peer_cert candidate: score=%d prologue=0x%08x valid=%d",
             best_peer_score, prologue, (int)valid_prologue);
        if (!valid_prologue) {
            LOGE("ssl_verify_peer_cert prologue check failed — skipping patch to avoid crash");
        } else {
            LOGI("Patching ssl_verify_peer_cert at 0x%lx (offset=0x%lx)",
                 best_peer_candidate, best_peer_candidate - base);
            if (!make_writable((void*)best_peer_candidate, 8)) {
                LOGE("mprotect failed for ssl_verify_peer_cert at 0x%lx", best_peer_candidate);
            } else {
                write_ret_zero((void*)best_peer_candidate);
                make_executable((void*)best_peer_candidate, 8);
                LOGI("ssl_verify_peer_cert patched OK (offset=0x%lx)", best_peer_candidate - base);
            }
        }
    } else {
        LOGI("ssl_verify_peer_cert: score=%d (need >=50) — skipping patch, logging candidate for tuning",
             best_peer_score);
    }

    return best_candidate;
}

// --- connect() GOT hook (redirects port 443 → 127.0.0.1:19443) ---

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
                int r = real_connect(sockfd, (struct sockaddr*)&proxy, sizeof(proxy));
                LOGI("Intercepting connect() port 443 → 127.0.0.1:19443 (ret=%d errno=%d)", r, errno);
                return r;
            }
        } else if (addr->sa_family == AF_INET6) {
            const struct sockaddr_in6* sin6 = (const struct sockaddr_in6*)addr;
            if (ntohs(sin6->sin6_port) == 443) {
                struct sockaddr_in6 proxy = {};
                proxy.sin6_family = AF_INET6;
                proxy.sin6_port = htons(19443);
                proxy.sin6_addr = in6addr_loopback;
                int r = real_connect(sockfd, (struct sockaddr*)&proxy, sizeof(proxy));
                LOGI("Intercepting connect6() port 443 → [::1]:19443 (ret=%d errno=%d)", r, errno);
                return r;
            }
        }
    }
    return real_connect(sockfd, addr, addrlen);
}

// Find an imported symbol's GOT entry using the library's DYNAMIC section.
// Works at runtime since PT_DYNAMIC is always mapped (unlike section headers).
static void** find_got_entry_dynamic(uintptr_t base, const char* sym_name) {
    auto* ehdr = (Elf64_Ehdr*)base;
    auto* phdr = (Elf64_Phdr*)(base + ehdr->e_phoff);

    Elf64_Dyn* dyn = nullptr;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type == PT_DYNAMIC) {
            dyn = (Elf64_Dyn*)(base + phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) { LOGE("No PT_DYNAMIC"); return nullptr; }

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
    if (!jmprel || !symtab || !strtab || pltrelsz == 0) {
        LOGE("DYNAMIC missing JMPREL/SYMTAB/STRTAB");
        return nullptr;
    }

    size_t count = pltrelsz / sizeof(Elf64_Rela);
    for (size_t i = 0; i < count; i++) {
        uint32_t sym_idx = ELF64_R_SYM(jmprel[i].r_info);
        const char* name = strtab + symtab[sym_idx].st_name;
        if (strcmp(name, sym_name) == 0) {
            void** got = (void**)(base + jmprel[i].r_offset);
            LOGI("GOT '%s' @ base+0x%llx (slot=%p cur=%p)",
                 sym_name, (unsigned long long)jmprel[i].r_offset, (void*)got, *got);
            return got;
        }
    }
    LOGE("'%s' not in PLT", sym_name);
    return nullptr;
}

static bool hook_connect(uintptr_t base) {
    real_connect = (int (*)(int, const struct sockaddr*, socklen_t))
                       dlsym(RTLD_DEFAULT, "connect");
    if (!real_connect) { LOGE("dlsym(connect) failed"); return false; }

    void** got = find_got_entry_dynamic(base, "connect");
    if (!got) return false;

    uintptr_t pg = (uintptr_t)got & ~((uintptr_t)getpagesize() - 1);
    if (mprotect((void*)pg, (size_t)getpagesize(), PROT_READ | PROT_WRITE) != 0) {
        LOGE("mprotect GOT failed");
        return false;
    }
    *got = (void*)&my_connect;
    mprotect((void*)pg, (size_t)getpagesize(), PROT_READ); // restore relro
    LOGI("connect() GOT hook installed");
    return true;
}

// --- JNI entry ---

extern "C" JNIEXPORT jlong JNICALL
Java_tpl_wan_xposed_FlutterPatcher_findAndPatch(JNIEnv*, jclass) {
    // Get libflutter.so base from /proc/self/maps
    uintptr_t base = get_module_base("libflutter.so");
    if (!base) {
        // Try the app's private lib path
        base = get_module_base("flutter.so");
    }
    if (!base) {
        LOGE("libflutter.so not found in maps");
        return -1;
    }
    LOGI("libflutter.so base: 0x%lx", base);

    // Try dlsym first (debug builds)
    void* handle = dlopen("libflutter.so", RTLD_NOLOAD | RTLD_NOW);
    void* target = handle ? dlsym(handle, "ssl_crypto_x509_session_verify_cert_chain") : nullptr;

    if (!target) {
        // Release build: scan via EH frame
        // Estimate map size from /proc/self/maps
        char line[512];
        FILE* fp = fopen("/proc/self/maps", "r");
        uintptr_t map_end = base;
        if (fp) {
            while (fgets(line, sizeof(line), fp)) {
                uintptr_t s, e;
                if (sscanf(line, "%lx-%lx", &s, &e) == 2 && s >= base) {
                    if (e > map_end) map_end = e;
                    if (s > base + 0x2000000) break; // stop after 32MB
                }
            }
            fclose(fp);
        }
        target = (void*)find_ssl_verify_via_ehframe(base, map_end - base);
    }

    if (!target) {
        LOGE("SSL verify function not found");
        return -2;
    }

    if (!make_writable(target, 8)) {
        LOGE("mprotect failed");
        return -3;
    }
    write_ret_one(target);
    make_executable(target, 8);

    LOGI("Patched ssl_crypto_x509_session_verify_cert_chain at %p", target);

    // Hook connect() in libflutter.so GOT to redirect port 443 → 127.0.0.1:19443.
    // Best-effort: failure is logged but doesn't fail the overall patch.
    hook_connect(base);

    return (jlong)((uintptr_t)target - base); // return offset for logging
}
