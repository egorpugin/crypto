// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2022-2025 Egor Pugin <egor.pugin@gmail.com>

#pragma once

#include "helpers.h"

#ifdef _WIN32
#include <Windows.h>
#include <wincrypt.h>
#elif __APPLE__
#include <sys/random.h>
#else
#include <unistd.h>
#endif

namespace crypto {

auto get_random_secure_bytes(auto *p, size_t len) {
#ifdef _WIN32
    if (!BCRYPT_SUCCESS(BCryptGenRandom(0, (u8*)p, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        throw std::runtime_error{"cannot get random bytes"};
    }
#else
    while (len > 0) {
        auto l = std::min(len, 256uz);
        if (getentropy(p, l) == -1) {
            throw std::runtime_error{"cannot get entropy"};
        }
        len -= l;
        p += l;
    }
#endif
}
inline auto get_random_secure_bytes(unsigned n) {
    std::vector<u8> v;
    v.resize(n);
    get_random_secure_bytes(v.data(), n);
    return v;
}
template <auto N>
void get_random_secure_bytes(u8 (&v)[N]) {
    get_random_secure_bytes(v, N);
}
void get_random_secure_bytes(auto &v) {
    get_random_secure_bytes(v.data(), v.size());
}

} // namespace crypto
