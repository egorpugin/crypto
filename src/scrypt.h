// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2022-2025 Egor Pugin <egor.pugin@gmail.com>

#pragma once

#include "hmac.h"
#include "chacha20.h"

namespace crypto {

inline void scryptBlockMix(u8 *B, u8 *out, int r) {
    constexpr auto block_size = 64;

    u8 X[block_size];
    std::vector<u8> Y(block_size * 2 * r);
    memcpy(X, B + block_size * (2 * r - 1), block_size);
    for (int i = 0; i < 2 * r; ++i) {
        for (int j = 0; j < block_size; ++j) {
            X[j] ^= B[i * block_size + j];
        }
        salsa_block((u32*)X, (u32*)X, 8);
        memcpy(Y.data() + block_size * (i / 2 + (i % 2) * r), X, block_size);
    }
    memcpy(out, Y.data(), Y.size());
}
inline void scryptROMix(bytes_concept B, bytes_concept out, int r, int N) {
    auto sz = B.size();
    std::vector<u8> X(sz);
    memcpy(X.data(), B.data(), sz);
    std::vector<u8> V(sz * N);
    for (int i = 0; i < N; ++i) {
        memcpy(V.data() + sz * i, X.data(), sz);
        scryptBlockMix(X.data(), X.data(), r);
    }
    for (int i = 0; i < N; ++i) {
        auto j = *(u32*)&X[(2 * r - 1) * 64] % N;
        for (int k = 0; k < sz; ++k) {
            X[k] ^= V[j * sz + k];
        }
        scryptBlockMix(X.data(), X.data(), r);
    }
    memcpy(out.data(), X.data(), sz);
}
inline auto scrypt(bytes_concept password, bytes_concept salt, int N, int r, int p, int dklen) {
    auto B = pbkdf2<sha2<256>>(password, salt, 1, p * 128 * r);
    for (int i = 0; i < p; ++i) {
        std::span<u8> part(B.data() + i * 128 * r, 128 * r);
        scryptROMix(part, part, r, N);
    }
    return pbkdf2<sha2<256>>(password, B, 1, dklen);
}

static struct scrypt__ {
    static inline constexpr auto block_size = 64;

    int N, r, p;
    int sz{ block_size * 2 * r };
    std::unique_ptr<u8[]> data{ new u8[sz * (N + 2)] };
    u8 *V{ &data[sz * 2] }, *X{ &data[0] }, *Y{ &data[sz] };

    void BlockMix() {
        alignas(block_size) u8 Z[block_size];
        memcpy(Z, X + block_size * (2 * r - 1), block_size);
        for (int i = 0; i < 2 * r; ++i) {
            for (int j = 0; j < block_size; ++j) {
                Z[j] ^= X[i * block_size + j];
            }
            salsa_block((u32 *)Z, (u32 *)Z, 8);
            memcpy(Y + block_size * (i / 2 + (i % 2) * r), Z, block_size);
        }
        memcpy(X, Y, sz);
    }
    void ROMix(u8 *B) {
        memcpy(X, B, sz);
        for (int i = 0; i < N; ++i) {
            memcpy(V + sz * i, X, sz);
            BlockMix();
        }
        for (int i = 0; i < N; ++i) {
            auto j = *(u32 *)&X[(2 * r - 1) * 64] % N;
            for (int k = 0; k < sz; ++k) {
                X[k] ^= V[j * sz + k];
            }
            BlockMix();
        }
        memcpy(B, X, sz);
    }
    auto operator()(bytes_concept password, bytes_concept salt, int dklen) {
        auto B = pbkdf2<sha2<256>>(password, salt, 1, p * sz);
        for (int i = 0; i < p; ++i) {
            ROMix(B.data() + i * sz);
        }
        return pbkdf2<sha2<256>>(password, B, 1, dklen);
    }
    static auto operator()(bytes_concept password, bytes_concept salt, int N, int r, int p, int dklen) {
        scrypt__ s{N,r,p};
        return s(password, salt, dklen);
    }
} scrypt_;

}
