/* blake2s.go
 *
 * Copyright (C) 2006-2025 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

package wolfSSL

// #include <wolfssl/options.h>
// #include <wolfssl/wolfcrypt/error-crypt.h>
// #include <wolfssl/wolfcrypt/hash.h>
// #include <wolfssl/wolfcrypt/blake2.h>
// #ifndef HAVE_BLAKE2S
// typedef struct Blake2s { word32 digestSz; } Blake2s;
// void wc_Blake2s_HMAC(byte *out, const byte *in, const byte *key, word32 outlen, word32 inlen, word32 keylen) {
//      return;
// }
// int wc_InitBlake2s(Blake2s* b, word32 digestSz) {
//      return NOT_COMPILED_IN;
//  }
// int wc_InitBlake2s_WithKey(Blake2s* b, word32 digestSz, byte *key, word32 keylen) {
//      return NOT_COMPILED_IN;
//  }
// int wc_Blake2sUpdate(Blake2s* b2s, byte* data, word32 sz) {
//      return NOT_COMPILED_IN;
//  }
// int wc_Blake2sFinal(Blake2s* b2s, byte* data, word32 reqSz) {
//      return NOT_COMPILED_IN;
//  }
// #endif
import "C"
import (
    "unsafe"
)

const WC_BLAKE2S_256_DIGEST_SIZE = 32
const WC_BLAKE2S_128_DIGEST_SIZE = 16

const WC_BLAKE2S_256_BLOCK_SIZE = 64

type Blake2s = C.struct_Blake2s

func Wc_InitBlake2s(blake2s *C.struct_Blake2s, digestSz int) int {
    return int(C.wc_InitBlake2s(blake2s, C.word32(digestSz)))
}

func Wc_InitBlake2s_WithKey(blake2s *C.struct_Blake2s, digestSz int, key []byte) int {
    var sanKey *C.uchar
    if len(key) > 0 {
        sanKey = (*C.uchar)(unsafe.Pointer(&key[0]))
    }
    return int(C.wc_InitBlake2s_WithKey(blake2s, C.word32(digestSz),
               sanKey, C.word32(len(key))))
}

func Wc_Blake2sUpdate(blake2s *C.struct_Blake2s, in []byte, sz int) int {
    if sz < 0 || sz > len(in) || !wolfcryptFitsWord32(sz) { return BAD_FUNC_ARG }
    var sanIn *C.uchar
    if len(in) > 0 {
        sanIn = (*C.uchar)(unsafe.Pointer(&in[0]))
    } else {
        sanIn = (*C.uchar)(unsafe.Pointer(nil))
    }

    return int(C.wc_Blake2sUpdate(blake2s, sanIn, C.word32(sz)))
}

func Wc_Blake2sFinal(blake2s *C.struct_Blake2s, out []byte, requestSz int) int {
    if blake2s == nil || requestSz < 0 || len(out) == 0 { return BAD_FUNC_ARG }
    effSz := requestSz
    if effSz == 0 { effSz = int(blake2s.digestSz) }
    if effSz <= 0 || effSz > WC_BLAKE2S_256_DIGEST_SIZE || effSz > len(out) { return BAD_FUNC_ARG }
    return int(C.wc_Blake2sFinal(blake2s, (*C.uchar)(unsafe.Pointer(&out[0])),
               C.word32(effSz)))
}

// Wc_Blake2s_HMAC_ex computes a BLAKE2s-256 HMAC and returns 0 or a wolfCrypt
// error code.
func Wc_Blake2s_HMAC_ex(out []byte, in, key []byte, outlen int) int {
    if outlen != WC_BLAKE2S_256_DIGEST_SIZE || len(out) < outlen {
        return BAD_FUNC_ARG
    }
    out = out[:outlen]
    zeroMemory(out)

    var state Blake2s
    var x_key [WC_BLAKE2S_256_BLOCK_SIZE]byte
    var i_hash [WC_BLAKE2S_256_DIGEST_SIZE]byte

    defer zeroMemory((*[unsafe.Sizeof(Blake2s{})]byte)(unsafe.Pointer(&state))[:])
    defer zeroMemory(i_hash[:])
    defer zeroMemory(x_key[:])

    i := 0
    ret := 0

    inlen := len(in)
    keylen := len(key)

    if keylen > WC_BLAKE2S_256_BLOCK_SIZE {
        ret = Wc_InitBlake2s(&state, WC_BLAKE2S_256_DIGEST_SIZE)
        if ret != 0 { return ret }
        ret = Wc_Blake2sUpdate(&state, key, keylen)
        if ret != 0 { return ret }
        ret = Wc_Blake2sFinal(&state, x_key[:], WC_BLAKE2S_256_DIGEST_SIZE)
        if ret != 0 { return ret }
    } else {
        copy(x_key[:], key)
        for i = keylen; i < WC_BLAKE2S_256_BLOCK_SIZE; i++ {
            x_key[i] = 0
        }
    }

    for i = 0; i < WC_BLAKE2S_256_BLOCK_SIZE; i++ {
        x_key[i] ^= 0x36
    }

    ret = Wc_InitBlake2s(&state, WC_BLAKE2S_256_DIGEST_SIZE)
    if ret != 0 { return ret }
    ret = Wc_Blake2sUpdate(&state, x_key[:], WC_BLAKE2S_256_BLOCK_SIZE)
    if ret != 0 { return ret }
    ret = Wc_Blake2sUpdate(&state, in, inlen)
    if ret != 0 { return ret }
    ret = Wc_Blake2sFinal(&state, i_hash[:], WC_BLAKE2S_256_DIGEST_SIZE)
    if ret != 0 { return ret }

    for i = 0; i < WC_BLAKE2S_256_BLOCK_SIZE; i++ {
        x_key[i] ^= 0x5c ^ 0x36
    }

    ret = Wc_InitBlake2s(&state, WC_BLAKE2S_256_DIGEST_SIZE)
    if ret != 0 { return ret }
    ret = Wc_Blake2sUpdate(&state, x_key[:], WC_BLAKE2S_256_BLOCK_SIZE)
    if ret != 0 { return ret }
    ret = Wc_Blake2sUpdate(&state, i_hash[:], WC_BLAKE2S_256_DIGEST_SIZE)
    if ret != 0 { return ret }
    ret = Wc_Blake2sFinal(&state, i_hash[:], WC_BLAKE2S_256_DIGEST_SIZE)
    if ret != 0 { return ret }

    copy(out[:], i_hash[:])
    return 0
}

// Deprecated: Wc_Blake2s_HMAC cannot report failure; use Wc_Blake2s_HMAC_ex.
func Wc_Blake2s_HMAC(out []byte, in, key []byte, outlen int) {
    Wc_Blake2s_HMAC_ex(out, in, key, outlen)
}
