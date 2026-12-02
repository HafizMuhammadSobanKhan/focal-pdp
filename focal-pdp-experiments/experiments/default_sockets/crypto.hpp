// SPDX-License-Identifier: BSD-3-Clause
// PQC + symmetric crypto wrappers for the DPDK C++ experiment.
//
// Uses liboqs for Kyber768 (KEM) and Dilithium3 (signatures),
// and OpenSSL 3.x for SHAKE-256 and AES-256-GCM.
//
// All byte-level constructions are wire-compatible with the Python
// implementation (the other stacks in this artifact).

#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <stdexcept>
#include <memory>
#include <cctype>

#include <oqs/oqs.h>

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/rand.h>

namespace crypto {

// ═══════════════════════════════════════════════════════════════════════════
//  Byte-buffer type
// ═══════════════════════════════════════════════════════════════════════════

using Bytes = std::vector<uint8_t>;

inline Bytes to_bytes(const std::string& s) {
    return {s.begin(), s.end()};
}
inline Bytes to_bytes(const char* s) {
    return {s, s + std::strlen(s)};
}
inline Bytes to_bytes(const uint8_t* p, size_t n) {
    return {p, p + n};
}
inline std::string to_hex(const Bytes& b) {
    static const char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (uint8_t c : b) { out += hex[c >> 4]; out += hex[c & 0x0F]; }
    return out;
}
inline Bytes from_hex(const std::string& h) {
    Bytes out;
    out.reserve(h.size() / 2);
    for (size_t i = 0; i + 1 < h.size(); i += 2) {
        uint8_t hi = (h[i]   >= 'a') ? h[i]   - 'a' + 10 :
                     (h[i]   >= 'A') ? h[i]   - 'A' + 10 : h[i]   - '0';
        uint8_t lo = (h[i+1] >= 'a') ? h[i+1] - 'a' + 10 :
                     (h[i+1] >= 'A') ? h[i+1] - 'A' + 10 : h[i+1] - '0';
        out.push_back((hi << 4) | lo);
    }
    return out;
}
inline Bytes concat(std::initializer_list<Bytes> parts) {
    size_t sz = 0;
    for (auto& p : parts) sz += p.size();
    Bytes out;
    out.reserve(sz);
    for (auto& p : parts) out.insert(out.end(), p.begin(), p.end());
    return out;
}

// ═══════════════════════════════════════════════════════════════════════════
//  SHAKE-256 (OpenSSL 3.x EVP)
// ═══════════════════════════════════════════════════════════════════════════

inline Bytes shake256(const Bytes& input, size_t output_len) {
    Bytes out(output_len);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_MD_CTX_new");
    if (EVP_DigestInit_ex(ctx, EVP_shake256(), nullptr) != 1)
        throw std::runtime_error("SHAKE256 init");
    if (EVP_DigestUpdate(ctx, input.data(), input.size()) != 1)
        throw std::runtime_error("SHAKE256 update");
    if (EVP_DigestFinalXOF(ctx, out.data(), output_len) != 1)
        throw std::runtime_error("SHAKE256 finalize");
    EVP_MD_CTX_free(ctx);
    return out;
}

inline Bytes shake256(const uint8_t* data, size_t len, size_t output_len) {
    Bytes out(output_len);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_MD_CTX_new");
    if (EVP_DigestInit_ex(ctx, EVP_shake256(), nullptr) != 1)
        throw std::runtime_error("SHAKE256 init");
    if (EVP_DigestUpdate(ctx, data, len) != 1)
        throw std::runtime_error("SHAKE256 update");
    if (EVP_DigestFinalXOF(ctx, out.data(), output_len) != 1)
        throw std::runtime_error("SHAKE256 finalize");
    EVP_MD_CTX_free(ctx);
    return out;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Key Derivation (identical across all stacks)
// ═══════════════════════════════════════════════════════════════════════════

// HKDF-expand: SHAKE256( "HKDF-v1||" + info + "||" + secret, output_len )
inline Bytes hkdf_expand_shake256(const Bytes& secret,
                                   const Bytes& info,
                                   size_t output_len) {
    // Build: "HKDF-v1||" + info + "||" + secret
    Bytes input;
    input.reserve(9 + info.size() + 2 + secret.size());
    const char* prefix = "HKDF-v1||";
    input.insert(input.end(), prefix, prefix + 9);
    input.insert(input.end(), info.begin(), info.end());
    const char* sep = "||";
    input.insert(input.end(), sep, sep + 2);
    input.insert(input.end(), secret.begin(), secret.end());
    return shake256(input, output_len);
}

struct SessionKeys {
    Bytes client_write_key;   // 32 bytes  AES-256
    Bytes server_write_key;   // 32 bytes
    Bytes client_base_iv;     // 12 bytes  GCM nonce
    Bytes server_base_iv;     // 12 bytes
};

inline SessionKeys derive_session_keys(const Bytes& ss1,
                                        const Bytes& ss2,
                                        const Bytes& transcript) {
    // 1. Transcript hash: SHAKE256("handshake||" + transcript, 64)
    Bytes th_input;
    const char* th_prefix = "handshake||";
    th_input.reserve(11 + transcript.size());
    th_input.insert(th_input.end(), th_prefix, th_prefix + 11);
    th_input.insert(th_input.end(), transcript.begin(), transcript.end());
    Bytes thash = shake256(th_input, 64);

    // 2. Extract: SHAKE256("EXTRACT||" + ss1 + ss2 + thash, 64)
    Bytes ext_input;
    const char* ext_prefix = "EXTRACT||";
    ext_input.reserve(9 + ss1.size() + ss2.size() + thash.size());
    ext_input.insert(ext_input.end(), ext_prefix, ext_prefix + 9);
    ext_input.insert(ext_input.end(), ss1.begin(), ss1.end());
    ext_input.insert(ext_input.end(), ss2.begin(), ss2.end());
    ext_input.insert(ext_input.end(), thash.begin(), thash.end());
    Bytes prk = shake256(ext_input, 64);

    // 3. Expand
    SessionKeys keys;
    keys.client_write_key = hkdf_expand_shake256(prk, to_bytes("client write key"), 32);
    keys.server_write_key = hkdf_expand_shake256(prk, to_bytes("server write key"), 32);
    keys.client_base_iv   = hkdf_expand_shake256(prk, to_bytes("client base iv"),   12);
    keys.server_base_iv   = hkdf_expand_shake256(prk, to_bytes("server base iv"),   12);
    return keys;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Nonce construction (TLS 1.3 style)
// ═══════════════════════════════════════════════════════════════════════════

inline Bytes make_nonce(const Bytes& base_iv, uint64_t seq) {
    Bytes nonce(12, 0);
    // padded_seq = 4 zero bytes + big-endian uint64
    uint8_t padded[12] = {};
    for (int i = 0; i < 8; i++)
        padded[4 + i] = (uint8_t)(seq >> (56 - 8 * i));
    for (int i = 0; i < 12; i++)
        nonce[i] = base_iv[i] ^ padded[i];
    return nonce;
}

// Zero-allocation variant: writes 12-byte nonce into caller-provided buffer
inline void make_nonce_inplace(uint8_t* out, const Bytes& base_iv, uint64_t seq) {
    uint8_t padded[12] = {};
    for (int i = 0; i < 8; i++)
        padded[4 + i] = (uint8_t)(seq >> (56 - 8 * i));
    for (int i = 0; i < 12; i++)
        out[i] = base_iv[i] ^ padded[i];
}

// ═══════════════════════════════════════════════════════════════════════════
//  AES-256-GCM (OpenSSL EVP)
// ═══════════════════════════════════════════════════════════════════════════

inline Bytes build_aad(uint64_t seq, int direction) {
    // "v1||KYBER+DILITHIUM||{dir}||" + big_endian_u64(seq)
    std::string prefix = std::string("v1||KYBER+DILITHIUM||") +
                         std::to_string(direction) + "||";
    Bytes aad(prefix.begin(), prefix.end());
    for (int i = 7; i >= 0; i--)
        aad.push_back((uint8_t)(seq >> (i * 8)));
    return aad;
}

// Zero-allocation variant: writes AAD into caller-provided buffer, returns length
inline size_t build_aad_inplace(uint8_t* out, size_t /*cap*/, uint64_t seq, int direction) {
    static const char p0[] = "v1||KYBER+DILITHIUM||0||";
    static const char p1[] = "v1||KYBER+DILITHIUM||1||";
    const char* prefix = (direction == 0) ? p0 : p1;
    constexpr size_t plen = 24;
    std::memcpy(out, prefix, plen);
    for (int i = 7; i >= 0; i--)
        out[plen + 7 - i] = (uint8_t)(seq >> (i * 8));
    return plen + 8;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Thread-local cached EVP_CIPHER_CTX (avoids malloc/free per encrypt/decrypt)
// ═══════════════════════════════════════════════════════════════════════════

inline EVP_CIPHER_CTX* get_tls_cipher_ctx() {
    struct CtxDeleter { void operator()(EVP_CIPHER_CTX* c) { EVP_CIPHER_CTX_free(c); } };
    thread_local std::unique_ptr<EVP_CIPHER_CTX, CtxDeleter> ctx(EVP_CIPHER_CTX_new());
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    return ctx.get();
}

inline Bytes aes_gcm_encrypt(const Bytes& key, const Bytes& nonce,
                              const Bytes& plaintext, const Bytes& aad) {
    EVP_CIPHER_CTX* ctx = get_tls_cipher_ctx();
    EVP_CIPHER_CTX_reset(ctx);

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
        throw std::runtime_error("GCM encrypt init");
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1)
        throw std::runtime_error("GCM set IV len");
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) != 1)
        throw std::runtime_error("GCM encrypt init key/iv");

    int len = 0;
    if (!aad.empty()) {
        if (EVP_EncryptUpdate(ctx, nullptr, &len, aad.data(), (int)aad.size()) != 1)
            throw std::runtime_error("GCM AAD");
    }

    Bytes out(plaintext.size() + 16);  // ciphertext + 16-byte tag
    if (EVP_EncryptUpdate(ctx, out.data(), &len, plaintext.data(), (int)plaintext.size()) != 1)
        throw std::runtime_error("GCM encrypt update");
    int ct_len = len;

    if (EVP_EncryptFinal_ex(ctx, out.data() + ct_len, &len) != 1)
        throw std::runtime_error("GCM encrypt final");
    ct_len += len;

    // Append 16-byte tag
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out.data() + ct_len) != 1)
        throw std::runtime_error("GCM get tag");

    out.resize(ct_len + 16);
    return out;
}

// Zero-allocation variant: encrypts into caller-provided buffer, returns ciphertext length
inline int aes_gcm_encrypt_inplace(
    uint8_t* out, size_t out_cap,
    const uint8_t* key, const uint8_t* nonce,
    const uint8_t* plaintext, size_t plaintext_len,
    const uint8_t* aad, size_t aad_len)
{
    if (out_cap < plaintext_len + 16)
        throw std::runtime_error("aes_gcm_encrypt_inplace: output buffer too small");
    EVP_CIPHER_CTX* ctx = get_tls_cipher_ctx();
    EVP_CIPHER_CTX_reset(ctx);
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
        throw std::runtime_error("GCM encrypt init");
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1)
        throw std::runtime_error("GCM set IV len");
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, nonce) != 1)
        throw std::runtime_error("GCM encrypt init key/iv");
    int len = 0;
    if (aad_len > 0) {
        if (EVP_EncryptUpdate(ctx, nullptr, &len, aad, (int)aad_len) != 1)
            throw std::runtime_error("GCM AAD");
    }
    if (EVP_EncryptUpdate(ctx, out, &len, plaintext, (int)plaintext_len) != 1)
        throw std::runtime_error("GCM encrypt update");
    int ct_len = len;
    if (EVP_EncryptFinal_ex(ctx, out + ct_len, &len) != 1)
        throw std::runtime_error("GCM encrypt final");
    ct_len += len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out + ct_len) != 1)
        throw std::runtime_error("GCM get tag");
    return ct_len + 16;
}

inline Bytes aes_gcm_decrypt(const Bytes& key, const Bytes& nonce,
                              const Bytes& ct_with_tag, const Bytes& aad) {
    if (ct_with_tag.size() < 16)
        throw std::runtime_error("Ciphertext too short");

    size_t ct_len = ct_with_tag.size() - 16;
    const uint8_t* ct  = ct_with_tag.data();
    const uint8_t* tag = ct_with_tag.data() + ct_len;

    EVP_CIPHER_CTX* ctx = get_tls_cipher_ctx();
    EVP_CIPHER_CTX_reset(ctx);

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
        throw std::runtime_error("GCM decrypt init");
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1)
        throw std::runtime_error("GCM set IV len");
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) != 1)
        throw std::runtime_error("GCM decrypt init key/iv");

    int len = 0;
    if (!aad.empty()) {
        if (EVP_DecryptUpdate(ctx, nullptr, &len, aad.data(), (int)aad.size()) != 1)
            throw std::runtime_error("GCM AAD");
    }

    Bytes out(ct_len);
    if (EVP_DecryptUpdate(ctx, out.data(), &len, ct, (int)ct_len) != 1)
        throw std::runtime_error("GCM decrypt update");
    int pt_len = len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<uint8_t*>(tag)) != 1)
        throw std::runtime_error("GCM set tag");
    if (EVP_DecryptFinal_ex(ctx, out.data() + pt_len, &len) != 1)
        throw std::runtime_error("GCM auth failed");
    pt_len += len;

    out.resize(pt_len);
    return out;
}

// Zero-allocation variant: decrypts into caller-provided buffer, returns plaintext length
inline int aes_gcm_decrypt_inplace(
    uint8_t* out, size_t out_cap,
    const uint8_t* key, const uint8_t* nonce,
    const uint8_t* ct_with_tag, size_t ct_with_tag_len,
    const uint8_t* aad, size_t aad_len)
{
    if (ct_with_tag_len < 16)
        throw std::runtime_error("Ciphertext too short");
    size_t ct_len = ct_with_tag_len - 16;
    if (out_cap < ct_len)
        throw std::runtime_error("aes_gcm_decrypt_inplace: output buffer too small");
    const uint8_t* ct  = ct_with_tag;
    const uint8_t* tag = ct_with_tag + ct_len;
    EVP_CIPHER_CTX* ctx = get_tls_cipher_ctx();
    EVP_CIPHER_CTX_reset(ctx);
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
        throw std::runtime_error("GCM decrypt init");
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1)
        throw std::runtime_error("GCM set IV len");
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, nonce) != 1)
        throw std::runtime_error("GCM decrypt init key/iv");
    int len = 0;
    if (aad_len > 0) {
        if (EVP_DecryptUpdate(ctx, nullptr, &len, aad, (int)aad_len) != 1)
            throw std::runtime_error("GCM AAD");
    }
    if (EVP_DecryptUpdate(ctx, out, &len, ct, (int)ct_len) != 1)
        throw std::runtime_error("GCM decrypt update");
    int pt_len = len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<uint8_t*>(tag)) != 1)
        throw std::runtime_error("GCM set tag");
    if (EVP_DecryptFinal_ex(ctx, out + pt_len, &len) != 1)
        throw std::runtime_error("GCM auth failed");
    return pt_len + len;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Random bytes (OpenSSL CSPRNG)
// ═══════════════════════════════════════════════════════════════════════════

inline Bytes random_bytes(size_t n) {
    Bytes out(n);
    if (RAND_bytes(out.data(), (int)n) != 1)
        throw std::runtime_error("RAND_bytes");
    return out;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Kyber768 KEM (liboqs)
// ═══════════════════════════════════════════════════════════════════════════

class KyberKEM {
public:
    explicit KyberKEM(const std::string& preferred_alg = "") {
        const std::string requested = preferred_alg.empty() ? "Kyber768" : preferred_alg;
        for (const auto& candidate : kem_candidates(requested)) {
            kem_ = OQS_KEM_new(candidate.c_str());
            if (kem_) {
                algorithm_name_ = candidate;
                break;
            }
        }
        if (!kem_) {
            throw std::runtime_error("liboqs: requested KEM not available: " + requested);
        }
    }
    ~KyberKEM() { if (kem_) OQS_KEM_free(kem_); }

    // Non-copyable, movable
    KyberKEM(const KyberKEM&) = delete;
    KyberKEM& operator=(const KyberKEM&) = delete;

    struct Keypair { Bytes pk; Bytes sk; };

    Keypair gen_keypair() {
        Keypair kp;
        kp.pk.resize(kem_->length_public_key);
        kp.sk.resize(kem_->length_secret_key);
        if (OQS_KEM_keypair(kem_, kp.pk.data(), kp.sk.data()) != OQS_SUCCESS)
            throw std::runtime_error("KEM keypair gen failed");
        return kp;
    }

    struct EncapResult { Bytes ct; Bytes ss; };

    EncapResult encapsulate(const Bytes& peer_pk) {
        EncapResult r;
        r.ct.resize(kem_->length_ciphertext);
        r.ss.resize(kem_->length_shared_secret);
        if (OQS_KEM_encaps(kem_, r.ct.data(), r.ss.data(), peer_pk.data()) != OQS_SUCCESS)
            throw std::runtime_error("KEM encaps failed");
        return r;
    }

    Bytes decapsulate(const Bytes& ct, const Bytes& sk) {
        Bytes ss(kem_->length_shared_secret);
        if (OQS_KEM_decaps(kem_, ss.data(), ct.data(), sk.data()) != OQS_SUCCESS)
            throw std::runtime_error("KEM decaps failed");
        return ss;
    }

    size_t pk_len()   const { return kem_->length_public_key; }
    size_t sk_len()   const { return kem_->length_secret_key; }
    size_t ct_len()   const { return kem_->length_ciphertext; }
    size_t ss_len()   const { return kem_->length_shared_secret; }
    const std::string& algorithm_name() const { return algorithm_name_; }

private:
    static std::string normalize_token(const std::string& value) {
        std::string out;
        out.reserve(value.size());
        for (unsigned char c : value) {
            if (std::isalnum(c)) out.push_back(static_cast<char>(std::tolower(c)));
        }
        return out;
    }

    static std::vector<std::string> kem_candidates(const std::string& alg) {
        const std::string t = normalize_token(alg);
        if (t == "kyber512" || t == "mlkem512") return {"Kyber512", "ML-KEM-512"};
        if (t == "kyber768" || t == "mlkem768") return {"Kyber768", "ML-KEM-768"};
        if (t == "kyber1024" || t == "mlkem1024") return {"Kyber1024", "ML-KEM-1024"};
        return {alg};
    }

    OQS_KEM* kem_ = nullptr;
    std::string algorithm_name_;
};

// ═══════════════════════════════════════════════════════════════════════════
//  Dilithium3 Signatures (liboqs)
// ═══════════════════════════════════════════════════════════════════════════

class DilithiumSig {
public:
    explicit DilithiumSig(const std::string& preferred_alg = "") {
        const std::string requested = preferred_alg.empty() ? "Dilithium3" : preferred_alg;
        for (const auto& candidate : sig_candidates(requested)) {
            sig_ = OQS_SIG_new(candidate.c_str());
            if (sig_) {
                algorithm_name_ = candidate;
                break;
            }
        }
        if (!sig_) {
            throw std::runtime_error("liboqs: requested signature algorithm not available: " + requested);
        }
    }
    ~DilithiumSig() { if (sig_) OQS_SIG_free(sig_); }

    DilithiumSig(const DilithiumSig&) = delete;
    DilithiumSig& operator=(const DilithiumSig&) = delete;

    struct Keypair { Bytes pk; Bytes sk; };

    Keypair gen_keypair() {
        Keypair kp;
        kp.pk.resize(sig_->length_public_key);
        kp.sk.resize(sig_->length_secret_key);
        if (OQS_SIG_keypair(sig_, kp.pk.data(), kp.sk.data()) != OQS_SUCCESS)
            throw std::runtime_error("SIG keypair gen failed");
        return kp;
    }

    Bytes sign(const Bytes& sk, const Bytes& message) {
        Bytes sig(sig_->length_signature);
        size_t sig_len = 0;
        if (OQS_SIG_sign(sig_, sig.data(), &sig_len,
                          message.data(), message.size(),
                          sk.data()) != OQS_SUCCESS)
            throw std::runtime_error("SIG sign failed");
        sig.resize(sig_len);
        return sig;
    }

    bool verify(const Bytes& pk, const Bytes& message, const Bytes& signature) {
        return OQS_SIG_verify(sig_, message.data(), message.size(),
                               signature.data(), signature.size(),
                               pk.data()) == OQS_SUCCESS;
    }

    const std::string& algorithm_name() const { return algorithm_name_; }
    size_t pk_len() const { return sig_->length_public_key; }
    size_t sig_len_max() const { return sig_->length_signature; }

private:
    static std::string normalize_token(const std::string& value) {
        std::string out;
        out.reserve(value.size());
        for (unsigned char c : value) {
            if (std::isalnum(c)) out.push_back(static_cast<char>(std::tolower(c)));
        }
        return out;
    }

    static std::vector<std::string> sig_candidates(const std::string& alg) {
        const std::string t = normalize_token(alg);
        if (t == "dilithium2" || t == "mldsa44") return {"Dilithium2", "ML-DSA-44"};
        if (t == "dilithium3" || t == "mldsa65") return {"Dilithium3", "ML-DSA-65"};
        if (t == "dilithium5" || t == "mldsa87") return {"Dilithium5", "ML-DSA-87"};
        return {alg};
    }

    OQS_SIG* sig_ = nullptr;
    std::string algorithm_name_;
};

}  // namespace crypto
