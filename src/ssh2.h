// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2022-2025 Egor Pugin <egor.pugin@gmail.com>

#pragma once

#include "dns.h"
#include "ec25519.h"
#include "ed25519.h"
#include "chacha20_poly1305.h"
#include "mlkem.h"
#include "io.h"

namespace crypto {

struct ssh2 {
    enum class message_id : u8 {
         SSH_MSG_DISCONNECT                    =   1,
         SSH_MSG_IGNORE                        =   2,
         SSH_MSG_UNIMPLEMENTED                 =   3,
         SSH_MSG_DEBUG                         =   4,
         SSH_MSG_SERVICE_REQUEST               =   5,
         SSH_MSG_SERVICE_ACCEPT                =   6,

         SSH_MSG_KEXINIT                       =  20,
         SSH_MSG_NEWKEYS                       =  21,

         SSH_MSG_KEX_ECDH_INIT                 =  30,
         SSH_MSG_KEX_ECDH_REPLY                =  31,

         SSH_MSG_KEX_HYBRID_INIT               =  30,
         SSH_MSG_KEX_HYBRID_REPLY              =  31,

         SSH_MSG_USERAUTH_REQUEST              =  50,
         SSH_MSG_USERAUTH_FAILURE              =  51,
         SSH_MSG_USERAUTH_SUCCESS              =  52,
         SSH_MSG_USERAUTH_BANNER               =  53,

         SSH_MSG_USERAUTH_PK_OK                =  60,

         SSH_MSG_GLOBAL_REQUEST                =  80,
         SSH_MSG_REQUEST_SUCCESS               =  81,
         SSH_MSG_REQUEST_FAILURE               =  82,

         SSH_MSG_CHANNEL_OPEN                  =  90,
         SSH_MSG_CHANNEL_OPEN_CONFIRMATION     =  91,
         SSH_MSG_CHANNEL_OPEN_FAILURE          =  92,
         SSH_MSG_CHANNEL_WINDOW_ADJUST         =  93,
         SSH_MSG_CHANNEL_DATA                  =  94,
         SSH_MSG_CHANNEL_EXTENDED_DATA         =  95,
         SSH_MSG_CHANNEL_EOF                   =  96,
         SSH_MSG_CHANNEL_CLOSE                 =  97,
         SSH_MSG_CHANNEL_REQUEST               =  98,
         SSH_MSG_CHANNEL_SUCCESS               =  99,
         SSH_MSG_CHANNEL_FAILURE               = 100,
    };

    using length_type = bigendian_unsigned<4>;
    using cookie_type = u8[16];
    using channel_type = uint32_t;

    struct packet {
        length_type length;
        u8 padding_length;
        //u8 data[0];

        auto payload_full() {
            return bytes_concept{&padding_length + 1,(uint32_t)length - padding_length - sizeof(padding_length)};
        }
        auto payload() {
            struct pl {
                message_id packet_type;
            };
            return (pl*)payload_full().data();
        }
    };
    struct string_list {
        length_type length;
        std::string value;

        void operator+=(auto &&s) {
            if (!value.empty()) {
                value += ","s;
            }
            if constexpr (requires {s.data();}) {
                value.append_range(s);
            } else {
                value += s;
            }
        }
        auto size() const {return value.size();}
        bool contains(auto &&v) const {return value.contains(v);}
        operator const std::string &() const {return value;}
    };
    struct string : std::string {
        using base = std::string;

        using base::base;
        using base::operator=;

        length_type length;

        void add_data_with_length(auto &&d) {
            length_type length = d.size();
            base::append((char*)&length, sizeof(length));
            base::append_range(d);
        }
    };
    template <typename T>
    struct pair {
        T client_to_server;
        T server_to_client;
    };
    struct string_list_pair : pair<string_list> {
        void operator+=(auto &&s) {
            client_to_server += s;
            server_to_client += s;
        }
    };
    struct send_buffers_raw {
        std::vector<bytes_concept> buffers;

        void emplace_back(auto *p, size_t sz) {
            buffers.emplace_back((const u8*)p, sz);
        }
        void emplace_back(bytes_concept b) {
            emplace_back(b.data(), b.size());
        }
        void emplace_back(string &s) {
            s.length = s.size();
            emplace_back(s.length);
            emplace_back((std::string&)s);
        }
        void emplace_back(string_list &sl) {
            sl.length = sl.size();
            emplace_back(sl.length);
            emplace_back(sl.value);
        }
        void emplace_back(string_list_pair &p) {
            emplace_back(p.client_to_server);
            emplace_back(p.server_to_client);
        }
        void emplace_back(std::integral auto &v) {
            buffers.emplace_back((const u8*)&v, sizeof(v));
        }
        void emplace_back(const length_type &v) {
            buffers.emplace_back((const u8*)&v, sizeof(v));
        }
        //void emplace_back(const std::string &) = delete;
        auto size() const {
            size_t sz{};
            for (auto &&b : buffers) {
                sz += b.size();
            }
            return sz;
        }
        auto data() const {
            std::string data(size(), 0);
            auto ptr = data.data();
            for (auto &&b : buffers) {
                memcpy(ptr, b.data(), b.size());
                ptr += b.size();
            }
            return data;
        }
        void payload_hash(auto &&h) {
            auto e = buffers.size() - 1;
            length_type sz{};
            for (int i = 1; i < e; ++i) {
                sz += buffers[i].size();
            }
            h.update((u8 *)&sz, sizeof(sz));
            for (int i = 1; i < e; ++i) {
                h.update((u8*)buffers[i].data(), buffers[i].size());
            }
        }
    };
    struct send_buffers : send_buffers_raw {
        packet p;
        message_id packet_type;
        u8 padding[256];

        template <typename T>
        send_buffers(T &m) requires (requires {T::message_id;}) {
            init(m.message_id);
            template for (auto &&v : m) {
                emplace_back(v);
            }
        }
        send_buffers(message_id m) {
            init(m);
        }
        void init(message_id m) {
            packet_type = m;
            buffers.emplace_back((u8 *)&p, sizeof(p));
            buffers.emplace_back(&packet_type, sizeof(packet_type));
        }
        awaitable<void> send(auto &&s) {
            p.padding_length = pad_length(size());
            memset(padding, 0, p.padding_length); // do not leak random bytes without encryption
            emplace_back(padding, p.padding_length);
            p.length = size() - sizeof(p.length);
            co_await s.async_send(buffers);
        }
        // chacha
        awaitable<void> send_chacha20_poly1305(auto &&s, auto &&length_cipher, auto &&cipher) {
            constexpr auto tag_size_bytes = 16;
            constexpr auto chacha20_alignment = 8;

            // chacha aligns on block without length field
            p.padding_length = pad_length_chacha20(size() - sizeof(p.length));
            get_random_secure_bytes(padding, p.padding_length);
            emplace_back(padding, p.padding_length);

            auto sz = size();
            p.length = sz - sizeof(p.length);

            auto data = this->data();
            data.resize(sz + tag_size_bytes);
            length_cipher.cipher((u8*)data.data(), (u8*)data.data(), sizeof(p.length));
            array<32> otk;
            memcpy(otk.data(), cipher.block, 32);
            cipher.cipher((u8*)data.data() + sizeof(p.length), (u8*)data.data() + sizeof(p.length), p.length);
            poly1305_auth((u8*)data.data() + data.size() - tag_size_bytes, (u8*)data.data(), data.size() - tag_size_bytes, otk.data());

            co_await s.async_send(data);
        }

        static size_t pad_length(auto insz, int block_size_bytes = 8) {
            constexpr auto min_padding = 4;
            constexpr auto max_padding = 255;
            constexpr auto min_packet_size = 16;
            constexpr auto alignment = 8;
            block_size_bytes = std::clamp(block_size_bytes, alignment, max_padding);
            auto sz_minus_padding = insz;
            auto sz = sz_minus_padding + min_padding;
            if (sz % block_size_bytes != 0) {
                sz += block_size_bytes - sz % block_size_bytes;
            }
            return sz - sz_minus_padding;
        }
        static size_t pad_length_chacha20(auto insz) {
            constexpr auto min_padding = 4;
            constexpr auto max_padding = 255;
            constexpr auto min_packet_size = 12;
            constexpr auto chacha20_alignment = 8;
            auto block_size_bytes = chacha20_alignment;
            auto sz_minus_padding = insz;
            auto sz = sz_minus_padding + min_padding;
            if (sz % block_size_bytes != 0) {
                sz += block_size_bytes - sz % block_size_bytes;
            }
            return sz - sz_minus_padding;
        }
    };
    struct stream {
        u8 *p;

        stream(auto &&s) {
            p = (u8*)s.data();
        }
        template <typename T> operator T&() {
            auto t = (T*)p;
            p += sizeof(T);
            return *t;
        }
        operator std::string_view() {
            length_type &l = *this;
            auto b = p;
            p += (uint32_t)l;
            return std::string_view{(const char *)b,(const char *)p};
        }
        template <auto N>
        void read(u8 (&v)[N]) {
            memcpy(v, p, N);
            p += N;
        }
        void read(std::string &v) {
            v += (std::string_view)*this;
        }
        void read(string_list &v) {
            v += (std::string_view)*this;
        }
        void read(string_list_pair &v) {
            read_message(v);
        }
        void read(std::integral auto &v) {
            v = *this;
        }
        void read(length_type &v) {
            length_type &l = *this;
            v = l;
        }
        void read_message(auto &m) {
            template for (auto &&v : m) {
                read(v);
            }
        }
    };

    //
    struct chacha20_poly1305 {
        static inline constexpr auto name = "chacha20-poly1305@openssh.com"sv;

        auto make_ciphers(auto &h_base, auto &&key, auto &&seq) {
            auto hh = h_base;
            hh.update(key);
            auto next_key = hh.digest();
            std::string k;
            k.append_range(key);
            k.append_range(next_key);

            u32 n[3]{};
            *(u64 *)&n[1] = std::byteswap(seq);
            chacha20 length_cipher{ (u8*)k.data() + sizeof(chacha20::key), (u8*)&n };
            chacha20 payload_cipher{ (u8*)k.data(), (u8 *)&n };
            payload_cipher.set_counter(1);
            return std::tuple{length_cipher, payload_cipher};
        }
    };

    //
    template <typename HashType> struct kex_common {
        using hash_type = HashType;

        hash_type h;
        hash_type h_base;

        pair<typename hash_type::digest_type> initial_iv;
        pair<typename hash_type::digest_type> encryption_key;
        pair<typename hash_type::digest_type> integrity_key;
    };
    struct curve25519_sha256 : kex_common<sha256> {
        using curve_type = curve25519;

        curve_type ec;

        curve25519_sha256() {
            ec.private_key();
        }
        auto public_key() {
            return ec.public_key();
        }
        auto shared_secret(auto &peer_public_key) {
            auto ss = ec.shared_secret(peer_public_key);
            auto K = bytes_to_bigint(ss).to_ssh_mpint_string_no_size();
            auto K_mpint = bytes_to_bigint(ss).to_ssh_mpint_string();
            return std::tuple{K, K_mpint};
        }
        static constexpr std::string_view name() {return "curve25519-sha256"sv;}
    };
    template <typename MlKemType, typename CurveType, typename HashType> struct mlkem_curve_sha : kex_common<HashType> {
        using mlkem_type = MlKemType;
        using curve_type = CurveType;

        mlkem_type ec1;
        curve_type ec2;

        mlkem_curve_sha() {
            ec1.private_key();
            ec2.private_key();
        }
        auto public_key() {
            auto pubk1 = ec1.public_key();
            auto pubk2 = ec2.public_key();
            std::string s;
            s.append_range(pubk1);
            s.append_range((bytes_concept)pubk2);
            return s;
        }
        auto shared_secret(auto &peer_public_key) {
            auto s1 = ec1.shared_secret(peer_public_key.substr(0, mlkem_type::kem_cipher_text_len));
            auto s2 = ec2.shared_secret(peer_public_key.substr(mlkem_type::kem_cipher_text_len));
            auto K = hash_type::digest(s1, s2);
            std::string K_mpint(sizeof(length_type), 0);
            *(length_type*)K_mpint.data() = K.size();
            K_mpint.append_range(K);
            return std::tuple{K, K_mpint};
        }

        static auto mlkem_name() {
            if constexpr (std::same_as<MlKemType, mlkem768>) return "mlkem768"sv;
            if constexpr (std::same_as<MlKemType, mlkem1024>) return "mlkem1024"sv;
            throw;
        }
        static auto curve_name() {
            if constexpr (std::same_as<CurveType, curve25519>) return "x25519"sv;
            if constexpr (std::same_as<CurveType, ec::secp256r1>) return "nistp256"sv;
            if constexpr (std::same_as<CurveType, ec::secp384r1>) return "nistp384"sv;
            throw;
        }
        static auto sha_name() {
            if constexpr (std::same_as<HashType, sha2<256>>) return "sha256"sv;
            if constexpr (std::same_as<HashType, sha2<384>>) return "sha384"sv;
            //if constexpr (std::same_as<HashType, sha2<512>>) return "sha512"sv;
            throw;
        }
        static auto name() {
            return std::format("{}{}-{}", mlkem_name(), curve_name(), sha_name());
        }
    };
    using mlkem768_25519_sha256 = mlkem_curve_sha<mlkem768, curve25519, sha256>;
    using mlkem768_nistp256_sha256 = mlkem_curve_sha<mlkem768, ec::secp256r1, sha256>;
    using mlkem1024_nistp384_sha384 = mlkem_curve_sha<mlkem1024, ec::secp384r1, sha384>;

    //
    struct ssh_ed25519 {
        static inline constexpr auto name = "ssh-ed25519"sv;
        using alg_type = ed25519;

        void verify(auto &&host_pubk, auto &&session_id, auto &&host_sig) {
            if (!alg_type::verify(host_pubk, session_id, host_sig)) {
                throw std::runtime_error{ "bad server signature" };
            }
        }
    };
    //server_host_key_algorithms += "rsa-sha2-512"sv;
    //server_host_key_algorithms += "rsa-sha2-256"sv;
    //server_host_key_algorithms += "ecdsa-sha2-nistp256"sv;
    // ssh-mldsa44-ed25519
    // https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/

    //
    using encryption_algorithm_type = variant<chacha20_poly1305>;
    // more common first
    using key_exchange_algorithm_types = types<mlkem768_25519_sha256, curve25519_sha256, mlkem768_nistp256_sha256, mlkem1024_nistp384_sha384>;
    using key_exchange_algorithm_type = key_exchange_algorithm_types::variant_type;
    //
    using server_host_key_algorithm_type = variant<ssh_ed25519>;

    struct exec_data {
        std::map<std::string, std::string> env;
        std::string command;
        std::optional<int> exit_status;
        std::string in, out, err;
        std::function<void(std::string)> fout, ferr;
    };

    //
    executor &ctx;
    tcp_socket s{ctx};
    std::string_view address;
    std::string_view user;
    dns_packet::a ip;
    uint16_t port{ 22 };
    u8 recvbuf[40000];
    size_t recvbuf_bytes{};
    pair<u64> sequence{};
    bool use_cipher{};
    async_mutex am, am2;
    std::map<channel_type, std::list<std::string>> channel_packets;
    //
    channel_type next_channel{};
    std::map<uint32_t, uint32_t> channel_map;
    //
    encryption_algorithm_type ea;
    key_exchange_algorithm_type kex;
    server_host_key_algorithm_type server_key;

    //
    struct SSH_MSG_DEBUG {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_DEBUG;

        bool always_display;
        string message;
        string language_tag;
    };
    struct SSH_MSG_KEX_ECDH_INIT {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_KEX_ECDH_INIT;

        string bytes;
    };
    struct SSH_MSG_KEX_ECDH_REPLY {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_KEX_ECDH_REPLY;

        string host_key; // K_S, server's public host key
        string public_key; // Q_S, server's ephemeral public key octet string
        string signature;

        auto host_key_raw() const {
            stream skr{host_key};
            std::string_view host_key_type = skr;
            std::string_view host_key = skr;
            return host_key;
        }
        auto signature_raw() const {
            stream skr{signature};
            std::string_view host_sig_type = skr;
            std::string_view host_sig = skr;
            return host_sig;
        }
    };
    struct SSH_MSG_KEXINIT {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_KEXINIT;

        cookie_type cookie;
        string_list kex_algorithms;
        string_list server_host_key_algorithms;
        //encryption_algorithms += "aes256-ctr"sv;
        //encryption_algorithms += "aes256-cbc"sv; // 128, 192
        //encryption_algorithms += "aes128-gcm@openssh.com"sv;
        //encryption_algorithms += "aes256-gcm@openssh.com"sv;
        string_list_pair encryption_algorithms;
        string_list_pair mac_algorithms; //"hmac-sha2-256"sv; "hmac-sha2-512"sv;
        string_list_pair compression_algorithms;
        string_list_pair languages;
        u8 first_kex_packet_follows{};
        u32 reserved{};

        SSH_MSG_KEXINIT() {
            get_random_secure_bytes(cookie);
        }
    };
    struct SSH_MSG_NEWKEYS {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_NEWKEYS;
    };
    struct SSH_MSG_GLOBAL_REQUEST {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_GLOBAL_REQUEST;

        string request;
        bool want_reply;
    };
    struct SSH_MSG_SERVICE_REQUEST {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_SERVICE_REQUEST;

        string request;
    };
    struct SSH_MSG_SERVICE_ACCEPT {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_SERVICE_ACCEPT;

        string request;
    };
    struct SSH_MSG_USERAUTH_SUCCESS {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_USERAUTH_SUCCESS;
    };
    // only with reflection
    /*struct SSH_MSG_USERAUTH_REQUEST {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_USERAUTH_REQUEST;

        string username;
        string service_name;
        string method_name;
    };
    struct SSH_MSG_SERVICE_REQUEST_pubkey : SSH_MSG_USERAUTH_REQUEST {
        bool has_signature{};
        string algname;
        string pubk;

        SSH_MSG_SERVICE_REQUEST_pubkey() {
            method_name = "publickey"sv;
        }
    };
    struct SSH_MSG_SERVICE_REQUEST_pubkey_with_sig : SSH_MSG_SERVICE_REQUEST_pubkey {
        string signature;

        SSH_MSG_SERVICE_REQUEST_pubkey_with_sig() {
            has_signature = true;
        }
    };*/
    struct SSH_MSG_SERVICE_REQUEST_pubkey {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_USERAUTH_REQUEST;

        string username;
        string service_name;
        string method_name{"publickey"sv};
        bool has_signature{};
        string algname;
        string pubk;
    };
    struct SSH_MSG_SERVICE_REQUEST_pubkey_with_sig {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_USERAUTH_REQUEST;

        string username;
        string service_name;
        string method_name{"publickey"sv};
        bool has_signature{1};
        string algname;
        string pubk;
        string signature;
    };
    struct SSH_MSG_USERAUTH_FAILURE {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_USERAUTH_FAILURE;

        string_list next_auth;
        bool partial_success;
    };
    struct SSH_MSG_CHANNEL_OPEN {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_CHANNEL_OPEN;

        string channel_type;
        length_type sender_channel;
        length_type initial_window_size;
        length_type maximum_packet_size;
    };
    struct SSH_MSG_CHANNEL_OPEN_CONFIRMATION {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_CHANNEL_OPEN_CONFIRMATION;

        length_type recipient_channel;
        length_type sender_channel;
        length_type initial_window_size;
        length_type maximum_packet_size;
    };
    struct SSH_MSG_CHANNEL_REQUEST {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_CHANNEL_REQUEST;

        length_type recipient_channel;
        string request_type;
        bool want_reply{};
    };
    struct SSH_MSG_CHANNEL_REQUEST_exec {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_CHANNEL_REQUEST;

        length_type recipient_channel;
        string request_type;
        bool want_reply{};
        string command;
    };
    struct SSH_MSG_CHANNEL_REQUEST_exit_status {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_CHANNEL_REQUEST;

        length_type recipient_channel;
        string request_type{"exit_status"};
        bool want_reply{};
        length_type exit_status;
    };
    struct SSH_MSG_CHANNEL_REQUEST_env {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_CHANNEL_REQUEST;

        length_type recipient_channel;
        string request_type{"env"};
        bool want_reply{};
        string name;
        string value;
    };
    struct SSH_MSG_CHANNEL_SUCCESS {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_CHANNEL_SUCCESS;

        length_type recipient_channel;
    };
    struct SSH_MSG_CHANNEL_FAILURE {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_CHANNEL_FAILURE;

        length_type recipient_channel;
    };
    struct SSH_MSG_CHANNEL_DATA {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_CHANNEL_DATA;

        length_type recipient_channel;
        string data;
    };
    struct SSH_MSG_CHANNEL_EXTENDED_DATA {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_CHANNEL_EXTENDED_DATA;

        length_type recipient_channel;
        length_type data_type_code;
        string data;
    };
    struct SSH_MSG_CHANNEL_EOF {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_CHANNEL_EOF;

        length_type recipient_channel;
    };
    struct SSH_MSG_CHANNEL_CLOSE {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_CHANNEL_CLOSE;

        length_type recipient_channel;
    };
    struct SSH_MSG_DISCONNECT {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_DISCONNECT;

        length_type reason;
        string description;
        string language;
    };
    struct SSH_MSG_UNIMPLEMENTED {
        static inline constexpr auto message_id = ssh2::message_id::SSH_MSG_UNIMPLEMENTED;

        length_type packet_sequence_number_of_rejected_message;
    };

    //
    void connect(std::string_view addr, const path &key_file) {
        auto p = addr.rfind('@');
        user = addr.substr(0, p);
        address = addr.substr(p+1);

        auto st = ctx.co_spawn(run(key_file));
        ctx.run();
    }
    void exec(auto &e) {
        auto st = ctx.co_spawn(exec_command(e));
        ctx.run();
    }
    void close() {
        auto st = ctx.co_spawn(co_close());
        ctx.run();
    }

    awaitable<> run(const path &key_file) {
        auto &dns = get_default_dns();
        ip = (co_await dns.query_async<dns_packet::a>(ctx, address)).at(0);

        co_await s.async_connect(endpoint{ip.address, port});

        auto client_id = "SSH-2.0-sw_0.0.1\r\n"sv;
        co_await s.async_send(client_id);
        auto server_id = co_await receive_hello();

        auto add_string1 = [&](auto &&h, auto &&data) {
            length_type sz = data.size();
            h.update((u8 *)&sz, sizeof(sz));
            h.update(data);
        };
        auto add_string = [&](auto &&data) {
            visit(kex, [&](auto &k) {
                add_string1(k.h, data);
            });
        };

        // kex init
        {
            // client first!
            SSH_MSG_KEXINIT m_c;
            visit(kex, [&](auto &k) {
                key_exchange_algorithm_types::for_each([&]<typename T>(T**){
                    m_c.kex_algorithms += T::name();
                });
            });
            visit(server_key, [&](auto &sk) { m_c.server_host_key_algorithms += sk.name; });
            visit(ea, [&](auto &ea) { m_c.encryption_algorithms += ea.name; });
            m_c.compression_algorithms += "none"sv;

            send_buffers buffers = m_c;
            co_await send(s, buffers);

            // after client's (some allows, github does not allow server to be first)
            auto pkt = co_await receive_packet();
            stream skr{ pkt };
            packet &skp = skr;
            auto m_s = packet_to_type<SSH_MSG_KEXINIT>(pkt);

            visit(kex, [&](auto &k) {
                if (!m_s.kex_algorithms.contains(k.name())) {
                    auto found = key_exchange_algorithm_types::for_each([&]<typename T>(T**){
                        if (m_s.kex_algorithms.contains(T::name())) {
                            kex = T{};
                            return true;
                        }
                        return false;
                    });
                    if (!found) {
                        throw std::runtime_error{std::format("server does not have our kex: {}", (std::string &)m_s.kex_algorithms)};
                    }
                }
            });
            visit(server_key, [&](auto &k) {
                if (!m_s.server_host_key_algorithms.contains(k.name)) {
                    throw std::runtime_error{"server does not have our server_key"};
                }
            });

            // after kex update

            add_string(client_id.substr(0, client_id.size() - 2));
            add_string(server_id.substr(0, server_id.size() - 2));

            visit(kex, [&](auto &k) { buffers.payload_hash(k.h); }); // I_C(lient)

            auto I_Server = skp.payload_full();
            add_string(I_Server); // I_S
        }

        // kex
        {
            SSH_MSG_KEX_ECDH_INIT m1; // this struct may be different for other kex
            visit(kex, [&](auto &k) {
                auto pubk = k.public_key();
                m1.bytes = (bytes_concept)pubk;
            });
            auto m = co_await send_and_expect_message<SSH_MSG_KEX_ECDH_REPLY>(m1);
            co_await send_and_expect_message<SSH_MSG_NEWKEYS>(SSH_MSG_NEWKEYS{});

            add_string(m.host_key); // K_S
            visit(kex, [&](auto &k) { add_string(k.public_key()); }); // Q_C
            add_string(m.public_key); // Q_S

            // shared secret
            std::string K, K_mpint;
            visit(kex, [&](auto &k) {
                auto [s1,s2] = k.shared_secret(m.public_key);
                K = (bytes_concept)s1;
                K_mpint = (bytes_concept)s2;
            });
            add_string(K);
            std::string H;
            visit(kex, [&](auto &k) {
                auto d = k.h.digest();
                H = (bytes_concept)d;
            });
            auto session_id = H;

            visit(server_key, [&](auto &sk) { sk.verify(m.host_key_raw(), session_id, m.signature_raw()); });
            //std::println("verify ok");

            use_cipher = true;

            visit(kex, [&](auto &k) {
                k.h_base.update(K_mpint);
                k.h_base.update(session_id);

                auto letter = "A"s;
                auto next_hash = [&]() {
                    auto hh = k.h_base;
                    hh.update(letter);
                    hh.update(session_id);
                    auto h = hh.digest();
                    ++letter[0];
                    return h;
                };
                auto next_pair = [&]() {
                    return pair<decltype(next_hash())>{next_hash(), next_hash()};
                };

                k.initial_iv = next_pair();
                k.encryption_key = next_pair();
                k.integrity_key = next_pair();
            });

            co_await send_and_expect_message<SSH_MSG_SERVICE_ACCEPT>(SSH_MSG_SERVICE_REQUEST{"ssh-userauth"});

            // auth
            using hash_type_sig = sha512;
            auto alg = "rsa-sha2-"s + std::to_string(hash_type_sig::digest_size_bits);
            auto service = "ssh-connection"sv;

            auto pubk_file = read_file(path{key_file} += ".pub");
            auto [raw_pubk,_] = rsa::prepare_string(pubk_file);

            // no sig
            {
                SSH_MSG_SERVICE_REQUEST_pubkey m;
                m.username = user;
                m.service_name = service;
                m.algname = alg;
                m.pubk = raw_pubk;
                co_await send_message(m);

                auto pkt = co_await receive_packet();
                auto &p = *(packet *)pkt.data();
                if (p.payload()->packet_type == message_id::SSH_MSG_USERAUTH_FAILURE) {
                    auto m = packet_to_type<SSH_MSG_USERAUTH_FAILURE>(pkt);
                    if (!m.partial_success) {
                        throw std::runtime_error{"auth error"};
                    }
                    throw std::runtime_error{"auth error 2"};
                }
                if (p.payload()->packet_type != message_id::SSH_MSG_USERAUTH_PK_OK) {
                    throw std::runtime_error{"auth error"};
                }
            }

            {
                SSH_MSG_SERVICE_REQUEST_pubkey_with_sig m;
                m.username = user;
                m.service_name = service;
                m.algname = alg;
                m.pubk = raw_pubk;

                hash_type_sig hs;
                message_id packet_type{ message_id::SSH_MSG_USERAUTH_REQUEST };
                add_string1(hs, session_id);
                hs.update((u8 *)&packet_type, sizeof(packet_type));
                add_string1(hs, m.username);
                add_string1(hs, m.service_name);
                add_string1(hs, m.method_name);
                hs.update((u8 *)&m.has_signature, sizeof(m.has_signature));
                add_string1(hs, m.algname);
                add_string1(hs, m.pubk);
                auto d = hs.digest();

                auto prk = read_file(key_file);
                auto rsa = rsa::private_key::load_from_string_container(prk);
                auto sig = rsa.sign_pkcs1_digest<hash_type_sig::digest_size_bits>(d);

                m.signature.add_data_with_length(alg);
                m.signature.add_data_with_length(sig);

                co_await send_and_expect_message<SSH_MSG_USERAUTH_SUCCESS>(m);
            }
        }

    }
    awaitable<> exec_command(exec_data &e) {
        auto chan = next_channel++;
        {
            SSH_MSG_CHANNEL_OPEN m;
            m.channel_type = "session"sv;
            m.sender_channel = chan;
            m.initial_window_size = 1 << 20;
            m.maximum_packet_size = 32768;
            auto m2 = co_await send_and_expect_channel_message<SSH_MSG_CHANNEL_OPEN_CONFIRMATION>(m, chan);
            if ((channel_type)m2.recipient_channel != chan) {
                throw; // wrong channel
            }

            channel_map[m.sender_channel] = m2.sender_channel;
        }

        for (auto &&[k,v] : e.env) {
            SSH_MSG_CHANNEL_REQUEST_env m;
            m.recipient_channel = channel_map[chan];
            m.name = k;
            m.value = v;
            co_await send_message(m);
        }

        {
            SSH_MSG_CHANNEL_REQUEST_exec m;
            m.recipient_channel = channel_map[chan];
            m.request_type = "exec";
            m.want_reply = 1;
            m.command = e.command;
            auto m2 = co_await send_and_expect_channel_message<SSH_MSG_CHANNEL_SUCCESS>(m, chan);
            if ((channel_type)m2.recipient_channel != chan) {
                throw; // wrong channel
            }
            int stop{};
            while (stop != 2) {
                if (!e.in.empty()) {
                    SSH_MSG_CHANNEL_DATA m;
                    m.recipient_channel = channel_map[chan];
                    m.data = std::move(e.in);
                    co_await send_message(m);
                }
                auto m3 = co_await expect_channel_message<
                    SSH_MSG_CHANNEL_DATA,
                    SSH_MSG_CHANNEL_EXTENDED_DATA,
                    SSH_MSG_CHANNEL_EOF,
                    SSH_MSG_CHANNEL_REQUEST_exit_status
                >(chan);
                visit(m3,
                    [&](auto &v){
                        if ((channel_type)v.recipient_channel != chan) {
                            throw; // wrong channel
                        }
                    }
                );
                visit(m3,
                    [&](SSH_MSG_CHANNEL_EOF &v){
                        ++stop;
                    },
                    [&](SSH_MSG_CHANNEL_REQUEST_exit_status &v){
                        e.exit_status = v.exit_status;
                        ++stop;
                    },
                    [&](SSH_MSG_CHANNEL_DATA &v){
                        e.out += v.data;
                        if (e.fout) {e.fout(v.data);}
                        //std::print("{}", (std::string&)v.data);
                    },
                    [&](SSH_MSG_CHANNEL_EXTENDED_DATA &v){
                        e.err += v.data;
                        if (e.ferr) {e.ferr(v.data);}
                        //std::print("{}", (std::string&)v.data);
                    }
                );
            }
            auto m6 = co_await expect_channel_message<SSH_MSG_CHANNEL_CLOSE>(chan);
            SSH_MSG_CHANNEL_CLOSE m7;
            m7.recipient_channel = channel_map[chan];
            co_await send_message(m7);
            channel_map.erase(chan);
        }
    }
    awaitable<> co_close() {
        SSH_MSG_DISCONNECT m;
        m.reason = 11;//SSH_DISCONNECT_BY_APPLICATION;
        co_await send_message(m);
    }

    template <typename T, typename ... Types>
    using rettype = std::conditional_t<sizeof...(Types) == 0, T, std::variant<T, Types...>>;

    template <typename T>
    awaitable<T> send_and_expect_message(auto &&m) {
        co_await send_message(m);
        co_return co_await expect_packet<T>();
    }
    template <typename T>
    awaitable<T> send_and_expect_channel_message(auto &&m, channel_type chan) {
        auto lk = co_await am2;
        co_await send_message(m);
        co_return co_await expect_channel_message<T>(chan);
    }
    template <typename T, typename ... Types> awaitable<rettype<T,Types...>> expect_channel_message(channel_type chan) {
        //std::println("before lock");
        auto lk = co_await am;
        //std::println("after lock");
        if (!channel_packets[chan].empty()) {
            auto pkt = channel_packets[chan].front();
            channel_packets[chan].pop_front();
            stream skr{pkt};
            packet &p = skr;
            message_id &type = skr;
            if constexpr (sizeof...(Types) == 0) {
                if (type != T::message_id) {
                    auto s = std::format("unexpected packet: got {}", (u8)type);
                    throw std::runtime_error{s};
                }
                co_return packet_to_type<T>(pkt);
            } else {
                std::variant<T, Types...> v;
                if (p.payload()->packet_type == T::message_id) {
                    v = packet_to_type<T>(pkt);
                } else if (((p.payload()->packet_type == Types::message_id && (v = packet_to_type<Types>(pkt), true)) || ... || false)) {
                } else {
                    auto s = std::format("unexpected packet: got {}", (u8)type);
                    throw std::runtime_error{s};
                }
                co_return v;
            }
            co_return packet_to_type<T>(pkt);
        }
        while (1) {
            auto pkt = co_await expect_packet(
                    message_id::SSH_MSG_CHANNEL_OPEN              ,
                    message_id::SSH_MSG_CHANNEL_OPEN_CONFIRMATION ,
                    message_id::SSH_MSG_CHANNEL_OPEN_FAILURE      ,
                    message_id::SSH_MSG_CHANNEL_WINDOW_ADJUST     ,
                    message_id::SSH_MSG_CHANNEL_DATA              ,
                    message_id::SSH_MSG_CHANNEL_EXTENDED_DATA     ,
                    message_id::SSH_MSG_CHANNEL_EOF               ,
                    message_id::SSH_MSG_CHANNEL_CLOSE             ,
                    message_id::SSH_MSG_CHANNEL_REQUEST           ,
                    message_id::SSH_MSG_CHANNEL_SUCCESS           ,
                    message_id::SSH_MSG_CHANNEL_FAILURE
            );
            stream skr{pkt};
            packet &p = skr;
            message_id &type = skr;
            length_type &chan2 = skr;
            channel_type c = chan2;
            if (c != chan) {
                channel_packets[c].emplace_back(std::move(pkt));
                continue;
            }
            if constexpr (sizeof...(Types) == 0) {
                if (type != T::message_id) {
                    auto s = std::format("unexpected packet: got {}", (u8)type);
                    throw std::runtime_error{s};
                }
                co_return packet_to_type<T>(pkt);
            } else {
                std::variant<T, Types...> v;
                if (p.payload()->packet_type == T::message_id) {
                    v = packet_to_type<T>(pkt);
                } else if (((p.payload()->packet_type == Types::message_id && (v = packet_to_type<Types>(pkt), true)) || ... || false)) {
                } else {
                    auto s = std::format("unexpected packet: got {}", (u8)type);
                    throw std::runtime_error{s};
                }
                co_return v;
            }
        }
    }
    awaitable<void> send_message(auto &&m) {
        send_buffers buffers{ m };
        co_await send(s, buffers);
    }
    awaitable<void> send(auto &s, auto &buffers) {
        if (use_cipher) {
            auto [cs_len, cs] = std::visit([&](auto &k, auto &ea) { return ea.make_ciphers(k.h_base, k.encryption_key.client_to_server, sequence.client_to_server); }, kex, ea);
            co_await buffers.send_chacha20_poly1305(s, cs_len, cs);
        } else {
            co_await buffers.send(s);
        }
        ++sequence.client_to_server;
    }
    awaitable<std::string> receive_hello() {
        recvbuf_bytes = co_await s.async_read_some(bytes_concept{recvbuf, sizeof(recvbuf)});
        if (recvbuf_bytes > 35000) {
            throw std::runtime_error{ "too big packet" };
        }
        std::string str{ (char*)recvbuf, recvbuf_bytes };
        auto rn = "\r\n"sv;
        auto pos = str.find(rn);
        if (pos == -1) {
            throw std::runtime_error{ "continuation not implemented" };
        }
        auto off = pos + rn.size();
        str.resize(off);
        memmove(recvbuf, recvbuf + off, recvbuf_bytes -= off);
        co_return str;
    }
    awaitable<std::string> receive_packet() {
        std::string r;
        if (!use_cipher) {
            auto lensz = sizeof(packet::length);
            if (recvbuf_bytes == 0) {
                co_await s.async_read(bytes_concept{recvbuf, lensz});
            }
            auto &p = *(packet *)recvbuf;
            size_t to_recv = p.length;
            if (to_recv > 35000) {
                throw std::runtime_error{ "too big packet" };
            }
            if (recvbuf_bytes) {
                lensz = recvbuf_bytes;
                to_recv -= recvbuf_bytes - sizeof(packet::length);
                recvbuf_bytes = 0;
            }
            if (to_recv) {
                co_await s.async_read(bytes_concept{recvbuf + lensz, to_recv});
            }
            r.append((char*)recvbuf, p.length);
            ++sequence.server_to_client;
        } else {
            //auto lk = co_await am;
            auto [sc_len, sc] = std::visit([&](auto &k, auto &ea) { return ea.make_ciphers(k.h_base, k.encryption_key.server_to_client, sequence.server_to_client); }, kex, ea);
            auto lensz = sizeof(packet::length);
            co_await s.async_read(bytes_concept{recvbuf, lensz});
            length_type l;
            sc_len.cipher(recvbuf, (u8*)&l, lensz); // don't write to recvbuf, because we need to calc tag
            size_t to_recv = l;
            if (to_recv > 35000) {
                throw std::runtime_error{ "too big packet" };
            }
            constexpr auto tag_size = 16;
            co_await s.async_read(bytes_concept{recvbuf + lensz, to_recv + tag_size});
            array<32> otk;
            memcpy(otk.data(), sc.block, 32);
            u8 tag[tag_size];
            poly1305_auth(tag, recvbuf, to_recv + lensz, otk.data());
            if (memcmp(tag, recvbuf + to_recv + lensz, tag_size) != 0) {
                throw std::runtime_error{ "bad auth tag" };
            }
            memcpy(recvbuf, (u8*)&l, lensz);
            sc.cipher(recvbuf + lensz, recvbuf + lensz, to_recv);
            r.append((char*)recvbuf, to_recv + lensz);
            ++sequence.server_to_client;
        }
        co_return r;
    }
    awaitable<std::string> expect_packet(auto && ... types) {
        auto pkt = co_await receive_packet();
        auto &p = *(packet *)pkt.data();
        if (p.payload()->packet_type == message_id::SSH_MSG_GLOBAL_REQUEST) {
            auto m = packet_to_type<SSH_MSG_GLOBAL_REQUEST>(pkt);
            bool ok{true};
            if (0) {
            } else if (m.request == "hostkeys"sv || m.request == "hostkeys-00@openssh.com"sv) {
            } else {
                ok = false;
            }
            if (m.want_reply) {
                throw std::runtime_error{"unimplemented"};
            }
            if (ok) {
                co_return co_await expect_packet(types...);
            }
        }
        if (p.payload()->packet_type == message_id::SSH_MSG_DISCONNECT) {
            auto m = packet_to_type<SSH_MSG_DISCONNECT>(pkt);
            throw std::runtime_error{std::format("SSH_MSG_DISCONNECT: {}", (std::string&)m.description)};
        }
        if (p.payload()->packet_type == message_id::SSH_MSG_UNIMPLEMENTED) {
            auto m = packet_to_type<SSH_MSG_UNIMPLEMENTED>(pkt);
            throw std::runtime_error{"SSH_MSG_UNIMPLEMENTED"};
        }
        if (p.payload()->packet_type == message_id::SSH_MSG_DEBUG) {
            auto m = packet_to_type<SSH_MSG_DEBUG>(pkt);
            //std::println("{}", (std::string&)m.message);
            co_return co_await expect_packet(types...);
        }
        if (p.payload()->packet_type == message_id::SSH_MSG_CHANNEL_WINDOW_ADJUST) {
            co_return co_await expect_packet(types...);
        }
        if (((p.payload()->packet_type == types) || ... || false)) {
            co_return pkt;
        }
        auto f = [&](auto &&type, auto &&...types) {
            auto s = std::format("unexpected packet: got {}", (u8)p.payload()->packet_type);
            s += std::format(", expected {}", (u8)type);
            auto f = [&](auto &&type) {
                s += std::format(" or {}", (u8)type);
            };
            (f(types),...);
            throw std::runtime_error{s};
        };
        f(types...);
    }
    template <typename T, typename ... Types> awaitable<rettype<T,Types...>> expect_packet() {
        auto pkt = co_await expect_packet(T::message_id, Types::message_id...);
        if constexpr (sizeof...(Types) == 0) {
            co_return packet_to_type<T>(pkt);
        } else {
            auto &p = *(packet *)pkt.data();
            std::variant<T, Types...> v;
            if (p.payload()->packet_type == T::message_id) {
                v = packet_to_type<T>(pkt);
            } else if (((p.payload()->packet_type == Types::message_id && (v = packet_to_type<Types>(pkt), true)) || ... || false)) {
            }
            co_return v;
        }
    }
    template <typename T> static T packet_to_type(auto &pkt) {
        stream skr{pkt};
        packet &p = skr;
        message_id &type = skr;
        T m;
        skr.read_message(m);
        return m;
    }
};

}
