#pragma once

#include "helpers.h"
#include "io.h"

namespace crypto {

// https://www.ietf.org/rfc/rfc1035.txt
struct dns_packet {
    template <typename T> struct be {
        static_assert(sizeof(T) > 1, "must be greater than 1 byte");

        T value;

        be &operator=(const be &) = default;
        be &operator=(auto &&in) {
            value = in;
            swap();
            return *this;
        }
        be &operator++() {
            swap();
            ++value;
            swap();
            return *this;
        }
        operator auto() const {
            return std::byteswap(value);
        }

    private:
        void swap() {
            value = std::byteswap(value);
        }
    };
    // https://en.wikipedia.org/wiki/List_of_DNS_record_types
    struct type {
        enum {
            A       = 1,    // a host address
            NS,             // an authoritative name server
            MD,
            MF,
            CNAME,          // the canonical name for an alias
            SOA,            // marks the start of a zone of authority
            MB,             // a mailbox domain name (EXPERIMENTAL)
            MG,
            MR,
            NULL_,
            WKS,            // a well known service description
            PTR,            // a domain name pointer
            HINFO,
            MINFO,
            MX,             // mail exchange
            TXT,            // text strings

            AAAA = 28,      // ipv6

            // same format rfc9460
            SVCB = 64,
            HTTPS = 65,
        };
    };
    struct qtype : type {
        enum {
            AXFR    = 252,
            MAILB,
            MAILA,
            ALL_RECORDS = 255,

            URI = 256,
        };
    };
    struct class_ {
        enum {
            IN_ = 1,
            INTERNET = 1,
            CS,
            CH,
            HS,
        };
    };
    struct qclass : class_ {
        enum {
            ALL_RECORDS = 255,
        };
    };

    struct label {
        uint8_t length;
        uint8_t name[0];

        operator std::string_view() {
            return std::string_view{(char *)&name[0], (char *)&name[0] + length};
        }
    };
    struct pointer {
        be<uint16_t> value;

        auto offset() const {
            uint16_t v = value;
            v &= 0x3fff;
            return v;
        }
    };
    struct header {
        be<uint16_t> id;
        // BE order
        uint16_t rd     : 1; // skip intermediate answers, return ip
        uint16_t tc     : 1; // does not fit in one packet
        uint16_t aa     : 1;
        uint16_t opcode : 4;
        uint16_t qr     : 1;
        uint16_t rcode  : 4;
        uint16_t zeros  : 3; // empty field
        uint16_t ra     : 1; // server can in recursion
        //
        be<uint16_t> qdcount;
        be<uint16_t> ancount;
        be<uint16_t> nscount;
        be<uint16_t> arcount;
    };
    struct question_type {
        struct end_type {
            be<uint16_t> qtype;
            be<uint16_t> qclass;
        };
        auto next_label() {
            auto p = (uint8_t *)this;
            while (*p) {
                p += 1 + *p;
            }
            return (label *)p;
        }
        void add_qname(auto &&qname) {
            auto p = next_label();
            p->length = qname.size();
            memcpy(p->name, qname.data(), p->length);
        }
        auto &labels_end(dns_packet &p, auto &&packet_sz) {
            return *(end_type *)p.labels((uint8_t *)this, packet_sz, [](auto){});
        }
        auto end(dns_packet &p, auto &&packet_sz) {
            auto qe = (uint8_t *)&labels_end(p, packet_sz);
            qe += sizeof(question_type::end_type);
            return (uint8_t *)qe;
        }
    };
    struct resource {
#pragma pack(push, 1)
        struct resource_end {
            be<uint16_t> type;
            be<uint16_t> class_;
            be<uint32_t> ttl;
            be<uint16_t> rdlength;
            uint8_t rdata[0]; // custom data
        };
#pragma pack(pop)
    };

    header h;
    // resource authority; // multiple
    // resource additional; // multiple

    auto &question() {
        auto p = (uint8_t *)&h;
        p += sizeof(h);
        return *(question_type *)p;
    }
    void set_question(std::string_view qname, uint16_t qtype, uint16_t qclass, auto &&packet_sz) {
        for (auto &&[b,e] : std::views::split(qname, "."sv)) {
            std::string_view sv{b, e};
            if (sv.size() > 64) {
                throw std::runtime_error{"bad label length (must be < 64)"};
            }
            question().add_qname(sv);
        }
        question().labels_end(*this, packet_sz).qtype = qtype;
        question().labels_end(*this, packet_sz).qclass = qclass;
        ++h.qdcount;
    }
    auto string_at(auto &&start, auto &&packet_sz) {
        std::string s;
        for (auto &l : labels(start, packet_sz)) {
            s += l;
            s += ".";
        }
        // remove?
        if (!s.empty()) {
            s.pop_back();
        }
        // add last '.' (for https record)?
        if (s.empty()) {
            s += ".";
        }
        return s;
    }
    auto labels(auto &&start, auto &&packet_sz) {
        std::vector<std::string_view> r;
        start = labels(start, packet_sz, [&](auto sv) {r.push_back(sv);});
        return r;
    }
    uint8_t *labels(uint8_t *start, auto &&packet_sz, auto &&f) {
    again:
        if (out_of_packet(start, packet_sz)) {
            throw std::runtime_error{"bad dns packet"};
        }
        if (*start >= 64) {
            auto &ptr = *(pointer*)start;
            auto new_offset = (uint8_t *)&h + ptr.offset();
            if (new_offset == start) {
                throw std::runtime_error{"dns pointer loop"};
            }
            auto labs = labels(new_offset, packet_sz);
            for (auto &&l : labs) {
                f(l);
            }
            start += 2;
        } else if (*start == 0) {
            // end
            ++start;
        } else {
            std::string_view v = *(label *)start;
            f(v);
            start += 1 + v.size();
            goto again;
        }
        return start;
    }
    bool out_of_packet(auto *p, auto &&packet_sz) const {
        return (u8*)p - (u8*)this >= packet_sz;
    }

    struct base {
        uint32_t ttl;
    };
    struct a : base {
        static inline constexpr auto type = qtype::A;

        std::string name;
        array<4> address; // ipv4
    };
    struct cname : base {
        static inline constexpr auto type = qtype::CNAME;

        std::string name;
        std::string cname;
    };
    struct mx : base {
        static inline constexpr auto type = qtype::MX;

        be<uint16_t> preference;
        std::string exchange_host;
    };
    struct txt : base {
        static inline constexpr auto type = qtype::TXT;

        std::string data;
    };
    struct aaaa : base {
        static inline constexpr auto type = qtype::AAAA;

        std::string name;
        array<16> address; // ipv6
    };
    struct https : base {
        static inline constexpr auto type = qtype::HTTPS;

        enum svc_param_key_type : uint16_t {
            mandatory,
            alpn,
            no_default_alpn,
            port,
            ipv4hint,
            ech,
            ipv6hint,
        };

        be<uint16_t> svc_priority;
        std::string target_name;
        // can have more than one val
        std::map<svc_param_key_type, std::string> svc_params;
    };
    using record_type = std::variant<a, cname, mx, txt, aaaa, https>;
    auto answers(auto &&packet_sz) {
        std::vector<record_type> results;
        auto p = question().end(*this, packet_sz);
        uint16_t nres = h.ancount;
        while (nres--) {
            auto name = string_at(p, packet_sz);
            auto &res = *(resource::resource_end*)p;
            p += sizeof(res);

            auto parse_txt = [&](auto &r) {
                r.ttl = res.ttl;
                auto len = *p;
                r.data.assign(p + 1, p + 1 + len);
                p += res.rdlength;
            };

            // see rfc1035 for more types
            switch (res.type) {
            case qtype::A: {
                a r;
                r.ttl = res.ttl;
                r.name = std::move(name);
                memcpy(r.address.data(), p, r.address.size());
                p += res.rdlength;
                results.push_back(r);
                break;
            }
            case qtype::AAAA: {
                aaaa r;
                r.ttl = res.ttl;
                r.name = std::move(name);
                memcpy(r.address.data(), p, r.address.size());
                p += res.rdlength;
                results.push_back(r);
                break;
            }
            case qtype::CNAME: {
                cname r;
                r.ttl = res.ttl;
                r.name = std::move(name);
                r.cname = string_at(p, packet_sz);
                results.push_back(r);
                break;
            }
            case qtype::TXT: {
                txt r;
                parse_txt(r);
                results.push_back(r);
                break;
            }
            case qtype::MX: {
                mx r;
                r.ttl = res.ttl;
                r.preference = *(uint16_t*)p;
                p += sizeof(r.preference);
                r.exchange_host = string_at(p, packet_sz);
                results.push_back(r);
                break;
            }
            case qtype::HTTPS: {
                auto base = p;
                https r;
                r.ttl = res.ttl;
                r.svc_priority = *(uint16_t *)p;
                p += sizeof(r.svc_priority);
                r.target_name = string_at(p, packet_sz);
                be<uint16_t> key, len;
                next:
                key = *(uint16_t *)p;
                p += sizeof(key);
                len = *(uint16_t *)p;
                p += sizeof(len);
                r.svc_params[(https::svc_param_key_type)key.value] = std::string{ p,p + len.value };
                switch ((https::svc_param_key_type)key.value) {
                case https::svc_param_key_type::ipv4hint:
                    // can have more than one val
                    break;
                case https::svc_param_key_type::ech:
                    break;
                case https::svc_param_key_type::ipv6hint:
                    // can have more than one val
                    break;
                default:
                    throw std::runtime_error{"unhandled"};
                }
                p += len.value;
                if (base + res.rdlength - p > 1) {
                    goto next;
                }
                results.push_back(r);
                break;
            }
            default:
                throw std::runtime_error{"unimplemented"};
            }
        }
        return results;
    }

    size_t size(auto &&packet_sz) {
        return question().end(*this, packet_sz) - (uint8_t*)&h;
    }
};

struct dns_resolver {
    using results_type = std::vector<dns_packet::record_type>;
    struct server {
        std::string ip;
        uint16_t port{53};
    };
    std::vector<server> dns_servers;
    uint16_t query_id{};

    dns_resolver() = default;
    dns_resolver(std::initializer_list<const char *> list) {
        for (auto &&l : list) {
            dns_servers.emplace_back(l);
        }
    }

    auto query(auto &server, std::string_view domain, uint16_t type = dns_packet::qtype::A, uint16_t class_ = dns_packet::qclass::INTERNET) {
        return query(default_io_context(), server, domain, type, class_);
    }
    auto query(auto &ctx, auto &server, std::string_view domain, uint16_t type = dns_packet::qtype::A, uint16_t class_ = dns_packet::qclass::INTERNET) {
        results_type results;
        ctx.co_spawn(query_udp(ctx, results, server, domain, type, class_), [](auto eptr) {
            if (eptr) {
                std::rethrow_exception(eptr);
            }
            });
        ctx.run();
        return results;
    }
    awaitable<results_type> query_async(auto &ctx, auto &server, std::string_view domain, uint16_t type = dns_packet::qtype::A, uint16_t class_ = dns_packet::qclass::INTERNET) {
        results_type results;
        co_await query_udp(ctx, results, server, domain, type, class_);
        co_return results;
    }
    auto query(std::string_view domain, uint16_t type = dns_packet::qtype::A, uint16_t class_ = dns_packet::qclass::INTERNET) {
        return query(dns_servers.at(0), domain, type, class_);
    }
    awaitable<results_type> query_async(auto &ctx, std::string_view domain, uint16_t type = dns_packet::qtype::A, uint16_t class_ = dns_packet::qclass::INTERNET) {
        co_return co_await query_async(ctx, dns_servers.at(0), domain, type, class_);
    }
    // return ips?
    auto resolve(std::string_view domain, uint16_t type = dns_packet::qtype::A, uint16_t class_ = dns_packet::qclass::INTERNET) {
        for (auto &&s : dns_servers) {
            for (auto &&r : query(s, domain, type, class_)) {
                if (auto p = std::get_if<dns_packet::a>(&r)) {
                    return p->address;
                }
            }
        }
        throw std::runtime_error{std::format("server not found: {}", domain)};
    }
    awaitable<array<4>> resolve_async(auto &ctx, std::string_view domain, uint16_t type = dns_packet::qtype::A, uint16_t class_ = dns_packet::qclass::INTERNET) {
        for (auto &&s : dns_servers) {
            for (auto &&r : co_await query_async(ctx, s, domain, type, class_)) {
                if (auto p = std::get_if<dns_packet::a>(&r)) {
                    co_return p->address;
                }
            }
        }
        throw std::runtime_error{ std::format("server not found: {}", domain) };
    }

    static void parse_response(auto &results, dns_packet &q, dns_packet &a, auto &&asz) {
        if (a.h.zeros || a.h.qr == 0) {
            return;
        }
        if (q.h.id != a.h.id || q.h.rd != a.h.rd) {
            throw std::runtime_error{ "bad response" };
        }
        enum {
            no_error,
            query_format_error,
            server_failure,
            domain_not_exists,
            function_not_implemented,
            server_refused_to_answer,
            name_should_not_exist_but_exists,
            rrset_should_not_exist_but_exists,
            server_not_authoritative_for_the_zone,
            name_not_in_zone,
        };
        switch (a.h.rcode) {
        case no_error:
            results = a.answers(asz);
            break;
        case query_format_error:
            throw std::runtime_error{ "bad request" };
        }
    }
    static auto parse_response(dns_packet &q, dns_packet &a, auto &&asz) {
        results_type results;
        parse_response(results, q, a, asz);
        return results;
    }

private:
    awaitable<void> query_udp(auto &ctx, auto &results, auto &server, std::string_view domain, uint16_t type, uint16_t class_) {
        endpoint e{server.ip, server.port};
        udp_socket s{ctx};
        s.open();
        constexpr auto udp_packet_max_size = 512;
        uint8_t bq[udp_packet_max_size]{}, ba[udp_packet_max_size]{};
        auto &q = *(dns_packet *)bq;
        q.h.id = query_id++;
        q.h.rd = 1; // some queries will fail without this
        if (sizeof(q) + domain.size() > sizeof(bq)) {
            throw std::runtime_error{"too long query"};
        }
        q.set_question(domain, type, class_, udp_packet_max_size);
        co_await s.async_send_to(e, bytes_concept{bq, q.size(udp_packet_max_size)});
        //boost::asio::system_timer dt{ ex, std::chrono::seconds{2} };
        //co_await(s.async_receive_from(boost::asio::buffer(ba), e, boost::asio::use_awaitable) || dt.async_wait(boost::asio::use_awaitable));
        auto asz = co_await s.async_receive_from(e, bytes_concept{ba});
        parse_response(results, q, *(dns_packet *)ba, asz);
    }
};

template <typename DnsResolver>
struct dns_cache {
    struct query_type {
        std::string domain;
        int t;

        auto operator<=>(const query_type &) const = default;
    };
    struct results_type {
        std::chrono::system_clock::time_point last_query;
        std::chrono::seconds ttl{};
        dns_resolver::results_type results;

        bool outdated(auto &&now) const {return last_query + ttl < now;}
    };

    DnsResolver r;
    std::map<query_type, results_type> cache;

    dns_cache(std::initializer_list<const char *> list) : r{list} {
    }

    template <typename T>
    auto &query(std::string_view domain) {
        auto now = std::chrono::system_clock::now();
        query_type qt{std::string{domain}, T::type};
        auto it = cache.find(qt);
        if (it == cache.end() || it->second.outdated(now)) {
            auto [it2,_] = cache.emplace(qt, results_type{});
            it = it2;
            auto &res = it->second;
            res.results = r.query(domain, T::type);
            res.last_query = now;
            if (!res.results.empty()) {
                visit(res.results[0], [&](auto &&v){res.ttl = std::chrono::seconds{v.ttl};});
            } else {
                res.ttl = 60s;
            }
        }
        return it->second.results;
    }
    template <typename T>
    awaitable<std::vector<T>> query_async(auto &ctx, std::string_view domain) {
        auto now = std::chrono::system_clock::now();
        query_type qt{ std::string{domain}, T::type };
        auto it = cache.find(qt);
        if (it == cache.end() || it->second.outdated(now)) {
            auto [it2, _] = cache.emplace(qt, results_type{});
            it = it2;
            auto &res = it->second;
            res.results = co_await r.query_async(ctx, domain, T::type);
            res.last_query = now;
            if (!res.results.empty()) {
                visit(res.results[0], [&](auto &&v) {res.ttl = std::chrono::seconds{ v.ttl }; });
            } else {
                res.ttl = 60s;
            }
        }
        std::vector<T> r;
        r.reserve(it->second.results.size());
        for (auto &rec : it->second.results) {
            if (auto *p = std::get_if<T>(&rec)) {
                r.emplace_back(*p);
            }
        }
        co_return r;
    }
    template <typename T>
    auto query_one(std::string_view domain) {
        return std::get<T>(query<T>(domain).at(0));
    }
};

inline auto &get_default_dns() {
    static dns_cache<dns_resolver> serv{
        //"178.208.90.175",
#ifndef CI_TESTS
        "192.168.1.1",
#endif
        "8.8.8.8", "8.8.4.4", "1.1.1.1"
    };
    return serv;
}

}
