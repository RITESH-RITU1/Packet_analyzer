#include "types.h"
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cctype>

namespace DPI {

std::string FiveTuple::toString() const {
    std::ostringstream ss;
    
    // Format IP addresses
    auto formatIP = [](uint32_t ip) {
        std::ostringstream s;
        s << ((ip >> 0) & 0xFF) << "."
          << ((ip >> 8) & 0xFF) << "."
          << ((ip >> 16) & 0xFF) << "."
          << ((ip >> 24) & 0xFF);
        return s.str();
    };
    
    ss << formatIP(src_ip) << ":" << src_port
       << " -> "
       << formatIP(dst_ip) << ":" << dst_port
       << " (" << (protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "?") << ")";
    
    return ss.str();
}

std::string appTypeToString(AppType type) {
    switch (type) {
        case AppType::UNKNOWN:    return "Unknown";
        case AppType::HTTP:       return "HTTP";
        case AppType::HTTPS:      return "HTTPS";
        case AppType::DNS:        return "DNS";
        case AppType::TLS:        return "TLS";
        case AppType::QUIC:       return "QUIC";
        case AppType::GOOGLE:     return "Google";
        case AppType::FACEBOOK:   return "Facebook";
        case AppType::YOUTUBE:    return "YouTube";
        case AppType::TWITTER:    return "Twitter/X";
        case AppType::INSTAGRAM:  return "Instagram";
        case AppType::NETFLIX:    return "Netflix";
        case AppType::AMAZON:     return "Amazon";
        case AppType::MICROSOFT:  return "Microsoft";
        case AppType::APPLE:      return "Apple";
        case AppType::WHATSAPP:   return "WhatsApp";
        case AppType::TELEGRAM:   return "Telegram";
        case AppType::TIKTOK:     return "TikTok";
        case AppType::SPOTIFY:    return "Spotify";
        case AppType::ZOOM:       return "Zoom";
        case AppType::DISCORD:    return "Discord";
        case AppType::GITHUB:     return "GitHub";
        case AppType::CLOUDFLARE: return "Cloudflare";
        default:                  return "Unknown";
    }
}

namespace {

// Exact or proper subdomain (label-boundary) match; host and domain must be lowercase.
bool matchesDomain(const std::string& host, const std::string& domain) {
    if (host.empty() || domain.empty()) return false;
    if (host == domain) return true;
    if (host.size() <= domain.size() + 1) return false;
    size_t prefix_len = host.size() - domain.size();
    return host[prefix_len - 1] == '.' &&
           host.compare(prefix_len, domain.size(), domain) == 0;
}

struct DomainRule {
    const char* domain;
    AppType app;
};

constexpr DomainRule kDomainRules[] = {
    // YouTube (before Google so yt3.ggpht.com matches YouTube)
    {"youtube.com", AppType::YOUTUBE},
    {"ytimg.com", AppType::YOUTUBE},
    {"youtu.be", AppType::YOUTUBE},
    {"yt3.ggpht.com", AppType::YOUTUBE},

    // Google
    {"google.com", AppType::GOOGLE},
    {"gstatic.com", AppType::GOOGLE},
    {"googleapis.com", AppType::GOOGLE},
    {"ggpht.com", AppType::GOOGLE},
    {"gvt1.com", AppType::GOOGLE},

    // Facebook / Meta
    {"facebook.com", AppType::FACEBOOK},
    {"fbcdn.net", AppType::FACEBOOK},
    {"fb.com", AppType::FACEBOOK},
    {"fbsbx.com", AppType::FACEBOOK},
    {"meta.com", AppType::FACEBOOK},

    // Instagram
    {"instagram.com", AppType::INSTAGRAM},
    {"cdninstagram.com", AppType::INSTAGRAM},

    // WhatsApp
    {"whatsapp.com", AppType::WHATSAPP},
    {"whatsapp.net", AppType::WHATSAPP},
    {"wa.me", AppType::WHATSAPP},

    // Twitter / X
    {"twitter.com", AppType::TWITTER},
    {"twimg.com", AppType::TWITTER},
    {"x.com", AppType::TWITTER},
    {"t.co", AppType::TWITTER},

    // Netflix
    {"netflix.com", AppType::NETFLIX},
    {"nflxvideo.net", AppType::NETFLIX},
    {"nflximg.net", AppType::NETFLIX},

    // Amazon
    {"amazon.com", AppType::AMAZON},
    {"amazonaws.com", AppType::AMAZON},
    {"cloudfront.net", AppType::AMAZON},

    // Microsoft
    {"microsoft.com", AppType::MICROSOFT},
    {"msn.com", AppType::MICROSOFT},
    {"office.com", AppType::MICROSOFT},
    {"office365.com", AppType::MICROSOFT},
    {"azure.com", AppType::MICROSOFT},
    {"live.com", AppType::MICROSOFT},
    {"outlook.com", AppType::MICROSOFT},
    {"bing.com", AppType::MICROSOFT},

    // Apple
    {"apple.com", AppType::APPLE},
    {"icloud.com", AppType::APPLE},
    {"mzstatic.com", AppType::APPLE},
    {"itunes.com", AppType::APPLE},

    // Telegram
    {"telegram.org", AppType::TELEGRAM},
    {"t.me", AppType::TELEGRAM},

    // TikTok
    {"tiktok.com", AppType::TIKTOK},
    {"tiktokcdn.com", AppType::TIKTOK},
    {"musical.ly", AppType::TIKTOK},
    {"bytedance.com", AppType::TIKTOK},

    // Spotify
    {"spotify.com", AppType::SPOTIFY},
    {"scdn.co", AppType::SPOTIFY},

    // Zoom
    {"zoom.us", AppType::ZOOM},
    {"zoom.com", AppType::ZOOM},

    // Discord
    {"discord.com", AppType::DISCORD},
    {"discordapp.com", AppType::DISCORD},
    {"discord.gg", AppType::DISCORD},

    // GitHub
    {"github.com", AppType::GITHUB},
    {"githubusercontent.com", AppType::GITHUB},

    // Cloudflare
    {"cloudflare.com", AppType::CLOUDFLARE},
    {"cloudflare-dns.com", AppType::CLOUDFLARE},
};

} // namespace

// Map SNI/domain to application type
AppType sniToAppType(const std::string& sni) {
    if (sni.empty()) return AppType::UNKNOWN;

    std::string lower_sni = sni;
    std::transform(lower_sni.begin(), lower_sni.end(), lower_sni.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (!lower_sni.empty() && lower_sni.back() == '.') {
        lower_sni.pop_back();
    }
    if (lower_sni.empty()) return AppType::UNKNOWN;

    for (const auto& rule : kDomainRules) {
        if (matchesDomain(lower_sni, rule.domain)) {
            return rule.app;
        }
    }

    // If SNI is present but not recognized, still mark as TLS/HTTPS
    return AppType::HTTPS;
}

} // namespace DPI
