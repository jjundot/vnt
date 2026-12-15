use std::collections::HashSet;
use std::net::Ipv4Addr;

/// Lightweight domain suffix matcher (`O(labels)` lookups, minimal memory).
#[derive(Clone, Debug, Default)]
pub struct DomainSuffixSet {
    suffixes: HashSet<Box<str>>,
}

impl DomainSuffixSet {
    pub fn from_iter<'a>(items: impl IntoIterator<Item = &'a str>) -> Self {
        let mut suffixes = HashSet::new();
        for item in items {
            if let Some(normalized) = normalize_domain(item) {
                suffixes.insert(normalized.into_boxed_str());
            }
        }
        Self { suffixes }
    }

    pub fn len(&self) -> usize {
        self.suffixes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.suffixes.is_empty()
    }

    /// Returns `true` if `domain` equals or is a subdomain of any rule in the set.
    /// Expects lowercase domain (without trailing dot), but handles trailing dot gracefully.
    pub fn matches(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.');
        if domain.is_empty() {
            return false;
        }
        if self.suffixes.contains(domain) {
            return true;
        }
        let bytes = domain.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'.' && idx + 1 < bytes.len() && self.suffixes.contains(&domain[idx + 1..]) {
                return true;
            }
        }
        false
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainRuleClass {
    Direct,
    Overseas,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct DomainRules {
    pub direct: DomainSuffixSet,
    pub overseas: DomainSuffixSet,
}

impl Default for DomainRules {
    fn default() -> Self {
        Self::builtin()
    }
}

impl DomainRules {
    pub fn builtin() -> Self {
        Self {
            direct: DomainSuffixSet::from_iter(BUILTIN_DIRECT_DOMAINS.iter().copied()),
            overseas: DomainSuffixSet::from_iter(BUILTIN_OVERSEAS_DOMAINS.iter().copied()),
        }
    }

    /// Classifies a normalized lowercase domain:
    /// 1. Explicit domestic / CN-CDN domains -> `Direct`
    /// 2. Explicit overseas / poisoned domains -> `Overseas`
    /// 3. Everything else -> `Unknown` (resolved via Stage 3 domestic probe + geoip:cn check)
    ///
    /// Note: Specific domestic exceptions (like `icloud.com.cn` or `google.cn`)
    /// are checked in `direct` before broader `overseas` suffixes where applicable.
    pub fn classify(&self, domain: &str) -> DomainRuleClass {
        if self.direct.matches(domain) {
            return DomainRuleClass::Direct;
        }
        if self.overseas.matches(domain) {
            return DomainRuleClass::Overseas;
        }
        DomainRuleClass::Unknown
    }
}

pub fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Returns `true` if `ip` is non-public / bogon / private / reserved.
/// In Stage 3 (unknown domain domestic probe), private or bogus IPs returned by
/// a public domestic DNS are treated as poisoned/invalid and trigger overseas fallback.
pub fn is_bogus_or_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        // 0.0.0.0/8 ("this network")
        || o[0] == 0
        // 100.64.0.0/10 (CGNAT)
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        // 198.18.0.0/15 (benchmarking / fake-ip ranges)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 240.0.0.0/4 (reserved)
        || o[0] >= 240
}

/// Curated compact domestic / CN-CDN domain list (`geosite:cn`, `apple-cn`, `google-cn`, etc.).
/// Because Stage 3 automatically detects any CN-hosted domain via `geoip:cn`, this list only
/// needs high-frequency domestic domains and dual-hosted CDN domains that should bypass probing.
const BUILTIN_DIRECT_DOMAINS: &[&str] = &[
    // China ccTLDs
    "cn",
    "xn--fiqs8s",
    "xn--fiqz9s",
    // Major domestic ecosystems & CDNs
    "baidu.com",
    "bdimg.com",
    "bdstatic.com",
    "bcebos.com",
    "qq.com",
    "gtimg.com",
    "qpic.cn",
    "qlogo.cn",
    "weixin.qq.com",
    "wechat.com",
    "tencent.com",
    "tencent-cloud.net",
    "myqcloud.com",
    "dnspod.net",
    "taobao.com",
    "tmall.com",
    "alibaba.com",
    "alicdn.com",
    "aliyun.com",
    "aliyuncs.com",
    "alipay.com",
    "alipayobjects.com",
    "amap.com",
    "autonavi.com",
    "dingtalk.com",
    "youku.com",
    "jd.com",
    "360buyimg.com",
    "jdcloud.com",
    "bilibili.com",
    "biliapi.net",
    "biliapi.com",
    "bilivideo.com",
    "hdslb.com",
    "douyin.com",
    "douyinpic.com",
    "douyinvod.com",
    "bytedance.com",
    "byteimg.com",
    "bytetos.com",
    "toutiao.com",
    "feishu.cn",
    "larkoffice.com",
    "zhihu.com",
    "zhimg.com",
    "weibo.com",
    "sinaimg.cn",
    "sina.com",
    "sohu.com",
    "163.com",
    "126.com",
    "126.net",
    "netease.com",
    "mi.com",
    "xiaomi.com",
    "miui.com",
    "huawei.com",
    "huaweicloud.com",
    "meituan.com",
    "meituan.net",
    "dianping.com",
    "pinduoduo.com",
    "yangkeduo.com",
    "ctrip.com",
    "iqiyi.com",
    "qiyipic.com",
    "kuaishou.com",
    "xiaohongshu.com",
    "xhscdn.com",
    "douban.com",
    "doubanio.com",
    "csdn.net",
    "cnblogs.com",
    "juejin.cn",
    "gitee.com",
    "oschina.net",
    "wps.com",
    "kdocs.cn",
    "12306.cn",
    "icbc.com.cn",
    "cmbchina.com",
    "ccb.com",
    "boc.cn",
    "abchina.com",
    "sf-express.com",
    "didi.com",
    "didiglobal.com",
    "ele.me",
    // Apple / Microsoft / Steam / Google CN-localized CDNs
    "aaplimg.com",
    "cdn-apple.com",
    "mzstatic.com",
    "itunes.apple.com",
    "apps.apple.com",
    "swcdn.apple.com",
    "updates-http.cdn-apple.com",
    "icloud-content.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "dl.delivery.mp.microsoft.com",
    "steamserver.net",
    "steamcontent.com",
    "steamstatic.com",
    "dl.google.com",
    "mtalk.google.com",
];

/// Curated compact overseas / commonly poisoned domain list (`geosite:gfw` / `geolocation-!cn` core).
/// These skip the domestic probe entirely to avoid poisoning and save a round-trip.
const BUILTIN_OVERSEAS_DOMAINS: &[&str] = &[
    // Google & YouTube
    "google.com",
    "google.co.jp",
    "google.co.uk",
    "google.com.hk",
    "google.com.tw",
    "google.com.sg",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "googlevideo.com",
    "googleadservices.com",
    "googlesyndication.com",
    "googletagmanager.com",
    "google-analytics.com",
    "googledrive.com",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
    "yt3.ggpht.com",
    "ggpht.com",
    "gmail.com",
    "gvt1.com",
    "gvt2.com",
    "1e100.net",
    "appspot.com",
    "android.com",
    "chromium.org",
    "deepmind.com",
    "firebaseapp.com",
    "firebaseio.com",
    "web.app",
    "blogger.com",
    "blogspot.com",
    // AI & Developer platforms
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "anthropic.com",
    "claude.ai",
    "perplexity.ai",
    "x.ai",
    "grok.com",
    "cursor.sh",
    "cursor.com",
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
    "github.io",
    "github.dev",
    "gitlab.com",
    "bitbucket.org",
    "stackoverflow.com",
    "stackexchange.com",
    "sstatic.net",
    "huggingface.co",
    "hf.co",
    "docker.com",
    "docker.io",
    "npmjs.org",
    "npmjs.com",
    "pypi.org",
    "pythonhosted.org",
    "crates.io",
    "rust-lang.org",
    "go.dev",
    "golang.org",
    "pkg.go.dev",
    "k8s.io",
    "kubernetes.io",
    "vercel.com",
    "vercel.app",
    "netlify.com",
    "netlify.app",
    "heroku.com",
    "herokuapp.com",
    "cloudflare.com",
    "cloudflare-dns.com",
    "workers.dev",
    "pages.dev",
    "r2.dev",
    // Social & Messaging
    "x.com",
    "twitter.com",
    "twimg.com",
    "t.co",
    "facebook.com",
    "fbcdn.net",
    "fb.com",
    "messenger.com",
    "instagram.com",
    "cdninstagram.com",
    "threads.net",
    "whatsapp.com",
    "whatsapp.net",
    "telegram.org",
    "telegram.me",
    "t.me",
    "tdesktop.com",
    "telegra.ph",
    "discord.com",
    "discordapp.com",
    "discordapp.net",
    "discord.gg",
    "reddit.com",
    "redd.it",
    "redditmedia.com",
    "redditstatic.com",
    "line.me",
    "line-scdn.net",
    "kakao.com",
    "signal.org",
    "mastodon.social",
    "bsky.app",
    "bsky.social",
    "pinterest.com",
    "pinimg.com",
    "tumblr.com",
    "quora.com",
    "linkedin.com",
    "licdn.com",
    // Knowledge, Media & Streaming
    "wikipedia.org",
    "wikimedia.org",
    "wiktionary.org",
    "wikidata.org",
    "netflix.com",
    "nflxvideo.net",
    "nflximg.net",
    "nflxext.com",
    "nflxso.net",
    "spotify.com",
    "scdn.co",
    "twitch.tv",
    "ttvnw.net",
    "jtvnw.net",
    "disneyplus.com",
    "hulu.com",
    "hbomax.com",
    "max.com",
    "primevideo.com",
    "vimeo.com",
    "vimeocdn.com",
    "soundcloud.com",
    "sndcdn.com",
    "pixiv.net",
    "pximg.net",
    "nicovideo.jp",
    "nimg.jp",
    "dmm.co.jp",
    "dmm.com",
    "medium.com",
    "substack.com",
    "archive.org",
    // News & Search
    "bbc.com",
    "bbc.co.uk",
    "nytimes.com",
    "nyt.com",
    "wsj.com",
    "reuters.com",
    "bloomberg.com",
    "economist.com",
    "theguardian.com",
    "washingtonpost.com",
    "ft.com",
    "cnn.com",
    "apnews.com",
    "nhk.or.jp",
    "duckduckgo.com",
    "yahoo.com",
    "yimg.com",
    "brave.com",
    // Cloud, Productivity & Commerce
    "amazon.com",
    "amazon.co.jp",
    "amazonaws.com",
    "media-amazon.com",
    "cloudfront.net",
    "dropbox.com",
    "dropboxusercontent.com",
    "notion.so",
    "notion.site",
    "slack.com",
    "slack-edge.com",
    "figma.com",
    "canva.com",
    "zoom.us",
    "onedrive.live.com",
    "proton.me",
    "protonmail.com",
    "mega.nz",
    "digitalocean.com",
    "vultr.com",
    "linode.com",
    "oracle.com",
    "fastly.net",
    "akamaihd.net",
    "steam-chat.com",
    "steamcommunity.com",
    "steampowered.com",
    "epicgames.com",
    "ea.com",
    "battle.net",
    "twitchcdn.net",
    "pornhub.com",
    "xvideos.com",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_exact_and_subdomains_only_on_label_boundary() {
        let rules = DomainRules::builtin();
        assert_eq!(rules.classify("baidu.com"), DomainRuleClass::Direct);
        assert_eq!(rules.classify("www.baidu.com"), DomainRuleClass::Direct);
        assert_eq!(rules.classify("foo.cn"), DomainRuleClass::Direct);
        assert_eq!(rules.classify("api.github.com"), DomainRuleClass::Overseas);
        assert_eq!(rules.classify("youtube.com"), DomainRuleClass::Overseas);
        // Should not false-match suffix substring without dot boundary.
        assert_eq!(rules.classify("myyoutube.com"), DomainRuleClass::Unknown);
        assert_eq!(rules.classify("notcn"), DomainRuleClass::Unknown);
        // Specific CN exception under google.com should stay Direct.
        assert_eq!(rules.classify("dl.google.com"), DomainRuleClass::Direct);
    }

    #[test]
    fn identifies_bogus_and_non_public_ips() {
        assert!(is_bogus_or_non_public_ipv4(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(is_bogus_or_non_public_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_bogus_or_non_public_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_bogus_or_non_public_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(is_bogus_or_non_public_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_bogus_or_non_public_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_bogus_or_non_public_ipv4(Ipv4Addr::new(223, 5, 5, 5)));
        assert!(!is_bogus_or_non_public_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
    }
}
