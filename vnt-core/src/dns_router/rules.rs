use std::net::Ipv4Addr;

/// Memory-compact sorted domain set stored in two contiguous allocations
/// (`~1.5 MB` for 65,000+ domains, O(log N) binary search, MIPS-friendly).
#[derive(Clone, Debug, Default)]
pub struct CompactDomainSet {
    buf: Vec<u8>,
    /// Sorted `(offset, len)` slices into `buf`, deduplicated.
    entries: Vec<(u32, u16)>,
}

impl CompactDomainSet {
    pub fn from_strings(mut items: Vec<String>) -> Self {
        items.sort_unstable();
        items.dedup();
        let total_bytes: usize = items.iter().map(String::len).sum();
        let mut buf = Vec::with_capacity(total_bytes);
        let mut entries = Vec::with_capacity(items.len());
        for item in items {
            let Ok(off) = u32::try_from(buf.len()) else {
                break;
            };
            let Ok(len) = u16::try_from(item.len()) else {
                continue;
            };
            buf.extend_from_slice(item.as_bytes());
            entries.push((off, len));
        }
        Self { buf, entries }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn contains(&self, value: &str) -> bool {
        let needle = value.as_bytes();
        self.entries
            .binary_search_by(|&(off, len)| {
                let start = off as usize;
                let end = start + (len as usize);
                self.buf[start..end].cmp(needle)
            })
            .is_ok()
    }
}

/// Lightweight domain matcher supporting both suffix (`domain:`) and exact (`full:`) rules.
#[derive(Clone, Debug, Default)]
pub struct DomainSuffixSet {
    suffixes: CompactDomainSet,
    exact: CompactDomainSet,
}

impl DomainSuffixSet {
    pub fn from_iter<'a>(items: impl IntoIterator<Item = &'a str>) -> Self {
        let mut suffixes = Vec::new();
        let mut exact = Vec::new();
        for item in items {
            parse_rule_line_into(item, &mut suffixes, &mut exact);
        }
        Self {
            suffixes: CompactDomainSet::from_strings(suffixes),
            exact: CompactDomainSet::from_strings(exact),
        }
    }

    /// Parses plain-text Loyalsoldier `direct-list.txt` / `gfw.txt` / custom lists.
    pub fn from_rule_text(text: &str) -> Self {
        let mut suffixes = Vec::new();
        let mut exact = Vec::new();
        for line in text.lines() {
            parse_rule_line_into(line, &mut suffixes, &mut exact);
        }
        Self {
            suffixes: CompactDomainSet::from_strings(suffixes),
            exact: CompactDomainSet::from_strings(exact),
        }
    }

    pub fn len(&self) -> usize {
        self.suffixes.len() + self.exact.len()
    }

    pub fn is_empty(&self) -> bool {
        self.suffixes.is_empty() && self.exact.is_empty()
    }

    /// Returns `true` if `domain` matches an exact rule or equals/is a subdomain
    /// of any suffix rule. Expects lowercase domain (without trailing dot).
    pub fn matches(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.');
        if domain.is_empty() {
            return false;
        }
        if !self.exact.is_empty() && self.exact.contains(domain) {
            return true;
        }
        if self.suffixes.is_empty() {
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

fn parse_rule_line_into(raw: &str, suffixes: &mut Vec<String>, exact: &mut Vec<String>) {
    let line = raw.split('#').next().unwrap_or_default().trim();
    if line.is_empty() || line.starts_with("//") {
        return;
    }
    // Strip optional Loyalsoldier attribute tags like `@cn` or `@ads`.
    let token = line.split_whitespace().next().unwrap_or_default();
    if token.is_empty() {
        return;
    }
    if let Some(rest) = token.strip_prefix("full:") {
        if let Some(norm) = normalize_domain(rest) {
            exact.push(norm);
        }
    } else if let Some(rest) = token.strip_prefix("domain:") {
        if let Some(norm) = normalize_domain(rest) {
            suffixes.push(norm);
        }
    } else if token.starts_with("regexp:") || token.starts_with("keyword:") {
        // Unsupported regex/keyword rules are skipped to keep MIPS lookup O(log N) & tiny.
    } else if let Some(norm) = normalize_domain(token) {
        suffixes.push(norm);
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
    pub custom_direct: DomainSuffixSet,
    pub custom_overseas: DomainSuffixSet,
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
            custom_direct: DomainSuffixSet::default(),
            custom_overseas: DomainSuffixSet::default(),
            direct: DomainSuffixSet::from_iter(BUILTIN_DIRECT_DOMAINS.iter().copied()),
            overseas: DomainSuffixSet::from_iter(BUILTIN_OVERSEAS_DOMAINS.iter().copied()),
        }
    }

    pub fn with_custom(
        base_direct: DomainSuffixSet,
        base_overseas: DomainSuffixSet,
        custom_direct: &[String],
        custom_overseas: &[String],
    ) -> Self {
        Self {
            custom_direct: DomainSuffixSet::from_iter(custom_direct.iter().map(String::as_str)),
            custom_overseas: DomainSuffixSet::from_iter(custom_overseas.iter().map(String::as_str)),
            direct: base_direct,
            overseas: base_overseas,
        }
    }

    pub fn direct_count(&self) -> usize {
        self.custom_direct.len() + self.direct.len()
    }

    pub fn overseas_count(&self) -> usize {
        self.custom_overseas.len() + self.overseas.len()
    }

    /// Classifies a normalized lowercase domain:
    /// 1. User custom direct domains -> `Direct`
    /// 2. User custom overseas domains -> `Overseas`
    /// 3. Builtin / dynamic GeoSite direct domains -> `Direct`
    /// 4. Builtin / dynamic GeoSite overseas domains -> `Overseas`
    /// 5. Everything else -> `Unknown` (resolved via Stage 3 domestic probe + geoip:cn check)
    pub fn classify(&self, domain: &str) -> DomainRuleClass {
        if self.custom_direct.matches(domain) {
            return DomainRuleClass::Direct;
        }
        if self.custom_overseas.matches(domain) {
            return DomainRuleClass::Overseas;
        }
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
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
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

/// Curated compact domestic / CN-CDN domain list (`geosite:cn`, `apple-cn`, `google-cn`, etc.),
/// used immediately at startup and as fallback when dynamic GeoSite is disabled or unavailable.
pub(crate) const BUILTIN_DIRECT_DOMAINS: &[&str] = &[
    // China ccTLDs
    "cn",
    "xn--fiqs8s",
    "xn--fiqz9s",
    // Baidu
    "baidu.com",
    "bdimg.com",
    "bdstatic.com",
    "baidustatic.com",
    "baidubce.com",
    "bcebos.com",
    "bdydns.com",
    // Tencent & Tencent Cloud / WeChat / QQ CDNs
    "qq.com",
    "gtimg.com",
    "gtimg.cn",
    "idqqimg.com",
    "qpic.cn",
    "qlogo.cn",
    "url.cn",
    "weixin.qq.com",
    "wechat.com",
    "weixinbridge.com",
    "servicewechat.com",
    "tencent.com",
    "tencent-cloud.com",
    "tencent-cloud.net",
    "tencentcloudapi.com",
    "qcloud.com",
    "qcloudimg.com",
    "qcloudcdn.com",
    "myqcloud.com",
    "dnspod.net",
    "dnspod.com",
    "dnsv1.com",
    "cdntips.com",
    "cdntip.com",
    "spcdntip.com",
    "tdnsv6.com",
    // Alibaba & Aliyun
    "taobao.com",
    "tmall.com",
    "tbcdn.cn",
    "alibaba.com",
    "alicdn.com",
    "alicdns.com",
    "aliyun.com",
    "aliyuncs.com",
    "aliyundrive.com",
    "alipan.com",
    "alipay.com",
    "alipayobjects.com",
    "amap.com",
    "autonavi.com",
    "dingtalk.com",
    "youku.com",
    "mmstat.com",
    "tanx.com",
    "cainiao.com",
    "hichina.com",
    "ucweb.com",
    "kunluncan.com",
    // JD
    "jd.com",
    "360buy.com",
    "360buyimg.com",
    "jdcloud.com",
    "jdcdn.com",
    "jcloudstatic.com",
    // Bilibili
    "bilibili.com",
    "biliapi.net",
    "biliapi.com",
    "bilivideo.com",
    "bilivideo.cn",
    "hdslb.com",
    "hdslb.net",
    "acgvideo.com",
    // ByteDance & Volcano Engine
    "douyin.com",
    "douyinpic.com",
    "douyinvod.com",
    "bytedance.com",
    "bytedance.net",
    "byteimg.com",
    "bytetos.com",
    "bytedns.com",
    "volces.com",
    "volccdn.com",
    "snssdk.com",
    "pstatp.com",
    "ixigua.com",
    "toutiao.com",
    "feishu.cn",
    "feishu.net",
    "larkoffice.com",
    // Major domestic portals, cloud CDNs & utilities
    "zhihu.com",
    "zhimg.com",
    "weibo.com",
    "sinaimg.cn",
    "sina.com",
    "sohu.com",
    "163.com",
    "126.com",
    "126.net",
    "127.net",
    "netease.com",
    "netease.im",
    "mi.com",
    "mi-img.com",
    "xiaomi.com",
    "miui.com",
    "huawei.com",
    "huaweicloud.com",
    "hicloud.com",
    "dbankcdn.com",
    "meituan.com",
    "meituan.net",
    "dianping.com",
    "dpfile.com",
    "pinduoduo.com",
    "yangkeduo.com",
    "ctrip.com",
    "iqiyi.com",
    "qiyipic.com",
    "kuaishou.com",
    "xiaohongshu.com",
    "xhscdn.com",
    "xhscdn.net",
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
    "qiniucdn.com",
    "qiniudns.com",
    "qbox.me",
    "ksyun.com",
    "ksyungslb.com",
    "wscdns.com",
    "chinanetcenter.com",
    "chinamobile.com",
    "geetest.com",
    "umeng.com",
    "cnzz.com",
    "npmmirror.com",
    "bootcdn.net",
    "staticfile.org",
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
pub(crate) const BUILTIN_OVERSEAS_DOMAINS: &[&str] = &[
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
        assert_eq!(
            rules.classify("cloudcache.tencent-cloud.com"),
            DomainRuleClass::Direct
        );
        assert_eq!(
            rules.classify("main.qcloudimg.com"),
            DomainRuleClass::Direct
        );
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
    fn parses_loyalsoldier_rule_text_and_respects_custom_priority() {
        let direct_text = "# comment\nfull:exact.example.com\ndomain:cn-cdn.example\nregexp:^foo\n";
        let direct = DomainSuffixSet::from_rule_text(direct_text);
        assert!(direct.matches("exact.example.com"));
        assert!(!direct.matches("sub.exact.example.com"));
        assert!(direct.matches("cn-cdn.example"));
        assert!(direct.matches("a.b.cn-cdn.example"));

        let rules = DomainRules::with_custom(
            direct,
            DomainSuffixSet::from_iter(["github.com"]),
            &["custom.github.com".to_string()],
            &["overseas.cn-cdn.example".to_string()],
        );
        assert_eq!(rules.classify("custom.github.com"), DomainRuleClass::Direct);
        assert_eq!(
            rules.classify("overseas.cn-cdn.example"),
            DomainRuleClass::Overseas
        );
        assert_eq!(rules.classify("api.github.com"), DomainRuleClass::Overseas);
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
