/**
 * Cyber Security Awareness Platform — Heuristic Risk-Scoring Engine
 * 100% Client-Side:
 *  1. Website Link, URL & SMS/WhatsApp Risk Scorer
 *  2. UPI Deep-Link & QR Payload Analyzer
 *  3. Malicious APK & Android Permission Risk Analyzer
 *  4. Digital Arrest Call Verification Evaluator
 */
(function (global) {
  "use strict";

  var OFFICIAL_DOMAINS = [
    "onlinesbi.sbi",
    "sbi.co.in",
    "rbi.org.in",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "pnbindia.in",
    "canarabank.com",
    "cybercrime.gov.in",
    "uidai.gov.in",
    "incometax.gov.in",
    "epfindia.gov.in",
    "parivahan.gov.in",
    "indiapost.gov.in",
    "npci.org.in",
    "google.com",
    "microsoft.com",
    "apple.com",
    "amazon.in",
    "amazon.com",
    "flipkart.com",
    "paytm.com",
    "phonepe.com",
    "paypal.com",
    "whatsapp.com"
  ];

  var TYPOSQUAT_TARGETS = [
    { domain: "onlinesbi.sbi", sld: "onlinesbi", brand: "SBI" },
    { domain: "sbi.co.in", sld: "sbi", brand: "SBI" },
    { domain: "hdfcbank.com", sld: "hdfcbank", brand: "HDFC Bank" },
    { domain: "icicibank.com", sld: "icicibank", brand: "ICICI Bank" },
    { domain: "axisbank.com", sld: "axisbank", brand: "Axis Bank" },
    { domain: "kotak.com", sld: "kotak", brand: "Kotak Bank" },
    { domain: "rbi.org.in", sld: "rbi", brand: "RBI" },
    { domain: "paytm.com", sld: "paytm", brand: "Paytm" },
    { domain: "phonepe.com", sld: "phonepe", brand: "PhonePe" },
    { domain: "paypal.com", sld: "paypal", brand: "PayPal" },
    { domain: "amazon.in", sld: "amazon", brand: "Amazon" },
    { domain: "flipkart.com", sld: "flipkart", brand: "Flipkart" },
    { domain: "google.com", sld: "google", brand: "Google" },
    { domain: "microsoft.com", sld: "microsoft", brand: "Microsoft" },
    { domain: "incometax.gov.in", sld: "incometax", brand: "Income Tax" },
    { domain: "uidai.gov.in", sld: "uidai", brand: "UIDAI" },
    { domain: "indiapost.gov.in", sld: "indiapost", brand: "India Post" },
    { domain: "cybercrime.gov.in", sld: "cybercrime", brand: "Cybercrime Portal" }
  ];

  var SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "is.gd",
    "cutt.ly",
    "goo.gl",
    "shorturl.at",
    "ow.ly",
    "tiny.cc",
    "rebrand.ly",
    "bit.do",
    "t.ly",
    "v.gd"
  ];

  var DECEPTIVE_TLDS = [
    ".xyz",
    ".top",
    ".click",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".buzz",
    ".vip",
    ".club",
    ".work",
    ".zip",
    ".mov",
    ".icu",
    ".cfd",
    ".sbs",
    ".rest",
    ".loan",
    ".win",
    ".bid",
    ".ru",
    ".su",
    ".cam",
    ".monster"
  ];

  var DANGEROUS_EXTENSIONS = [
    ".apk",
    ".exe",
    ".bat",
    ".cmd",
    ".scr",
    ".vbs",
    ".hta",
    ".msi",
    ".iso",
    ".dmg",
    ".ps1"
  ];

  var BRAND_TOKENS = [
    "sbi",
    "hdfc",
    "icici",
    "axis",
    "kotak",
    "pnb",
    "canara",
    "rbi",
    "uidai",
    "aadhaar",
    "epfo",
    "parivahan",
    "indiapost",
    "incometax",
    "paytm",
    "phonepe",
    "gpay",
    "paypal",
    "amazon",
    "flipkart",
    "google",
    "microsoft",
    "apple",
    "whatsapp",
    "npci",
    "bhim"
  ];

  var KEYWORD_RULES = [
    {
      id: "cbi_impersonation",
      label: "CBI Impersonation",
      pattern: /\b(cbi|central bureau of investigation)\b/i,
      weight: 18,
      severity: "high"
    },
    {
      id: "agency_impersonation",
      label: "Law Enforcement / Agency Impersonation",
      pattern: /\b(customs|narcotics|ncb|trai|cyber\s*cell|enforcement directorate|mumbai\s*police|delhi\s*police|supreme\s*court|income\s*tax)\b/i,
      weight: 18,
      severity: "high"
    },
    {
      id: "digital_arrest",
      label: "Digital Arrest / Warrant Threat",
      pattern: /\b(digital\s*arrest|arrest\s*warrant|warrant|money\s*laundering|legal\s*seizure|court\s*notice|stay\s*on\s*video\s*call|skype\s*statement|non-bailable)\b/i,
      weight: 16,
      severity: "high"
    },
    {
      id: "kyc_lure",
      label: "KYC / Account Verification Lure",
      pattern: /\b(kyc|verify\s*account|account\s*blocked|account\s*frozen|sim\s*block|e-?challan|pan\s*update|otp\s*share|reactivate|reward\s*points|cashback\s*claim)\b/i,
      weight: 12,
      severity: "medium"
    },
    {
      id: "urgency_trigger",
      label: "Urgency Trigger",
      pattern: /\b(immediately|urgent|within\s*\d+\s*(hour|hr|minute|min)s?|last\s*warning|today\s*only|freeze|suspend(ed)?|legal\s*action)\b/i,
      weight: 10,
      severity: "high"
    },
    {
      id: "apk_mention",
      label: "Malicious APK / Executable Reference",
      pattern: /\b[\w-]+\.(?:apk|exe|bat|scr|msi)\b/i,
      weight: 28,
      severity: "high"
    }
  ];

  function levenshtein(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;
    var matrix = [];
    for (var i = 0; i <= b.length; i++) matrix[i] = [i];
    for (var j = 0; j <= a.length; j++) matrix[0][j] = j;
    for (var r = 1; r <= b.length; r++) {
      for (var c = 1; c <= a.length; c++) {
        var cost = b.charAt(r - 1) === a.charAt(c - 1) ? 0 : 1;
        matrix[r][c] = Math.min(
          matrix[r - 1][c] + 1,
          matrix[r][c - 1] + 1,
          matrix[r - 1][c - 1] + cost
        );
      }
    }
    return matrix[b.length][a.length];
  }

  function extractUrls(text) {
    if (!text) return [];
    var matches = text.match(
      /(?:https?|upi|javascript|data):\/\/[^\s"'<>]+|javascript:[^\s"'<>]+|data:[^\s"'<>]+|www\.[^\s"'<>]+|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:\/[^\s"'<>]*)?|\b(?:[a-z0-9-\u00a1-\uffff]+\.)+(?:xyz|top|click|tk|ml|ga|cf|gq|buzz|vip|club|work|zip|mov|icu|cfd|sbs|rest|loan|win|bid|ru|su|cam|monster|ly|gd|cc|gl|at|sbi|in|com|org|net|co|io|app|dev|edu|gov)(?::\d+)?(?:\/[^\s"'<>]*)?/gi
    );
    if (!matches) return [];
    var seen = {};
    var unique = [];
    matches.forEach(function (item) {
      var cleaned = item.replace(/[.,!?;:)'"]+$/, "");
      if (cleaned && !seen[cleaned]) {
        seen[cleaned] = true;
        unique.push(cleaned);
      }
    });
    return unique;
  }

  function isIpLikeHost(hostname) {
    if (!hostname) return false;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) return true;
    if (/^\[.*:.*\]$/.test(hostname)) return true; // IPv6 literal
    if (/^0x[0-9a-f]+$/i.test(hostname) || /^\d{8,12}$/.test(hostname)) return true; // Hex or decimal integer IP
    if (/^(?:0[0-7]+|0x[0-9a-f]+|\d+)(?:\.(?:0[0-7]+|0x[0-9a-f]+|\d+)){3}$/i.test(hostname)) return true;
    return false;
  }

  function getRegistrableParts(hostname) {
    var parts = hostname.split(".").filter(Boolean);
    if (parts.length <= 2) {
      return {
        subdomain: "",
        sld: parts[0] || "",
        root: parts.join(".")
      };
    }
    var lastTwo = parts.slice(-2).join(".");
    var multiPartTlds = ["co.in", "gov.in", "nic.in", "org.in", "ac.in", "co.uk", "org.uk", "com.au"];
    if (multiPartTlds.indexOf(lastTwo) !== -1 && parts.length >= 3) {
      return {
        subdomain: parts.slice(0, -3).join("."),
        sld: parts[parts.length - 3],
        root: parts.slice(-3).join(".")
      };
    }
    return {
      subdomain: parts.slice(0, -2).join("."),
      sld: parts[parts.length - 2],
      root: lastTwo
    };
  }

  function parseHost(rawUrl) {
    try {
      if (/^javascript:/i.test(rawUrl)) {
        return {
          scheme: "JAVASCRIPT",
          hostname: "(inline script)",
          protocol: "JAVASCRIPT",
          port: "",
          pathname: rawUrl.slice(0, 80),
          search: "",
          userinfo: "",
          tld: "N/A",
          raw: rawUrl
        };
      }
      if (/^data:/i.test(rawUrl)) {
        return {
          scheme: "DATA",
          hostname: "(data URI payload)",
          protocol: "DATA",
          port: "",
          pathname: rawUrl.slice(0, 80),
          search: "",
          userinfo: "",
          tld: "N/A",
          raw: rawUrl
        };
      }
      if (/^upi:\/\//i.test(rawUrl)) {
        var upiParsed = new URL(rawUrl);
        return {
          scheme: "UPI",
          hostname: upiParsed.hostname.toLowerCase() || "pay",
          protocol: "UPI",
          port: "",
          pathname: upiParsed.pathname,
          search: upiParsed.search,
          params: upiParsed.searchParams,
          userinfo: "",
          tld: "UPI",
          raw: rawUrl
        };
      }

      var normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : "https://" + rawUrl;
      var parsed = new URL(normalized);
      var hostname = parsed.hostname.toLowerCase();
      var hostParts = hostname.split(".");
      var tld = hostParts.length > 1 ? "." + hostParts[hostParts.length - 1] : "N/A";
      var userinfo = parsed.username ? parsed.username + (parsed.password ? ":***" : "") : "";

      return {
        scheme: parsed.protocol.replace(":", "").toUpperCase(),
        hostname: hostname,
        protocol: parsed.protocol.replace(":", "").toUpperCase(),
        port: parsed.port || "",
        pathname: parsed.pathname.toLowerCase(),
        search: parsed.search || "",
        params: parsed.searchParams,
        userinfo: userinfo,
        tld: tld,
        raw: rawUrl
      };
    } catch (e) {
      return null;
    }
  }

  function isOfficialHost(hostname) {
    if (!hostname) return false;
    if (hostname.indexOf("xn--") !== -1 || /[^\x00-\x7f]/.test(hostname)) {
      return false;
    }
    if (hostname.endsWith(".gov.in") || hostname.endsWith(".nic.in") || hostname.endsWith(".sbi")) {
      return true;
    }
    return OFFICIAL_DOMAINS.some(function (domain) {
      return hostname === domain || hostname.endsWith("." + domain);
    });
  }

  function inspectSingleUrl(rawUrl) {
    var parsed = parseHost(rawUrl);
    if (!parsed) return null;

    var score = 0;
    var flags = [];
    var urlRisks = [];
    var host = parsed.hostname;
    var official = false;

    if (parsed.protocol === "JAVASCRIPT" || parsed.protocol === "DATA") {
      score += 55;
      flags.push({ label: "Executable " + parsed.protocol + " URI Scheme", severity: "high", category: "URL" });
      urlRisks.push("Inline script/data execution");
      return {
        score: score,
        flags: flags,
        official: false,
        breakdown: {
          rawUrl: rawUrl,
          protocol: parsed.protocol,
          hostname: host,
          tld: parsed.tld,
          port: "",
          official: false,
          risks: urlRisks
        }
      };
    }

    if (parsed.protocol === "UPI") {
      var pa = (parsed.params.get("pa") || "").toLowerCase();
      var pn = parsed.params.get("pn") || "";
      var tn = parsed.params.get("tn") || "";
      var am = parsed.params.get("am") || "";
      var upiText = [pa, pn, tn].join(" ");
      var suspiciousUpi = /(refund|kyc|lottery|prize|cashback|cbi|customs|police|warrant|support|verify|claim)/i.test(upiText);
      if (suspiciousUpi) {
        score += 38;
        flags.push({ label: "Suspicious UPI Collect / Refund Lure (" + (pa || "UPI") + ")", severity: "high", category: "UPI" });
        urlRisks.push("Fraudulent UPI note/handle");
      } else {
        score += 14;
        flags.push({ label: "UPI Payment Deep Link (" + (pa || "UPI") + ")", severity: "medium", category: "UPI" });
        urlRisks.push("Verify payee before scanning/paying");
      }
      if (am) {
        urlRisks.push("Pre-filled amount: ₹" + am);
      }
      return {
        score: score,
        flags: flags,
        official: false,
        breakdown: {
          rawUrl: rawUrl,
          protocol: "UPI",
          hostname: pa || "upi://pay",
          tld: "UPI",
          port: "",
          official: false,
          risks: urlRisks
        }
      };
    }

    official = isOfficialHost(host);

    if (parsed.userinfo) {
      score += 34;
      flags.push({ label: "Authority '@' Spoofing (" + parsed.userinfo + "@...)", severity: "high", category: "URL" });
      urlRisks.push("Hidden real destination after '@'");
    }

    if (host.indexOf("xn--") !== -1 || /[^\x00-\x7f]/.test(rawUrl.split("/")[2] || "")) {
      score += 36;
      flags.push({ label: "IDN Homograph / Punycode Spoofing (" + host + ")", severity: "high", category: "URL" });
      urlRisks.push("Lookalike Unicode/Punycode domain");
    }

    if (isIpLikeHost(host)) {
      score += 34;
      flags.push({ label: "Raw / Obfuscated IP URL (" + host + ")", severity: "high", category: "URL" });
      urlRisks.push("IP-based host");
    }

    if (SHORTENERS.indexOf(host) !== -1) {
      score += 24;
      flags.push({ label: "URL Shortener (" + host + ")", severity: "high", category: "URL" });
      urlRisks.push("Masked redirect shortener");
    }

    DECEPTIVE_TLDS.forEach(function (tld) {
      if (host.endsWith(tld)) {
        score += 22;
        flags.push({ label: "High-Risk / Deceptive TLD (" + tld + ")", severity: "high", category: "URL" });
        urlRisks.push("High-risk TLD " + tld);
      }
    });

    if (!official) {
      var parts = getRegistrableParts(host);
      var labels = host.split(".").filter(Boolean);

      if (labels.length >= 4) {
        score += 12;
        flags.push({ label: "Excessive Subdomain Depth (" + labels.length + " levels)", severity: "medium", category: "URL" });
        urlRisks.push("Deep subdomain nesting");
      }

      var matchedBrand = false;
      BRAND_TOKENS.forEach(function (brand) {
        if (parts.subdomain && parts.subdomain.indexOf(brand) !== -1) {
          score += 26;
          matchedBrand = true;
          flags.push({ label: "Brand Masquerade in Subdomain (" + brand.toUpperCase() + ")", severity: "high", category: "URL" });
          urlRisks.push("Subdomain mimics " + brand.toUpperCase());
        } else if (host.indexOf(brand) !== -1) {
          score += 16;
          matchedBrand = true;
          flags.push({ label: "Lookalike Domain (" + brand.toUpperCase() + ")", severity: "high", category: "URL" });
          urlRisks.push("Impersonates " + brand.toUpperCase());
        }
      });

      if (!matchedBrand && parts.sld && parts.sld.length >= 3) {
        for (var t = 0; t < TYPOSQUAT_TARGETS.length; t++) {
          var target = TYPOSQUAT_TARGETS[t];
          if (host === target.domain || host.endsWith("." + target.domain)) continue;
          var dist = levenshtein(parts.sld, target.sld);
          if (dist > 0 && dist <= (target.sld.length <= 5 ? 1 : 2)) {
            score += 26;
            flags.push({
              label: "Typosquatting Near " + target.brand + " (" + parts.root + ")",
              severity: "high",
              category: "URL"
            });
            urlRisks.push("1–2 char typo of " + target.domain);
            break;
          }
        }
      }
    }

    if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
      score += 14;
      flags.push({ label: "Non-Standard Port (:" + parsed.port + ")", severity: "medium", category: "URL" });
      urlRisks.push("Port :" + parsed.port);
    }

    if (parsed.protocol === "HTTP" && !official) {
      score += 8;
      flags.push({ label: "Insecure HTTP Link (Unencrypted)", severity: "medium", category: "URL" });
      urlRisks.push("Unencrypted HTTP");
    }

    DANGEROUS_EXTENSIONS.forEach(function (ext) {
      if (parsed.pathname.endsWith(ext)) {
        score += 28;
        flags.push({ label: "Direct Executable / Payload Download (" + ext + ")", severity: "high", category: "URL" });
        urlRisks.push("Sideloadable " + ext + " file");
      }
    });

    if (!official && /\/(kyc|verify|login|signin|auth|unlock|refund|wallet|e-?challan|pan-?update|warrant)/i.test(parsed.pathname)) {
      score += 12;
      flags.push({ label: "Credential / KYC Lure Path", severity: "medium", category: "URL" });
      urlRisks.push("Sensitive path lure");
    }

    if (/(redirect|next|url|goto|return|target|dest)=https?/i.test(parsed.search)) {
      score += 16;
      flags.push({ label: "Open Redirect Parameter Detected", severity: "high", category: "URL" });
      urlRisks.push("Chained redirect query");
    }

    if (rawUrl.length > 115) {
      score += 8;
      flags.push({ label: "Abnormally Long Obfuscated URL (" + rawUrl.length + " chars)", severity: "medium", category: "URL" });
      urlRisks.push("Long URL (>115 chars)");
    }

    return {
      score: score,
      flags: flags,
      official: official,
      breakdown: {
        rawUrl: rawUrl,
        protocol: parsed.protocol,
        hostname: host,
        tld: parsed.tld,
        port: parsed.port,
        official: official,
        risks: urlRisks
      }
    };
  }

  function inspectUrls(text) {
    var urls = extractUrls(text);
    var score = 0;
    var flags = [];
    var matchedTokens = [];
    var safeTokens = [];
    var urlBreakdown = [];
    var hasOfficialOnly = urls.length > 0;

    urls.forEach(function (rawUrl) {
      var res = inspectSingleUrl(rawUrl);
      if (!res) return;

      score += res.score;
      flags = flags.concat(res.flags);
      urlBreakdown.push(res.breakdown);

      if (!res.official) {
        hasOfficialOnly = false;
      }

      if (res.official && res.breakdown.risks.length === 0) {
        safeTokens.push(rawUrl);
      } else {
        matchedTokens.push(rawUrl);
      }
    });

    return {
      urls: urls,
      score: score,
      flags: flags,
      matchedTokens: matchedTokens,
      safeTokens: safeTokens,
      urlBreakdown: urlBreakdown,
      hasOfficialOnly: hasOfficialOnly
    };
  }

  function weightKeywords(text) {
    var score = 0;
    var flags = [];
    var matchedTokens = [];

    KEYWORD_RULES.forEach(function (rule) {
      var match = text.match(rule.pattern);
      if (match) {
        score += rule.weight;
        flags.push({ label: rule.label, severity: rule.severity, category: "Keyword" });
        matchedTokens.push(match[0]);
      }
    });

    return {
      score: score,
      flags: flags,
      matchedTokens: matchedTokens
    };
  }

  function dedupeFlags(flags) {
    var seen = {};
    return flags.filter(function (flag) {
      if (seen[flag.label]) return false;
      seen[flag.label] = true;
      return true;
    });
  }

  function classifyThreat(totalScore, hasOfficialOnly, flagCount) {
    var clamped = Math.max(0, Math.min(100, Math.round(totalScore)));

    if (hasOfficialOnly && flagCount === 0) {
      clamped = Math.min(clamped, 8);
    }

    if (clamped >= 65) {
      return {
        score: clamped,
        level: "high",
        badge: "HIGH RISK ALERT",
        summary: "Strong phishing, domain spoofing, or malicious payload indicators detected."
      };
    }

    if (clamped >= 30) {
      return {
        score: clamped,
        level: "medium",
        badge: "MEDIUM RISK ALERT",
        summary: "Suspicious elements found. Verify independently before clicking or replying."
      };
    }

    return {
      score: clamped,
      level: "low",
      badge: "LOW RISK",
      summary: "No major heuristic scam triggers found, though stay vigilant."
    };
  }

  function getGuidance(level) {
    if (level === "high") {
      return [
        "Do NOT click links, install .apk/.exe files, or share OTPs/screen access.",
        "Disconnect immediately if coerced on a video call — real police/CBI never conduct 'digital arrests'.",
        "Report financial fraud or scam attempts immediately by dialing 1930 or visiting cybercrime.gov.in."
      ];
    }
    if (level === "medium") {
      return [
        "Do not open shortened, redirected, or unfamiliar links directly from SMS/WhatsApp.",
        "Verify the claim using the official bank app or official .gov.in / .sbi website.",
        "If pressured for urgent payment or verification, dial 1930 for guidance."
      ];
    }
    return [
      "Confirm the sender identity through an independent official helpline if money or credentials are involved.",
      "Keep Google Play Protect enabled and avoid sideloading apps from messaging apps."
    ];
  }

  function analyzeText(inputText) {
    var text = (inputText || "").trim();
    if (!text) {
      return {
        empty: true,
        score: 0,
        urlScore: 0,
        keywordScore: 0,
        level: "low",
        badge: "READY",
        summary: "Paste a website URL, SMS, or WhatsApp message above to run the pipeline.",
        flags: [],
        urlBreakdown: [],
        matchedTokens: [],
        safeTokens: [],
        guidance: getGuidance("low")
      };
    }

    var urlResult = inspectUrls(text);
    var keywordResult = weightKeywords(text);
    var combinedFlags = dedupeFlags(urlResult.flags.concat(keywordResult.flags));
    var combinedScore = urlResult.score + keywordResult.score;

    var classification = classifyThreat(
      combinedScore,
      urlResult.hasOfficialOnly,
      combinedFlags.length
    );

    if (combinedFlags.length === 0 && urlResult.hasOfficialOnly) {
      combinedFlags.push({ label: "Verified Official Domain Pattern", severity: "safe", category: "URL" });
    } else if (combinedFlags.length === 0) {
      combinedFlags.push({ label: "No Malicious Patterns Matched", severity: "safe", category: "General" });
    }

    return {
      empty: false,
      score: classification.score,
      urlScore: Math.min(100, urlResult.score),
      keywordScore: Math.min(100, keywordResult.score),
      level: classification.level,
      badge: classification.badge,
      summary: classification.summary,
      flags: combinedFlags,
      urlBreakdown: urlResult.urlBreakdown,
      matchedTokens: urlResult.matchedTokens.concat(keywordResult.matchedTokens),
      safeTokens: urlResult.safeTokens,
      guidance: getGuidance(classification.level)
    };
  }

  var APK_PERMISSION_WEIGHTS = {
    RECEIVE_SMS: { weight: 28, label: "Intercepts incoming OTP SMS (RECEIVE_SMS)" },
    READ_SMS: { weight: 24, label: "Reads stored banking/OTP messages (READ_SMS)" },
    BIND_ACCESSIBILITY_SERVICE: { weight: 30, label: "Full screen & tap takeover (Accessibility Service)" },
    REQUEST_INSTALL_PACKAGES: { weight: 16, label: "Silent secondary payload installation" },
    CALL_PHONE: { weight: 12, label: "Can forward calls or dial USSD codes" },
    SYSTEM_ALERT_WINDOW: { weight: 14, label: "Overlay screens to spoof bank login UI" }
  };

  function analyzeApk(fileName, permissions, sideloadedFromChat) {
    var name = (fileName || "").trim();
    var perms = permissions || [];
    var score = 0;
    var findings = [];

    if (!name && perms.length === 0 && !sideloadedFromChat) {
      return {
        score: 0,
        level: "low",
        badge: "READY",
        summary: "Enter an APK filename or select requested Android permissions.",
        findings: [],
        guidance: [
          "Only install banking, utility, and government apps from the official Google Play Store or Apple App Store."
        ]
      };
    }

    if (sideloadedFromChat) {
      score += 25;
      findings.push("Distributed via WhatsApp/Telegram/SMS instead of Play Store");
    }

    if (/\.apk$/i.test(name)) {
      score += 12;
      findings.push("Raw Android installer package (.apk)");
    }

    if (/(kyc|challan|rbi|sbi|hdfc|icici|aadhaar|pan|pmkisan|support|update|refund)/i.test(name)) {
      score += 20;
      findings.push("Filename mimics banking, KYC, or government services");
    }

    perms.forEach(function (perm) {
      var rule = APK_PERMISSION_WEIGHTS[perm];
      if (rule) {
        score += rule.weight;
        findings.push(rule.label);
      }
    });

    if ((perms.indexOf("RECEIVE_SMS") !== -1 || perms.indexOf("READ_SMS") !== -1) &&
        perms.indexOf("BIND_ACCESSIBILITY_SERVICE") !== -1) {
      score += 12;
      findings.push("Critical Trojan combo: SMS OTP theft + Accessibility takeover");
    }

    var clamped = Math.max(0, Math.min(100, score));
    var level = clamped >= 65 ? "high" : (clamped >= 30 ? "medium" : "low");
    var badge = level === "high" ? "TROJAN / OTP RISK" : (level === "medium" ? "SUSPICIOUS APK" : "LOW RISK");
    var summary = level === "high"
      ? "High probability of a banking/OTP-stealing Trojan APK. Do NOT install."
      : (level === "medium"
        ? "Elevated permission footprint. Verify publisher on Google Play before proceeding."
        : "Minimal risky indicators selected, though always verify app developer.");

    var guidance = level === "high"
      ? [
          "Delete the .apk file immediately without opening it.",
          "If already installed: Turn OFF mobile data/Wi-Fi, uninstall the app from Safe Mode, and change banking passwords from another device.",
          "Call 1930 immediately if any OTPs were read or unauthorized debits occurred."
        ]
      : [
          "Enable Google Play Protect scanning in Play Store settings.",
          "Never grant Accessibility Service or SMS permissions to unverified utility apps."
        ];

    return {
      score: clamped,
      level: level,
      badge: badge,
      summary: summary,
      findings: findings,
      guidance: guidance
    };
  }

  function evaluateDigitalArrest(checks) {
    var activeCount = 0;
    var redFlags = [];
    var labels = {
      videoAgency: "Caller claims to be CBI / Police / Customs / NCB over WhatsApp or Skype video",
      fakeWarrant: "Sent 'arrest warrant', 'FIR', or agency ID card inside chat",
      stayOnCall: "Ordered you to stay on video call and tell no one",
      moneyDemand: "Demanded fund transfer to 'RBI/Supreme Court escrow' for verification",
      urgencyFear: "Threatened immediate arrest or Aadhaar/SIM freeze within hours"
    };

    Object.keys(labels).forEach(function (key) {
      if (checks && checks[key]) {
        activeCount += 1;
        redFlags.push(labels[key]);
      }
    });

    if (activeCount >= 2 || (checks && (checks.moneyDemand || checks.stayOnCall))) {
      return {
        level: "high",
        badge: "CONFIRMED DIGITAL ARREST SCAM",
        headline: "HANG UP IMMEDIATELY — THIS IS A SCAM",
        summary: "Indian law enforcement agencies NEVER conduct arrests, interrogations, or bail/verification transfers over WhatsApp or Skype video calls.",
        redFlags: redFlags,
        actions: [
          "Disconnect the video/audio call right now and block the number.",
          "Do NOT transfer any money or share bank/OTP/Aadhaar details.",
          "Take screenshots of the caller number and chat for evidence.",
          "Dial 1930 or report at cybercrime.gov.in immediately."
        ]
      };
    }

    if (activeCount === 1) {
      return {
        level: "medium",
        badge: "HIGHLY SUSPICIOUS CALL",
        headline: "Verify Independently Before Continuing",
        summary: "One major coercion indicator is active. Real agencies issue written physical notices and never demand instant compliance over messaging apps.",
        redFlags: redFlags,
        actions: [
          "End the call and visit your nearest local police station or official agency portal directly.",
          "Dial 1930 if the caller threatens arrest or asks for money."
        ]
      };
    }

    return {
      level: "low",
      badge: "NO DIGITAL ARREST TRIGGERS SELECTED",
      headline: "Select any behavior happening on your call",
      summary: "Check the boxes above that match the caller's behavior for an instant scam verification.",
      redFlags: [],
      actions: [
        "Remember: 'Digital Arrest' does not exist under Indian law."
      ]
    };
  }

  global.CSAPAnalyzer = {
    analyzeText: analyzeText,
    inspectUrls: inspectUrls,
    extractUrls: extractUrls,
    weightKeywords: weightKeywords,
    analyzeApk: analyzeApk,
    evaluateDigitalArrest: evaluateDigitalArrest
  };
})(window);
