(function () {
  "use strict";

  var SAMPLES = {
    cbi: '"CBI Warrant Notice: Verify account at http://sbi-kyc-alert.xyz immediately"',
    spoof: "https://onlinesbi.sbi@xn--sbi-kyc-4ve.xyz/auth?redirect=http://192.168.1.9/update.apk",
    typosquat: "Urgent KYC Update: https://sbi.co.in.verify-pan.top/kyc-update or https://hdfcbnk.com/login",
    apk: "URGENT: Your e-Challan is overdue. Install RBI_KYC_Update.apk from http://192.168.45.12/rbi-app.apk within 2 hours to avoid SIM block.",
    shortener: "India Post Customs Hold: Illegal parcel seized under narcotics act. Pay clearance fee at https://bit.ly/customs-parcel-91 before legal seizure.",
    safe: "Verify official banking services at https://www.onlinesbi.sbi or report cyber fraud at https://cybercrime.gov.in"
  };

  var APK_SAMPLES = {
    sbi: {
      name: "SBI_KYC_Update.apk",
      sideloaded: true,
      perms: ["RECEIVE_SMS", "READ_SMS", "BIND_ACCESSIBILITY_SERVICE"]
    },
    challan: {
      name: "eChallan_Pay_v2.apk",
      sideloaded: true,
      perms: ["RECEIVE_SMS", "SYSTEM_ALERT_WINDOW", "CALL_PHONE"]
    },
    clean: {
      name: "Campus_Timetable_Notes",
      sideloaded: false,
      perms: []
    }
  };

  var QUIZ_SCENARIOS = [
    {
      text: "WhatsApp Message: 'CBI Narcotics Division: Your Aadhaar is linked to a seized FedEx parcel. Stay on Skype video call and do not inform family or face Digital Arrest.'",
      answer: "scam",
      explanation: "Scam! Indian agencies never conduct arrests, interrogations, or bail verification over Skype/WhatsApp video calls."
    },
    {
      text: "SMS: 'Dear Customer, your SBI YONO account is frozen today. Update PAN & KYC immediately at http://sbi-kyc-alert.xyz to avoid permanent block.'",
      answer: "scam",
      explanation: "Scam! Uses a deceptive .xyz domain, lookalike 'sbi' branding, insecure HTTP, and an urgency trigger."
    },
    {
      text: "WhatsApp Attachment: 'RTO Traffic Notice: Pending e-Challan ₹500. Download eChallan_Pay.apk and allow SMS & Accessibility permissions to pay.'",
      answer: "scam",
      explanation: "Scam! Trojanized .apk files sent via chat steal bank OTPs via RECEIVE_SMS and hijack screens via Accessibility Service."
    },
    {
      text: "Advisory SMS: 'Never share OTP, PIN, or CVV. Manage your account only through the official portal https://www.onlinesbi.sbi or official mobile banking app.'",
      answer: "safe",
      explanation: "Legitimate! Uses the verified official .sbi domain, asks for no sensitive info, and contains no urgency or coercion."
    },
    {
      text: "SMS: 'India Post Customs: Your international parcel is on hold. Pay ₹199 clearance fee within 2 hours via https://bit.ly/customs-parcel-91.'",
      answer: "scam",
      explanation: "Scam! Uses a shortened URL (bit.ly) paired with customs impersonation and a 2-hour urgency deadline."
    }
  ];

  var STORAGE_KEY = "csap_recent_scans_v1";

  // DOM References: Navigation & Tabs
  var navToggle = document.getElementById("navToggle");
  var primaryNav = document.getElementById("primaryNav");
  var toolTabs = document.querySelectorAll(".tool-tab");
  var toolPanels = document.querySelectorAll(".tool-panel");

  // DOM References: Scorer
  var form = document.getElementById("analyzerForm");
  var inputEl = document.getElementById("threatInput");
  var saveScanBtn = document.getElementById("saveScanBtn");
  var clearBtn = document.getElementById("clearInputBtn");
  var copyBtn = document.getElementById("copyReportBtn");
  var presetBtns = document.querySelectorAll(".preset-btn");
  var scanHistoryList = document.getElementById("scanHistoryList");
  var clearHistoryBtn = document.getElementById("clearHistoryBtn");

  var urlSubScore = document.getElementById("urlSubScore");
  var kwSubScore = document.getElementById("kwSubScore");
  var verdictBadge = document.getElementById("verdictBadge");
  var verdictSummary = document.getElementById("verdictSummary");
  var scoreReadout = document.getElementById("scoreReadout");
  var scoreProgress = document.getElementById("scoreProgress");
  var scoreBarFill = document.getElementById("scoreBarFill");
  var flagsList = document.getElementById("flagsList");
  var urlAnatomySection = document.getElementById("urlAnatomySection");
  var urlAnatomyList = document.getElementById("urlAnatomyList");
  var highlightedText = document.getElementById("highlightedText");
  var guidanceSteps = document.getElementById("guidanceSteps");

  var pipeSteps = [
    document.getElementById("pipeStep1"),
    document.getElementById("pipeStep2"),
    document.getElementById("pipeStep3")
  ];

  // DOM References: APK Checker
  var apkNameInput = document.getElementById("apkNameInput");
  var apkSideloaded = document.getElementById("apkSideloaded");
  var apkPermBoxes = document.querySelectorAll('input[name="apkPerm"]');
  var apkPresetBtns = document.querySelectorAll(".apk-preset-btn");
  var apkBadge = document.getElementById("apkBadge");
  var apkSummary = document.getElementById("apkSummary");
  var apkScoreReadout = document.getElementById("apkScoreReadout");
  var apkBarFill = document.getElementById("apkBarFill");
  var apkFindingsList = document.getElementById("apkFindingsList");
  var apkGuidanceList = document.getElementById("apkGuidanceList");

  // DOM References: Digital Arrest Verifier
  var arrestChecks = document.querySelectorAll(".arrest-check");
  var arrestBadge = document.getElementById("arrestBadge");
  var arrestHeadline = document.getElementById("arrestHeadline");
  var arrestSummary = document.getElementById("arrestSummary");
  var arrestActionsList = document.getElementById("arrestActionsList");

  // DOM References: Quiz
  var heroQuizBtn = document.getElementById("heroQuizBtn");
  var quizProgressLabel = document.getElementById("quizProgressLabel");
  var quizScoreLabel = document.getElementById("quizScoreLabel");
  var quizBody = document.getElementById("quizBody");
  var quizScenario = document.getElementById("quizScenario");
  var quizChoiceBtns = document.querySelectorAll(".quiz-choice");
  var quizFeedback = document.getElementById("quizFeedback");
  var quizFeedbackText = document.getElementById("quizFeedbackText");
  var quizNextBtn = document.getElementById("quizNextBtn");
  var quizComplete = document.getElementById("quizComplete");
  var quizFinalPercent = document.getElementById("quizFinalPercent");
  var quizFinalMessage = document.getElementById("quizFinalMessage");
  var quizRestartBtn = document.getElementById("quizRestartBtn");

  // DOM References: 1930 Modal & Toast
  var reportModal = document.getElementById("reportModal");
  var openReportNav = document.getElementById("openReportModalNav");
  var openReportFromScan = document.getElementById("openReportFromScanBtn");
  var openReportFooter = document.getElementById("openReportModalFooter");
  var closeReportModal = document.getElementById("closeReportModal");
  var repCategory = document.getElementById("repCategory");
  var repCaller = document.getElementById("repCaller");
  var repAmount = document.getElementById("repAmount");
  var repBank = document.getElementById("repBank");
  var repPreview = document.getElementById("repPreview");
  var copyModalReportBtn = document.getElementById("copyModalReportBtn");
  var downloadReportBtn = document.getElementById("downloadReportBtn");
  var toastNotice = document.getElementById("toastNotice");

  var lastAnalysis = null;
  var lastImageAnalysis = null;
  var currentImageFile = null;
  var currentPreviewUrl = null;
  var toastTimer = null;
  var quizState = { index: 0, correct: 0, answered: 0, locked: false };

  function showToast(msg) {
    if (!toastNotice) return;
    toastNotice.textContent = msg;
    toastNotice.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      toastNotice.hidden = true;
    }, 2400);
  }

  function copyTextToClipboard(text, successMsg) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        showToast(successMsg);
      }).catch(function () {
        fallbackCopy(text, successMsg);
      });
    } else {
      fallbackCopy(text, successMsg);
    }
  }

  function fallbackCopy(text, successMsg) {
    var temp = document.createElement("textarea");
    temp.value = text;
    temp.style.position = "fixed";
    temp.style.opacity = "0";
    document.body.appendChild(temp);
    temp.select();
    try {
      document.execCommand("copy");
      showToast(successMsg);
    } catch (e) {
      showToast("Select and copy the text manually.");
    }
    document.body.removeChild(temp);
  }

  function escapeHtml(str) {
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function escapeRegex(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function switchToolTab(tabName) {
    toolTabs.forEach(function (tab) {
      var isMatch = tab.getAttribute("data-tab") === tabName;
      tab.classList.toggle("active", isMatch);
      tab.setAttribute("aria-selected", String(isMatch));
    });

    toolPanels.forEach(function (panel) {
      var isMatch = panel.id === "tab-" + tabName;
      panel.classList.toggle("active", isMatch);
      panel.hidden = !isMatch;
    });
  }

  toolTabs.forEach(function (tab) {
    tab.addEventListener("click", function () {
      switchToolTab(tab.getAttribute("data-tab"));
    });
  });

  document.querySelectorAll("[data-jump-tab]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var target = btn.getAttribute("data-jump-tab");
      switchToolTab(target);
      var toolsSection = document.getElementById("tools");
      if (toolsSection) {
        toolsSection.scrollIntoView({ behavior: "smooth" });
      }
    });
  });

  if (heroQuizBtn) {
    heroQuizBtn.addEventListener("click", function () {
      switchToolTab("quiz");
      var toolsSection = document.getElementById("tools");
      if (toolsSection) {
        toolsSection.scrollIntoView({ behavior: "smooth" });
      }
    });
  }

  /* ---------------- TAB 1: SMS & LINK SCORER ---------------- */
  function buildHighlightedHtml(rawText, riskTokens, safeTokens) {
    if (!rawText.trim()) {
      return "<em>No input provided yet.</em>";
    }
    var safeText = escapeHtml(rawText);
    var tokenMap = {};
    var allTokens = [];

    (riskTokens || []).forEach(function (t) {
      if (!t) return;
      var esc = escapeHtml(t);
      if (!tokenMap[esc.toLowerCase()]) {
        tokenMap[esc.toLowerCase()] = "token-hit";
        allTokens.push(esc);
      }
    });

    (safeTokens || []).forEach(function (t) {
      if (!t) return;
      var esc = escapeHtml(t);
      if (!tokenMap[esc.toLowerCase()]) {
        tokenMap[esc.toLowerCase()] = "token-safe";
        allTokens.push(esc);
      }
    });

    if (allTokens.length === 0) {
      return safeText;
    }

    allTokens.sort(function (a, b) {
      return b.length - a.length;
    });

    var pattern = new RegExp(
      allTokens.map(function (t) { return escapeRegex(t); }).join("|"),
      "gi"
    );

    return safeText.replace(pattern, function (match) {
      var cls = tokenMap[match.toLowerCase()] || "token-hit";
      return '<mark class="' + cls + '">' + match + "</mark>";
    });
  }

  function renderUrlAnatomy(breakdown) {
    urlAnatomyList.innerHTML = "";
    if (!breakdown || breakdown.length === 0) {
      urlAnatomySection.hidden = true;
      return;
    }
    urlAnatomySection.hidden = false;
    breakdown.forEach(function (item) {
      var row = document.createElement("div");
      row.className = "url-anatomy-row";

      var hostEl = document.createElement("strong");
      hostEl.textContent = item.hostname;

      var meta = document.createElement("div");
      meta.className = "url-anatomy-meta";

      var tags = [
        item.protocol,
        "TLD: " + item.tld,
        item.official ? "Official Allowlist" : (item.risks.length ? item.risks.join(" • ") : "Unverified Domain")
      ];
      tags.forEach(function (tagText) {
        var span = document.createElement("span");
        span.className = "url-tag";
        span.textContent = tagText;
        meta.appendChild(span);
      });

      row.appendChild(hostEl);
      row.appendChild(meta);
      urlAnatomyList.appendChild(row);
    });
  }

  function renderAnalysis(result, rawText) {
    lastAnalysis = { result: result, rawText: rawText };

    urlSubScore.textContent = String(result.urlScore || 0);
    kwSubScore.textContent = String(result.keywordScore || 0);

    verdictBadge.textContent = result.badge;
    verdictBadge.className = "verdict-badge badge-" + result.level;
    verdictSummary.textContent = result.summary;

    scoreReadout.textContent = result.score + " / 100";
    scoreReadout.className = "score-readout score-" + result.level;

    scoreProgress.setAttribute("aria-valuenow", String(result.score));
    scoreBarFill.style.width = result.score + "%";
    scoreBarFill.className = "score-bar-fill fill-" + result.level;

    pipeSteps.forEach(function (step) {
      step.classList.toggle("active", !result.empty);
    });

    flagsList.innerHTML = "";
    if (result.flags.length === 0) {
      var emptyChip = document.createElement("span");
      emptyChip.className = "flag-chip flag-chip-safe";
      emptyChip.textContent = "Awaiting Input";
      flagsList.appendChild(emptyChip);
    } else {
      result.flags.forEach(function (flag) {
        var chip = document.createElement("span");
        chip.className = "flag-chip";
        if (flag.severity === "medium") chip.classList.add("flag-chip-medium");
        if (flag.severity === "safe") chip.classList.add("flag-chip-safe");
        chip.textContent = flag.label;
        flagsList.appendChild(chip);
      });
    }

    renderUrlAnatomy(result.urlBreakdown);
    highlightedText.innerHTML = buildHighlightedHtml(rawText, result.matchedTokens, result.safeTokens);

    guidanceSteps.innerHTML = "";
    result.guidance.forEach(function (stepText) {
      var li = document.createElement("li");
      li.textContent = stepText;
      guidanceSteps.appendChild(li);
    });
  }

  function runCurrentAnalysis() {
    var raw = inputEl.value;
    var result = window.CSAPAnalyzer.analyzeText(raw);
    renderAnalysis(result, raw);
  }

  function loadHistory() {
    try {
      var raw = localStorage.getItem(STORAGE_KEY);
      return raw ? JSON.parse(raw) : [];
    } catch (e) {
      return [];
    }
  }

  function saveHistory(items) {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(items.slice(0, 5)));
    } catch (e) {}
  }

  function renderHistory() {
    var items = loadHistory();
    scanHistoryList.innerHTML = "";
    if (items.length === 0) {
      var emptyLi = document.createElement("li");
      emptyLi.className = "history-empty";
      emptyLi.textContent = 'Click "Save Scan" to store checks in browser memory.';
      scanHistoryList.appendChild(emptyLi);
      return;
    }

    items.forEach(function (item) {
      var li = document.createElement("li");
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "history-item-btn";

      var snippet = document.createElement("span");
      snippet.className = "history-snippet";
      snippet.textContent = item.text;

      var score = document.createElement("span");
      score.className = "history-score score-" + item.level;
      score.textContent = item.score + "/100";

      btn.appendChild(snippet);
      btn.appendChild(score);
      btn.addEventListener("click", function () {
        inputEl.value = item.text;
        presetBtns.forEach(function (b) { b.classList.remove("active"); });
        runCurrentAnalysis();
      });

      li.appendChild(btn);
      scanHistoryList.appendChild(li);
    });
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    runCurrentAnalysis();
  });

  inputEl.addEventListener("input", function () {
    presetBtns.forEach(function (btn) { btn.classList.remove("active"); });
    runCurrentAnalysis();
  });

  presetBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var key = btn.getAttribute("data-sample");
      if (!SAMPLES[key]) return;
      presetBtns.forEach(function (b) { b.classList.remove("active"); });
      btn.classList.add("active");
      inputEl.value = SAMPLES[key];
      runCurrentAnalysis();
    });
  });

  saveScanBtn.addEventListener("click", function () {
    if (!lastAnalysis || lastAnalysis.result.empty) {
      showToast("Enter a message or URL first.");
      return;
    }
    var items = loadHistory();
    var text = lastAnalysis.rawText.trim();
    items = items.filter(function (item) { return item.text !== text; });
    items.unshift({
      text: text,
      score: lastAnalysis.result.score,
      level: lastAnalysis.result.level
    });
    saveHistory(items);
    renderHistory();
    showToast("Scan saved locally.");
  });

  clearHistoryBtn.addEventListener("click", function () {
    try { localStorage.removeItem(STORAGE_KEY); } catch (e) {}
    renderHistory();
    showToast("Local scan history cleared.");
  });

  clearBtn.addEventListener("click", function () {
    presetBtns.forEach(function (b) { b.classList.remove("active"); });
    inputEl.value = "";
    runCurrentAnalysis();
    inputEl.focus();
  });

  copyBtn.addEventListener("click", function () {
    if (!lastAnalysis || lastAnalysis.result.empty) return;
    var r = lastAnalysis.result;
    var flagLabels = r.flags.map(function (f) { return f.label; }).join(", ");
    var reportText =
      "Cyber Security Awareness Platform — Risk Assessment\n" +
      "Score: " + r.score + "/100 (" + r.badge + ")\n" +
      "Flags: " + flagLabels + "\n" +
      "Input: " + lastAnalysis.rawText.trim() + "\n" +
      "Report Cyber Fraud: Dial 1930 or https://cybercrime.gov.in";

    copyTextToClipboard(reportText, "Risk summary copied to clipboard.");
  });

  /* ---------------- TAB 2: IMAGE & QR FORENSICS ---------------- */
  var imageDropzone = document.getElementById("imageDropzone");
  var imageFileInput = document.getElementById("imageFileInput");
  var imageObservedText = document.getElementById("imageObservedText");
  var runOcrBtn = document.getElementById("runOcrBtn");
  var ocrStatusNote = document.getElementById("ocrStatusNote");
  var imgPresetBtns = document.querySelectorAll(".img-preset-btn");
  var imagePreviewStrip = document.getElementById("imagePreviewStrip");
  var imgMetaSummary = document.getElementById("imgMetaSummary");
  var viewOriginalBtn = document.getElementById("viewOriginalBtn");
  var viewElaBtn = document.getElementById("viewElaBtn");
  var imagePreviewEl = document.getElementById("imagePreviewEl");
  var imageElaCanvas = document.getElementById("imageElaCanvas");
  var elaCaption = document.getElementById("elaCaption");
  var imgBadge = document.getElementById("imgBadge");
  var imgSummary = document.getElementById("imgSummary");
  var imgScoreReadout = document.getElementById("imgScoreReadout");
  var imgBarFill = document.getElementById("imgBarFill");
  var imgSignatureGrid = document.getElementById("imgSignatureGrid");
  var imgFlagsList = document.getElementById("imgFlagsList");
  var imgUrlsSection = document.getElementById("imgUrlsSection");
  var imgUrlsList = document.getElementById("imgUrlsList");
  var imgMetadataSection = document.getElementById("imgMetadataSection");
  var imgMetadataList = document.getElementById("imgMetadataList");
  var imgGuidanceList = document.getElementById("imgGuidanceList");
  var copyImageReportBtn = document.getElementById("copyImageReportBtn");
  var openReportFromImageBtn = document.getElementById("openReportFromImageBtn");

  function setPreviewMode(mode) {
    var showEla = mode === "ela";
    viewOriginalBtn.classList.toggle("active", !showEla);
    viewElaBtn.classList.toggle("active", showEla);
    imagePreviewEl.hidden = showEla;
    imageElaCanvas.hidden = !showEla;
    elaCaption.textContent = showEla
      ? "ELA Tampering Map: Bright/colored edges reveal recompression differences (pasted stamps, edited amounts, or overlaid text)."
      : "Showing original image preview. Switch to ELA Tampering Map to inspect recompression anomalies.";
  }

  function formatBytes(bytes) {
    if (!bytes && bytes !== 0) return "0 B";
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(2) + " MB";
  }

  function renderImageResult(res) {
    lastImageAnalysis = res;
    imgBadge.textContent = res.badge;
    imgBadge.className = "verdict-badge badge-" + res.level;
    imgSummary.textContent = res.summary;
    imgScoreReadout.textContent = res.score + " / 100";
    imgScoreReadout.className = "score-readout score-" + res.level;
    imgBarFill.style.width = res.score + "%";
    imgBarFill.className = "score-bar-fill fill-" + res.level;

    var dims = res.dimensions && res.dimensions.width
      ? res.dimensions.width + "×" + res.dimensions.height
      : "N/A";
    imgMetaSummary.textContent = res.fileName + " • " + res.magicFormat + " • " + formatBytes(res.fileSize);

    imgSignatureGrid.innerHTML = "";
    var cells = [
      { label: "Magic Signature", val: res.magicFormat },
      { label: "Dimensions", val: dims },
      { label: "Trailing Bytes", val: res.trailingBytes > 0 ? res.trailingBytes + " B (!)" : "0 B (Clean)" },
      { label: "ELA Hotspot", val: res.elaStats && res.elaStats.ready ? res.elaStats.hotspotPct + "%" : "N/A" }
    ];
    cells.forEach(function (c) {
      var div = document.createElement("div");
      div.className = "sig-cell";
      var lbl = document.createElement("span");
      lbl.className = "sig-cell-label";
      lbl.textContent = c.label;
      var val = document.createElement("span");
      val.className = "sig-cell-val";
      val.textContent = c.val;
      div.appendChild(lbl);
      div.appendChild(val);
      imgSignatureGrid.appendChild(div);
    });

    imgFlagsList.innerHTML = "";
    res.flags.forEach(function (flag) {
      var chip = document.createElement("span");
      chip.className = "flag-chip";
      if (flag.severity === "medium") chip.classList.add("flag-chip-medium");
      if (flag.severity === "safe") chip.classList.add("flag-chip-safe");
      chip.textContent = flag.label;
      imgFlagsList.appendChild(chip);
    });

    imgUrlsList.innerHTML = "";
    if (res.urlBreakdown && res.urlBreakdown.length > 0) {
      imgUrlsSection.hidden = false;
      res.urlBreakdown.forEach(function (item) {
        var row = document.createElement("div");
        row.className = "url-anatomy-row";
        var hostEl = document.createElement("strong");
        hostEl.textContent = item.rawUrl;
        var meta = document.createElement("div");
        meta.className = "url-anatomy-meta";
        var tags = [
          item.protocol,
          item.official ? "Official Allowlist" : (item.risks.length ? item.risks.join(" • ") : "Unverified Domain")
        ];
        tags.forEach(function (tagText) {
          var span = document.createElement("span");
          span.className = "url-tag";
          span.textContent = tagText;
          meta.appendChild(span);
        });
        row.appendChild(hostEl);
        row.appendChild(meta);
        imgUrlsList.appendChild(row);
      });
    } else {
      imgUrlsSection.hidden = true;
    }

    imgMetadataList.innerHTML = "";
    if (res.metadataList && res.metadataList.length > 0) {
      imgMetadataSection.hidden = false;
      res.metadataList.forEach(function (item) {
        var row = document.createElement("div");
        row.className = "url-anatomy-row";
        var keyEl = document.createElement("strong");
        keyEl.textContent = item.key;
        var valEl = document.createElement("span");
        valEl.className = "url-tag";
        valEl.textContent = item.value.slice(0, 140);
        row.appendChild(keyEl);
        row.appendChild(valEl);
        imgMetadataList.appendChild(row);
      });
    } else {
      imgMetadataSection.hidden = true;
    }

    imgGuidanceList.innerHTML = "";
    res.guidance.forEach(function (stepText) {
      var li = document.createElement("li");
      li.textContent = stepText;
      imgGuidanceList.appendChild(li);
    });
  }

  function processImageFile(file) {
    if (!file || !window.CSAPImageAnalyzer) return;
    currentImageFile = file;

    if (currentPreviewUrl) {
      URL.revokeObjectURL(currentPreviewUrl);
      currentPreviewUrl = null;
    }
    currentPreviewUrl = URL.createObjectURL(file);
    imagePreviewEl.src = currentPreviewUrl;
    imagePreviewStrip.hidden = false;
    setPreviewMode("original");

    window.CSAPImageAnalyzer.analyzeImageFile(file, {
      observedText: imageObservedText.value,
      elaCanvas: imageElaCanvas
    }).then(function (res) {
      renderImageResult(res);
    });
  }

  if (imageDropzone && imageFileInput) {
    imageDropzone.addEventListener("click", function () {
      imageFileInput.click();
    });

    imageDropzone.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        imageFileInput.click();
      }
    });

    imageFileInput.addEventListener("change", function () {
      if (imageFileInput.files && imageFileInput.files[0]) {
        imgPresetBtns.forEach(function (b) { b.classList.remove("active"); });
        imageObservedText.value = "";
        processImageFile(imageFileInput.files[0]);
      }
    });

    ["dragenter", "dragover"].forEach(function (evtName) {
      imageDropzone.addEventListener(evtName, function (e) {
        e.preventDefault();
        imageDropzone.classList.add("dragover");
      });
    });

    ["dragleave", "drop"].forEach(function (evtName) {
      imageDropzone.addEventListener(evtName, function (e) {
        e.preventDefault();
        imageDropzone.classList.remove("dragover");
      });
    });

    imageDropzone.addEventListener("drop", function (e) {
      var files = e.dataTransfer && e.dataTransfer.files;
      if (files && files[0]) {
        imgPresetBtns.forEach(function (b) { b.classList.remove("active"); });
        imageObservedText.value = "";
        processImageFile(files[0]);
      }
    });
  }

  document.addEventListener("paste", function (e) {
    var items = e.clipboardData && e.clipboardData.items;
    if (!items) return;
    for (var i = 0; i < items.length; i++) {
      if (items[i].type && items[i].type.indexOf("image/") === 0) {
        var pastedFile = items[i].getAsFile();
        if (pastedFile) {
          switchToolTab("image");
          imgPresetBtns.forEach(function (b) { b.classList.remove("active"); });
          imageObservedText.value = "";
          processImageFile(pastedFile);
          showToast("Pasted image analyzed.");
          break;
        }
      }
    }
  });

  if (viewOriginalBtn && viewElaBtn) {
    viewOriginalBtn.addEventListener("click", function () { setPreviewMode("original"); });
    viewElaBtn.addEventListener("click", function () { setPreviewMode("ela"); });
  }

  if (imageObservedText) {
    imageObservedText.addEventListener("input", function () {
      if (currentImageFile) {
        processImageFile(currentImageFile);
      }
    });
  }

  imgPresetBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var sampleId = btn.getAttribute("data-img-sample");
      if (!window.CSAPImageAnalyzer) return;
      imgPresetBtns.forEach(function (b) { b.classList.remove("active"); });
      btn.classList.add("active");
      window.CSAPImageAnalyzer.createSampleImageFile(sampleId).then(function (bundle) {
        imageObservedText.value = bundle.observedText || "";
        processImageFile(bundle.file);
      });
    });
  });

  function loadTesseractScript() {
    if (window.Tesseract) return Promise.resolve(window.Tesseract);
    return new Promise(function (resolve, reject) {
      var script = document.createElement("script");
      script.src = "https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.min.js";
      script.async = true;
      script.onload = function () {
        if (window.Tesseract) resolve(window.Tesseract);
        else reject(new Error("OCR engine unavailable"));
      };
      script.onerror = function () {
        reject(new Error("Offline or CDN blocked"));
      };
      document.head.appendChild(script);
    });
  }

  if (runOcrBtn) {
    runOcrBtn.addEventListener("click", function () {
      if (!currentImageFile) {
        showToast("Upload or select an image first.");
        return;
      }
      if (currentImageFile.type === "image/svg+xml") {
        ocrStatusNote.textContent = "SVG text is already scanned directly from XML markup.";
        return;
      }
      ocrStatusNote.textContent = "Loading browser OCR engine (Tesseract.js)...";
      runOcrBtn.disabled = true;
      loadTesseractScript()
        .then(function (Tesseract) {
          ocrStatusNote.textContent = "Running OCR text extraction locally in browser...";
          return Tesseract.recognize(currentImageFile, "eng");
        })
        .then(function (result) {
          var text = (result && result.data && result.data.text ? result.data.text : "").trim();
          if (text) {
            imageObservedText.value = text;
            ocrStatusNote.textContent = "OCR extracted " + text.length + " characters and cross-checked against risk rules.";
            processImageFile(currentImageFile);
          } else {
            ocrStatusNote.textContent = "OCR completed, no clear readable text detected.";
          }
        })
        .catch(function () {
          ocrStatusNote.textContent = "Browser OCR requires internet access to fetch Tesseract.js; binary, metadata, QR & ELA scans still work 100% offline. You can also type/paste screenshot text above.";
        })
        .finally(function () {
          runOcrBtn.disabled = false;
        });
    });
  }

  if (copyImageReportBtn) {
    copyImageReportBtn.addEventListener("click", function () {
      if (!lastImageAnalysis) return;
      var r = lastImageAnalysis;
      var flags = r.flags.map(function (f) { return f.label; }).join(", ");
      var report =
        "Cyber Security Awareness Platform — Image Risk Assessment\n" +
        "File: " + r.fileName + " (" + r.magicFormat + ", " + formatBytes(r.fileSize) + ")\n" +
        "Score: " + r.score + "/100 (" + r.badge + ")\n" +
        "Flags: " + flags + "\n" +
        "Extracted URLs: " + (r.extractedUrls.length ? r.extractedUrls.join(", ") : "None") + "\n" +
        "Report Cyber Fraud: Dial 1930 or https://cybercrime.gov.in";
      copyTextToClipboard(report, "Image risk summary copied.");
    });
  }

  if (openReportFromImageBtn) {
    openReportFromImageBtn.addEventListener("click", openReportModal);
  }

  /* ---------------- TAB 3: APK CHECKER ---------------- */
  function runApkCheck() {
    var selectedPerms = [];
    apkPermBoxes.forEach(function (box) {
      if (box.checked) selectedPerms.push(box.value);
    });

    var res = window.CSAPAnalyzer.analyzeApk(
      apkNameInput.value,
      selectedPerms,
      apkSideloaded.checked
    );

    apkBadge.textContent = res.badge;
    apkBadge.className = "verdict-badge badge-" + res.level;
    apkSummary.textContent = res.summary;
    apkScoreReadout.textContent = res.score + " / 100";
    apkScoreReadout.className = "score-readout score-" + res.level;
    apkBarFill.style.width = res.score + "%";
    apkBarFill.className = "score-bar-fill fill-" + res.level;

    apkFindingsList.innerHTML = "";
    if (res.findings.length === 0) {
      var liEmpty = document.createElement("li");
      liEmpty.textContent = "No high-risk Android permissions or sideload flags detected.";
      apkFindingsList.appendChild(liEmpty);
    } else {
      res.findings.forEach(function (f) {
        var li = document.createElement("li");
        li.textContent = f;
        apkFindingsList.appendChild(li);
      });
    }

    apkGuidanceList.innerHTML = "";
    res.guidance.forEach(function (g) {
      var li = document.createElement("li");
      li.textContent = g;
      apkGuidanceList.appendChild(li);
    });
  }

  apkNameInput.addEventListener("input", runApkCheck);
  apkSideloaded.addEventListener("change", runApkCheck);
  apkPermBoxes.forEach(function (box) {
    box.addEventListener("change", runApkCheck);
  });

  apkPresetBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var key = btn.getAttribute("data-apk-sample");
      var preset = APK_SAMPLES[key];
      if (!preset) return;
      apkPresetBtns.forEach(function (b) { b.classList.remove("active"); });
      btn.classList.add("active");
      apkNameInput.value = preset.name;
      apkSideloaded.checked = preset.sideloaded;
      apkPermBoxes.forEach(function (box) {
        box.checked = preset.perms.indexOf(box.value) !== -1;
      });
      runApkCheck();
    });
  });

  /* ---------------- TAB 3: DIGITAL ARREST CALL VERIFIER ---------------- */
  function runArrestCheck() {
    var checks = {};
    arrestChecks.forEach(function (box) {
      checks[box.getAttribute("data-key")] = box.checked;
    });

    var res = window.CSAPAnalyzer.evaluateDigitalArrest(checks);
    arrestBadge.textContent = res.badge;
    arrestBadge.className = "verdict-badge badge-" + res.level;
    arrestHeadline.textContent = res.headline;
    arrestHeadline.className = "arrest-headline " + (res.level === "high" ? "text-red" : "text-cobalt");
    arrestSummary.textContent = res.summary;

    arrestActionsList.innerHTML = "";
    res.actions.forEach(function (act) {
      var li = document.createElement("li");
      li.textContent = act;
      arrestActionsList.appendChild(li);
    });
  }

  arrestChecks.forEach(function (box) {
    box.addEventListener("change", runArrestCheck);
  });

  /* ---------------- TAB 4: USER ACCURACY TEST ---------------- */
  function renderQuizQuestion() {
    var q = QUIZ_SCENARIOS[quizState.index];
    quizBody.hidden = false;
    quizComplete.hidden = true;
    quizFeedback.hidden = true;
    quizState.locked = false;

    quizProgressLabel.textContent = "Question " + (quizState.index + 1) + " of " + QUIZ_SCENARIOS.length;
    quizScoreLabel.textContent = "Score: " + quizState.correct + " / " + quizState.answered;
    quizScenario.textContent = q.text;
  }

  quizChoiceBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      if (quizState.locked) return;
      quizState.locked = true;
      quizState.answered += 1;

      var choice = btn.getAttribute("data-choice");
      var q = QUIZ_SCENARIOS[quizState.index];
      var isCorrect = choice === q.answer;
      if (isCorrect) quizState.correct += 1;

      quizScoreLabel.textContent = "Score: " + quizState.correct + " / " + quizState.answered;
      quizFeedbackText.innerHTML = (isCorrect ? "<strong>Correct!</strong> " : "<strong>Incorrect.</strong> ") + escapeHtml(q.explanation);
      quizFeedback.hidden = false;
      quizNextBtn.textContent = quizState.index === QUIZ_SCENARIOS.length - 1 ? "View Final Accuracy →" : "Next Scenario →";
    });
  });

  quizNextBtn.addEventListener("click", function () {
    if (quizState.index < QUIZ_SCENARIOS.length - 1) {
      quizState.index += 1;
      renderQuizQuestion();
    } else {
      quizBody.hidden = true;
      quizComplete.hidden = false;
      var pct = Math.round((quizState.correct / QUIZ_SCENARIOS.length) * 100);
      quizFinalPercent.textContent = pct + "% Accuracy";
      quizFinalMessage.textContent =
        "You correctly identified " + quizState.correct + " out of " + QUIZ_SCENARIOS.length + " real-world cyber threat scenarios.";
    }
  });

  quizRestartBtn.addEventListener("click", function () {
    quizState = { index: 0, correct: 0, answered: 0, locked: false };
    renderQuizQuestion();
  });

  /* ---------------- 1930 REPORT MODAL ---------------- */
  function updateReportPreview() {
    var imageTabActive = document.getElementById("tab-image") && !document.getElementById("tab-image").hidden;
    var scanInput = lastAnalysis && !lastAnalysis.result.empty ? lastAnalysis.rawText.trim() : "N/A";
    var scoreLine = lastAnalysis && !lastAnalysis.result.empty
      ? lastAnalysis.result.score + "/100 (" + lastAnalysis.result.badge + ")"
      : "Manual Report";
    var flagsLine = lastAnalysis && !lastAnalysis.result.empty
      ? lastAnalysis.result.flags.map(function (f) { return f.label; }).join(", ")
      : "None";

    if (imageTabActive && lastImageAnalysis) {
      scanInput = "Image: " + lastImageAnalysis.fileName + " (" + lastImageAnalysis.magicFormat + ")" +
        (lastImageAnalysis.extractedUrls.length ? " | URLs: " + lastImageAnalysis.extractedUrls.join(", ") : "");
      scoreLine = lastImageAnalysis.score + "/100 (" + lastImageAnalysis.badge + ")";
      flagsLine = lastImageAnalysis.flags.map(function (f) { return f.label; }).join(", ");
    }

    repPreview.value =
      "NATIONAL CYBERCRIME REPORTING HELPLINE (1930 / cybercrime.gov.in)\n" +
      "Generated: " + new Date().toLocaleString() + "\n" +
      "Category: " + repCategory.value + "\n" +
      "Scammer Phone/Handle: " + (repCaller.value.trim() || "Not provided") + "\n" +
      "Amount at Risk: " + (repAmount.value.trim() || "₹0 (Attempted)") + "\n" +
      "Bank/UPI Reference: " + (repBank.value.trim() || "N/A") + "\n" +
      "Automated Risk Score: " + scoreLine + "\n" +
      "Detected Indicators: " + flagsLine + "\n" +
      "Evidence / URL / File: " + scanInput;
  }

  function openReportModal() {
    updateReportPreview();
    reportModal.hidden = false;
    reportModal.setAttribute("aria-hidden", "false");
  }

  function closeModal() {
    reportModal.hidden = true;
    reportModal.setAttribute("aria-hidden", "true");
  }

  [openReportNav, openReportFromScan, openReportFooter].forEach(function (btn) {
    if (btn) btn.addEventListener("click", openReportModal);
  });

  closeReportModal.addEventListener("click", closeModal);
  reportModal.addEventListener("click", function (event) {
    if (event.target === reportModal) closeModal();
  });

  [repCategory, repCaller, repAmount, repBank].forEach(function (el) {
    el.addEventListener("input", updateReportPreview);
    el.addEventListener("change", updateReportPreview);
  });

  copyModalReportBtn.addEventListener("click", function () {
    copyTextToClipboard(repPreview.value, "1930 Incident Report copied.");
  });

  downloadReportBtn.addEventListener("click", function () {
    var blob = new Blob([repPreview.value], { type: "text/plain;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = "cybercrime-1930-report.txt";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast("Downloaded cybercrime-1930-report.txt");
  });

  /* ---------------- MOBILE NAV ---------------- */
  if (navToggle && primaryNav) {
    navToggle.addEventListener("click", function () {
      var isOpen = primaryNav.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", String(isOpen));
    });

    primaryNav.querySelectorAll("a, button").forEach(function (item) {
      item.addEventListener("click", function () {
        primaryNav.classList.remove("open");
        navToggle.setAttribute("aria-expanded", "false");
      });
    });
  }

  // Initial Renders
  runCurrentAnalysis();
  renderHistory();
  if (window.CSAPImageAnalyzer) {
    window.CSAPImageAnalyzer.createSampleImageFile("fake_warrant").then(function (bundle) {
      if (imageObservedText) imageObservedText.value = bundle.observedText || "";
      processImageFile(bundle.file);
    });
  }
  runApkCheck();
  runArrestCheck();
  renderQuizQuestion();
})();
