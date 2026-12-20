(() => {
  const SNIPPETS = {
    claude: `claude mcp add --transport http breachwatch https://identity-breach-response.org/mcp`,
    cursor: JSON.stringify({
      mcpServers: { breachwatch: { url: "https://identity-breach-response.org/mcp" } }
    }, null, 2),
    desktop: JSON.stringify({
      mcpServers: {
        breachwatch: {
          command: "npx",
          args: ["-y", "mcp-remote", "https://identity-breach-response.org/mcp"]
        }
      }
    }, null, 2),
    curl: `curl -sS https://identity-breach-response.org/mcp \\
  -H "Content-Type: application/json" \\
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bw_prospect_dossier","arguments":{"demo":true,"msp_brand_name":"Apex Cyber MSP"}}}'`
  };

  const mcpCode = document.getElementById("mcp-code");
  let activeMcpTab = "claude";
  function setMcpTab(key) {
    activeMcpTab = key;
    if (mcpCode) mcpCode.textContent = SNIPPETS[key];
    document.querySelectorAll(".mcp-tab-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === key));
  }
  document.querySelectorAll(".mcp-tab-btn").forEach(b => b.addEventListener("click", () => setMcpTab(b.dataset.tab)));
  setMcpTab("claude");

  const copyBtn = document.getElementById("mcp-copy");
  if (copyBtn) {
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(SNIPPETS[activeMcpTab]);
        copyBtn.textContent = "Copied";
        setTimeout(() => { copyBtn.textContent = "Copy snippet"; }, 1600);
      } catch (_) {}
    });
  }

  const form = document.getElementById("bw-form");
  const fDomain = document.getElementById("f-domain");
  const fBrand = document.getElementById("f-brand");
  const fContact = document.getElementById("f-contact");
  const fStack = document.getElementById("f-stack");
  const submitBtn = document.getElementById("bw-submit");
  const statusEl = document.getElementById("bw-status");
  const resultBox = document.getElementById("bw-result");
  const banner = document.getElementById("bw-banner");
  const gradeEl = document.getElementById("bw-grade");
  const titleEl = document.getElementById("bw-verdict-title");
  const hookEl = document.getElementById("bw-hook");
  const brandFootEl = document.getElementById("bw-brand-foot");
  const findingsEl = document.getElementById("bw-findings");
  const verifyStatus = document.getElementById("bw-verify-status");

  let lastData = null;

  function el(tag, text, cls) {
    const n = document.createElement(tag);
    if (text !== undefined && text !== null) n.textContent = String(text);
    if (cls) n.className = cls;
    return n;
  }

  function setOutTab(name) {
    document.querySelectorAll(".out-tab-btn").forEach(b => b.classList.toggle("active", b.dataset.out === name));
    document.querySelectorAll(".out-pane").forEach(p => { p.hidden = p.id !== ("pane-" + name); });
  }
  document.querySelectorAll(".out-tab-btn").forEach(b => b.addEventListener("click", () => setOutTab(b.dataset.out)));

  function renderDossier(d) {
    lastData = d;
    const verdictCls = d.bec_verdict === "HARDENED" ? "v-HARDENED"
      : d.bec_verdict === "PARTIAL_PROTECTION" ? "v-PARTIAL" : "v-CRITICAL";
    banner.className = "verdict-banner " + verdictCls;
    gradeEl.textContent = d.grade;
    const demoTag = d.is_synthetic_demo ? "[SYNTHETIC DEMO] " : "";
    const headerBrand = d.msp_branding?.brand_name ? `${d.msp_branding.brand_name} · ` : "";
    titleEl.textContent = `${demoTag}${headerBrand}${d.domain} (${d.bec_verdict.replaceAll("_", " ")} · ${d.exposure_score}/100)`;
    hookEl.textContent = d.executive_sales_hook;
    brandFootEl.textContent = d.msp_branding?.footer_notice || "";

    findingsEl.replaceChildren();
    if (d.findings && d.findings.length) {
      for (const f of d.findings) {
        const row = el("div", "", "finding-item");
        row.append(el("div", `[${f.category}] ${f.detail}`), el("span", `${f.code} (-${f.penalty})`, "finding-code sev-" + f.severity));
        findingsEl.append(row);
      }
    } else {
      const row = el("div", "", "finding-item");
      row.append(el("div", "No critical BEC or external exposure gaps detected."), el("span", "hardened", "finding-code sev-ok"));
      findingsEl.append(row);
    }

    // Pane 1: BEC & Email Auth cards
    const emailGrid = document.getElementById("email-cards");
    emailGrid.replaceChildren();
    const em = d.email_security || {};
    function addCard(parent, t, v, s) {
      const c = el("div", "", "chk-card");
      c.append(el("div", t, "chk-title"), el("div", v, "chk-val"));
      if (s) c.append(el("div", s, "chk-sub"));
      parent.append(c);
    }
    addCard(emailGrid, "DMARC Policy", (em.dmarc?.status || "unknown").replaceAll("_", " "),
      em.dmarc?.record ? `p=${em.dmarc.policy || "n/a"} · sp=${em.dmarc.subdomain_policy || "unset"} · pct=${em.dmarc.pct ?? "n/a"}%` : "No _dmarc TXT record");
    addCard(emailGrid, "SPF (RFC 7208)", (em.spf?.status || "unknown").toUpperCase(),
      `DNS lookups: ${em.spf?.dns_lookups ?? 0}/10 · Void: ${em.spf?.void_lookups ?? 0}/2 · Qualifier: ${em.spf?.all_qualifier || "none"}`);
    addCard(emailGrid, "DKIM Spot-Check", (em.dkim_spot_check || "unknown").replaceAll("_", " "),
      em.dkim_selectors_found?.length ? `Found: ${em.dkim_selectors_found.join(", ")}` : "Not detected in common selectors (custom selector may exist)");
    addCard(emailGrid, "MTA-STS & TLS-RPT", `MTA-STS: ${em.mta_sts_present ? "Yes" : "No"} · TLS-RPT: ${em.tls_rpt_present ? "Yes" : "No"}`,
      `BIMI: ${em.bimi_present ? "Present" : "Not published"} · MX count: ${(em.mx_hosts || []).length}`);

    // Pane 2: Attack Surface & CISA KEV
    const surfGrid = document.getElementById("surface-cards");
    surfGrid.replaceChildren();
    const att = d.attack_surface || {};
    addCard(surfGrid, "TLS 443 Posture", att.tls?.status || "unknown",
      att.tls?.issuer ? `${att.tls.issuer} · ${att.tls.days_remaining ?? "?"} days left (${att.tls.tls_version || ""})` : "Port 443 observation");
    addCard(surfGrid, "Shadow CT Subdomains", `${(att.shadow_risk_subdomains || []).length} high-risk observed`,
      att.shadow_risk_subdomains?.length ? att.shadow_risk_subdomains.slice(0, 5).join(", ") : (d.evidence_gaps?.includes("ct_unavailable") ? "CT query timed out (1.2s cap)" : "No high-risk prefixes observed"));
    const kev = d.cisa_kev || {};
    addCard(surfGrid, "CISA KEV Advisories", `${(kev.stack_advisories_unconfirmed || []).length} unconfirmed match(es)`,
      kev.ransomware_linked_count ? `${kev.ransomware_linked_count} known ransomware-linked CVE(s) (verify patch status)` : (kev.cloud_mx_note || `Catalog ${kev.catalog_version || "live"} (${kev.catalog_count || 0} CVEs)`));

    const kevBody = document.getElementById("kev-tbody");
    kevBody.replaceChildren();
    const advs = kev.stack_advisories_unconfirmed || [];
    if (!advs.length) {
      const tr = el("tr");
      const td = el("td", "No CISA KEV stack advisories matched (add self-hosted appliance keywords like fortinet, ivanti, citrix to screen).");
      td.colSpan = 4;
      tr.append(td);
      kevBody.append(tr);
    } else {
      for (const a of advs) {
        const tr = el("tr");
        tr.append(
          el("td", a.cve_id, "mono-cell"),
          el("td", `${a.vendor} ${a.product}`),
          el("td", a.known_ransomware_use === "Known" ? "Ransomware: KNOWN" : a.known_ransomware_use),
          el("td", `${a.vulnerability_name} (unconfirmed: verify if self-hosted)`)
        );
        kevBody.append(tr);
      }
    }

    // Pane 3: Copy-Paste DNS Remediations
    const remWrap = document.getElementById("remediation-list");
    remWrap.replaceChildren();
    const fixes = d.remediation_dns || [];
    if (!fixes.length) {
      remWrap.append(el("p", "No DNS remediation changes required; email authentication controls are enforced.", "status-msg"));
    } else {
      for (const fx of fixes) {
        const card = el("div", "", "rem-card");
        card.append(el("div", `${fx.control} (${fx.type} @ ${fx.host})`, "rem-title"));
        card.append(el("pre", fx.recommended_value, "code-box"));
        card.append(el("div", fx.note, "chk-sub"));
        remWrap.append(card);
      }
    }

    // Pane 4: Signed Receipt
    const rcpt = d.signed_receipt || {};
    document.getElementById("receipt-meta").textContent =
      `Receipt ID: ${rcpt.receipt_id} · Mode: ${rcpt.mode} · Key ID: ${rcpt.kid} · Issued: ${rcpt.issued_at_utc}`;
    document.getElementById("receipt-json").textContent = JSON.stringify(rcpt, null, 2);
    verifyStatus.textContent = "";

    setOutTab("email");
    resultBox.hidden = false;
  }

  async function runDossier(payload) {
    submitBtn.disabled = true;
    statusEl.textContent = payload.demo
      ? "Loading synthetic MSP prospect risk dossier..."
      : "Running recursive SPF, DMARC, DKIM spot-check, MTA-STS, TLS 443, CT shadow check, and CISA KEV lookup...";
    try {
      const r = await fetch("/api/public/msp-dossier", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const j = await r.json();
      if (!r.ok) throw new Error(typeof j.detail === "string" ? j.detail : (j.detail?.message || "Dossier failed."));
      renderDossier(j.data);
      statusEl.textContent = "Dossier ready.";
    } catch (err) {
      statusEl.textContent = err.message || "Request failed.";
    } finally {
      submitBtn.disabled = false;
    }
  }

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const payload = {};
    if (fDomain.value.trim()) payload.domain = fDomain.value.trim();
    if (fBrand.value.trim()) payload.msp_brand_name = fBrand.value.trim();
    if (fContact.value.trim()) payload.msp_contact = fContact.value.trim();
    if (fStack.value.trim()) {
      payload.vendor_stack = fStack.value.split(",").map(s => s.trim()).filter(Boolean);
    }
    runDossier(payload);
  });

  document.querySelectorAll(".preset-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      if (btn.dataset.preset === "hardened") {
        fDomain.value = "stripe.com";
        fBrand.value = "Apex Cyber MSP";
        fContact.value = "https://apex-cyber-msp.example";
        fStack.value = "";
        runDossier({ domain: "stripe.com", msp_brand_name: "Apex Cyber MSP", msp_contact: "https://apex-cyber-msp.example" });
      } else if (btn.dataset.preset === "spoofable") {
        fDomain.value = "prospect-mfg.example";
        fBrand.value = "Apex Cyber MSP";
        fContact.value = "https://apex-cyber-msp.example";
        fStack.value = "fortinet, ivanti";
        runDossier({ demo: true, msp_brand_name: "Apex Cyber MSP", msp_contact: "https://apex-cyber-msp.example" });
      }
    });
  });

  document.getElementById("bw-verify-sig").addEventListener("click", async () => {
    if (!lastData?.signed_receipt) return;
    verifyStatus.textContent = "Verifying...";
    try {
      const r = await fetch("/v1/receipts/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ receipt: lastData.signed_receipt }),
      });
      const j = await r.json();
      verifyStatus.textContent = j.data?.valid && j.data?.issuer_key_pinned
        ? "Signature Verified (Ed25519 Issuer Key Pinned)"
        : ("Invalid: " + (j.data?.reason || "failed"));
    } catch (_) {
      verifyStatus.textContent = "Verification error";
    }
  });

  document.getElementById("bw-dl-json").addEventListener("click", () => {
    if (!lastData) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(lastData, null, 2) + "\n"], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `breachwatch-dossier-${lastData.domain}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 2500);
  });

  document.getElementById("bw-print").addEventListener("click", () => { window.print(); });

  const params = new URLSearchParams(window.location.search);
  const preDom = params.get("domain");
  if (preDom) {
    fDomain.value = preDom;
    runDossier({ domain: preDom });
  }
})();
