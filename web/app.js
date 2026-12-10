(() => {
  "use strict";

  const params = new URLSearchParams(window.location.search);
  const APP_TOKEN = params.get("token") || "";

  // Clean URL bar if visible
  if (window.history && window.history.replaceState && APP_TOKEN) {
    window.history.replaceState({}, document.title, "/");
  }

  // State
  let carrierFile = null;
  let carrierMaxBytes = 0;
  let payloadMode = "text";
  let payloadFiles = [];
  let extractFile = null;

  // Helpers
  const $ = (id) => document.getElementById(id);

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function showToast(msg, type = "info") {
    const t = $("toast");
    t.textContent = msg;
    t.className = `toast ${type}`;
    clearTimeout(t._timer);
    t._timer = setTimeout(() => t.classList.add("hidden"), 3800);
  }

  async function apiFetch(url, options = {}) {
    const headers = new Headers(options.headers || {});
    headers.set("X-App-Token", APP_TOKEN);
    const res = await fetch(url, { ...options, headers });
    if (!res.ok) {
      let detail = "خطا در ارتباط با سرور";
      try {
        const err = await res.json();
        detail = err.detail || detail;
      } catch (_) {}
      throw new Error(detail);
    }
    return res.json();
  }

  function updateRatePill(rl) {
    if (!rl) return;
    const pill = $("ratePill");
    const txt = $("ratePillText");
    if (rl.locked) {
      pill.classList.add("locked");
      txt.textContent = `قفل امنیتی (${rl.remaining_seconds}s)`;
    } else {
      pill.classList.remove("locked");
      txt.textContent = rl.attempts > 0
        ? `تلاش ناموفق: ${rl.attempts}/${rl.max_attempts}`
        : "سیستم آماده";
    }
  }

  // Tabs
  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  // Eye toggles
  document.querySelectorAll(".eye-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const inp = $(btn.dataset.target);
      inp.type = inp.type === "password" ? "text" : "password";
    });
  });

  // Drag & Drop Helper
  function setupDropzone(dropEl, inputEl, onFiles) {
    dropEl.addEventListener("click", (e) => {
      if (e.target.closest(".btn-icon-remove")) return;
      inputEl.click();
    });
    inputEl.addEventListener("change", () => {
      if (inputEl.files.length) onFiles(Array.from(inputEl.files));
      inputEl.value = "";
    });
    ["dragenter", "dragover"].forEach((ev) => {
      dropEl.addEventListener(ev, (e) => {
        e.preventDefault();
        dropEl.classList.add("dragover");
      });
    });
    ["dragleave", "drop"].forEach((ev) => {
      dropEl.addEventListener(ev, (e) => {
        e.preventDefault();
        dropEl.classList.remove("dragover");
      });
    });
    dropEl.addEventListener("drop", (e) => {
      if (e.dataTransfer.files.length) onFiles(Array.from(e.dataTransfer.files));
    });
  }

  // -------------------------------------------------------------------------
  // EMBED TAB
  // -------------------------------------------------------------------------

  async function handleCarrierSelected(files) {
    const file = files[0];
    if (!file || !file.type.startsWith("image/")) {
      showToast("لطفاً یک فایل تصویر معتبر انتخاب کنید.", "error");
      return;
    }
    carrierFile = file;

    const reader = new FileReader();
    reader.onload = () => {
      $("embedCarrierImg").src = reader.result;
      $("embedCarrierEmpty").classList.add("hidden");
      $("embedCarrierPreview").classList.remove("hidden");
    };
    reader.readAsDataURL(file);

    try {
      const fd = new FormData();
      fd.append("image", file);
      const info = await apiFetch("/api/inspect-image", { method: "POST", body: fd });
      carrierMaxBytes = info.max_bytes;
      $("statDims").textContent = `${info.width} × ${info.height} (${info.megapixels} MP)`;
      $("statCap").textContent = info.max_kb >= 1024 ? `${info.max_mb} MB` : `${info.max_kb} KB`;
      $("statFmt").textContent = info.format;
      $("embedImageStats").classList.remove("hidden");
      $("capacityMeter").classList.remove("hidden");
      updateCapacityMeter();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  setupDropzone($("embedCarrierDrop"), $("embedCarrierInput"), handleCarrierSelected);

  $("embedCarrierClear").addEventListener("click", (e) => {
    e.stopPropagation();
    carrierFile = null;
    carrierMaxBytes = 0;
    $("embedCarrierImg").src = "";
    $("embedCarrierPreview").classList.add("hidden");
    $("embedCarrierEmpty").classList.remove("hidden");
    $("embedImageStats").classList.add("hidden");
    $("capacityMeter").classList.add("hidden");
  });

  // Mode Toggle
  document.querySelectorAll("#payloadModeToggle .seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#payloadModeToggle .seg-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      payloadMode = btn.dataset.mode;
      $("modeTextPanel").classList.toggle("hidden", payloadMode !== "text");
      $("modeFilesPanel").classList.toggle("hidden", payloadMode !== "files");
      updateCapacityMeter();
    });
  });

  function getPayloadByteSize() {
    if (payloadMode === "text") {
      return new TextEncoder().encode($("secretTextInput").value).length;
    }
    return payloadFiles.reduce((acc, f) => acc + f.size, 0);
  }

  function updateCapacityMeter() {
    const used = getPayloadByteSize();
    $("textByteCount").textContent = `${formatBytes(new TextEncoder().encode($("secretTextInput").value).length)}`;
    if (!carrierMaxBytes) return;

    const pct = Math.min(100, (used / carrierMaxBytes) * 100);
    const fill = $("capBarFill");
    fill.style.width = `${pct}%`;
    fill.classList.toggle("over", used > carrierMaxBytes);
    $("capUsageText").textContent = `${formatBytes(used)} / ${formatBytes(carrierMaxBytes)}`;
  }

  $("secretTextInput").addEventListener("input", updateCapacityMeter);
  $("clearTextBtn").addEventListener("click", () => {
    $("secretTextInput").value = "";
    updateCapacityMeter();
  });

  // Payload Files
  function renderPayloadFileList() {
    const ul = $("payloadFileList");
    ul.innerHTML = "";
    payloadFiles.forEach((f, idx) => {
      const li = document.createElement("li");
      li.className = "file-item";
      li.innerHTML = `
        <span>📄 ${f.name}</span>
        <div style="display:flex;align-items:center;gap:10px;">
          <span class="file-item-meta">${formatBytes(f.size)}</span>
          <button class="file-remove" title="حذف">✕</button>
        </div>
      `;
      li.querySelector(".file-remove").addEventListener("click", () => {
        payloadFiles.splice(idx, 1);
        renderPayloadFileList();
        updateCapacityMeter();
      });
      ul.appendChild(li);
    });
    updateCapacityMeter();
  }

  setupDropzone($("payloadFilesDrop"), $("payloadFilesInput"), (files) => {
    payloadFiles.push(...files);
    renderPayloadFileList();
  });

  // Password Strength & Generator
  function evaluatePassword(pw) {
    let score = 0;
    if (pw.length >= 8) score++;
    if (pw.length >= 12) score++;
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
    if (/[0-9]/.test(pw) && /[^A-Za-z0-9]/.test(pw)) score++;
    const colors = ["#ef4444", "#f59e0b", "#38bdf8", "#10b981"];
    const labels = ["خیلی ضعیف", "متوسط", "خوب", "بسیار قوی"];
    for (let i = 1; i <= 4; i++) {
      $(`str${i}`).style.background = i <= score ? colors[Math.max(0, score - 1)] : "rgba(148,163,184,0.2)";
    }
    $("strLabel").textContent = pw.length === 0 ? "—" : labels[Math.max(0, score - 1)];
  }

  $("embedPassword").addEventListener("input", (e) => evaluatePassword(e.target.value));

  $("genPassBtn").addEventListener("click", () => {
    const charset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-";
    const arr = new Uint32Array(20);
    crypto.getRandomValues(arr);
    let pass = "";
    for (let i = 0; i < arr.length; i++) {
      pass += charset[arr[i] % charset.length];
    }
    $("embedPassword").value = pass;
    $("embedPasswordConfirm").value = pass;
    $("embedPassword").type = "text";
    $("embedPasswordConfirm").type = "text";
    evaluatePassword(pass);
    showToast("رمز عبور قوی تولید شد. حتماً آن را یادداشت کنید!", "success");
  });

  // Poll Job Helper
  async function pollJob(jobId, onProgress, onDone, onError) {
    while (true) {
      await new Promise((r) => setTimeout(r, 250));
      try {
        const data = await apiFetch(`/api/progress/${jobId}`);
        onProgress(data.progress, data.message);
        if (data.status === "done") {
          onDone(data.result);
          break;
        }
        if (data.status === "error") {
          onError(data.error || "خطای نامشخص", data.result);
          break;
        }
      } catch (err) {
        onError(err.message);
        break;
      }
    }
  }

  // Start Embed
  $("btnEmbedStart").addEventListener("click", async () => {
    if (!carrierFile) return showToast("ابتدا تصویر پایه را انتخاب کنید.", "error");
    const pw = $("embedPassword").value;
    const pwc = $("embedPasswordConfirm").value;
    if (!pw) return showToast("رمز عبور را وارد کنید.", "error");
    if (pw !== pwc) return showToast("رمز عبور و تکرار آن یکسان نیستند.", "error");

    const layers = Array.from(document.querySelectorAll(".layer-chk:checked")).map((c) => c.value);
    if (!layers.length) return showToast("حداقل یک الگوریتم رمزنگاری انتخاب کنید.", "error");

    const fd = new FormData();
    fd.append("carrier", carrierFile);
    fd.append("password", pw);
    fd.append("mode", payloadMode);
    fd.append("layers", layers.join(","));

    if (payloadMode === "text") {
      const txt = $("secretTextInput").value;
      if (!txt.trim()) return showToast("متن محرمانه خالی است.", "error");
      fd.append("text_content", txt);
    } else {
      if (!payloadFiles.length) return showToast("حداقل یک فایل اضافه کنید.", "error");
      const totalBytes = getPayloadByteSize();
      if (carrierMaxBytes && totalBytes > carrierMaxBytes * 1.15) {
        return showToast(
          `حجم فایل‌ها (${formatBytes(totalBytes)}) بیشتر از ظرفیت تصویر پایه (${formatBytes(carrierMaxBytes)}) است! تصویر پایه بزرگ‌تری انتخاب کنید.`,
          "error"
        );
      }
      payloadFiles.forEach((f) => fd.append("files", f));
    }

    const btn = $("btnEmbedStart");
    btn.disabled = true;
    $("embedProgressCard").classList.remove("hidden");
    $("embedResultBanner").classList.add("hidden");
    $("embedProgressBar").style.width = "0%";
    $("embedProgressBar").style.background = "";
    $("embedProgressPct").textContent = "0%";
    $("embedProgressMsg").style.color = "";
    $("embedProgressMsg").textContent = "در حال ارسال اطلاعات...";

    try {
      const { job_id } = await apiFetch("/api/embed", { method: "POST", body: fd });
      await pollJob(
        job_id,
        (pct, msg) => {
          $("embedProgressBar").style.width = `${pct}%`;
          $("embedProgressPct").textContent = `${pct}%`;
          $("embedProgressMsg").textContent = msg;
        },
        (res) => {
          $("embedResultMeta").textContent = `نام فایل: ${res.filename} • حجم خروجی: ${formatBytes(res.output_size)} • لایه‌ها: ${res.layers_used}`;
          $("embedDownloadBtn").href = `/api/download/${res.result_id}?token=${encodeURIComponent(APP_TOKEN)}`;
          $("embedDownloadBtn").download = res.filename;
          $("embedResultBanner").classList.remove("hidden");
          showToast("تصویر رمزنگاری‌شده آماده دانلود است!", "success");
        },
        (errMsg) => {
          $("embedProgressBar").style.background = "#ef4444";
          $("embedProgressMsg").style.color = "#fca5a5";
          $("embedProgressMsg").textContent = `❌ ${errMsg}`;
          showToast(errMsg, "error");
        }
      );
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });

  // -------------------------------------------------------------------------
  // EXTRACT TAB
  // -------------------------------------------------------------------------

  setupDropzone($("extractImageDrop"), $("extractImageInput"), (files) => {
    const file = files[0];
    if (!file || !file.type.startsWith("image/")) {
      showToast("لطفاً یک تصویر معتبر انتخاب کنید.", "error");
      return;
    }
    extractFile = file;
    const reader = new FileReader();
    reader.onload = () => {
      $("extractImageImg").src = reader.result;
      $("extractImageEmpty").classList.add("hidden");
      $("extractImagePreview").classList.remove("hidden");
    };
    reader.readAsDataURL(file);
  });

  $("extractImageClear").addEventListener("click", (e) => {
    e.stopPropagation();
    extractFile = null;
    $("extractImageImg").src = "";
    $("extractImagePreview").classList.add("hidden");
    $("extractImageEmpty").classList.remove("hidden");
  });

  function hideExtractResults() {
    $("extractEmptyState").classList.add("hidden");
    $("extractTextResult").classList.add("hidden");
    $("extractImageResult").classList.add("hidden");
    $("extractFileResult").classList.add("hidden");
  }

  $("btnExtractStart").addEventListener("click", async () => {
    if (!extractFile) return showToast("ابتدا تصویر رمزنگاری‌شده را انتخاب کنید.", "error");
    const pw = $("extractPassword").value;
    if (!pw) return showToast("رمز عبور را وارد کنید.", "error");

    const fd = new FormData();
    fd.append("image", extractFile);
    fd.append("password", pw);

    const btn = $("btnExtractStart");
    btn.disabled = true;
    $("extractProgressBox").classList.remove("hidden");
    $("extractProgressBar").style.width = "0%";
    $("extractProgressPct").textContent = "0%";
    $("extractProgressMsg").textContent = "در حال استخراج...";

    try {
      const { job_id } = await apiFetch("/api/extract", { method: "POST", body: fd });
      await pollJob(
        job_id,
        (pct, msg) => {
          $("extractProgressBar").style.width = `${pct}%`;
          $("extractProgressPct").textContent = `${pct}%`;
          $("extractProgressMsg").textContent = msg;
        },
        (res) => {
          updateRatePill(res.rate_limit);
          hideExtractResults();
          const dlUrl = `/api/download/${res.result_id}?token=${encodeURIComponent(APP_TOKEN)}`;
          $("extractResultBadge").textContent = `حجم داده: ${formatBytes(res.size)}`;

          if (res.preview_text !== null && res.preview_text !== undefined) {
            $("extractedTextPre").textContent = res.preview_text;
            $("downloadExtractedText").href = dlUrl;
            $("downloadExtractedText").download = res.filename;
            $("extractTextResult").classList.remove("hidden");
          } else if (res.preview_image) {
            $("extractedImgPreview").src = res.preview_image;
            $("downloadExtractedImg").href = dlUrl;
            $("downloadExtractedImg").download = res.filename;
            $("extractImageResult").classList.remove("hidden");
          } else {
            $("extractedFileName").textContent = res.filename;
            $("extractedFileSize").textContent = formatBytes(res.size);
            const zipList = $("extractedZipList");
            zipList.innerHTML = "";
            if (Array.isArray(res.zip_entries) && res.zip_entries.length) {
              res.zip_entries.forEach((item) => {
                const li = document.createElement("li");
                li.className = "file-item";
                li.innerHTML = `<span>📄 ${item.name}</span><span class="file-item-meta">${formatBytes(item.size)}</span>`;
                zipList.appendChild(li);
              });
            }
            $("downloadExtractedFile").href = dlUrl;
            $("downloadExtractedFile").download = res.filename;
            $("extractFileResult").classList.remove("hidden");
          }
          showToast("اطلاعات با موفقیت استخراج شد!", "success");
        },
        (errMsg, res) => {
          if (res && res.rate_limit) updateRatePill(res.rate_limit);
          showToast(errMsg, "error");
        }
      );
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });

  $("copyExtractedText").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("extractedTextPre").textContent);
      showToast("متن در کلیپ‌بورد کپی شد.", "success");
    } catch (_) {
      showToast("کپی خودکار ممکن نشد.", "error");
    }
  });

  // Initial health check
  apiFetch("/api/health").then((d) => updateRatePill(d.rate_limit)).catch(() => {});

  // Clean shutdown when desktop app window closes
  window.addEventListener("beforeunload", () => {
    if (APP_TOKEN) {
      navigator.sendBeacon(`/api/shutdown?token=${encodeURIComponent(APP_TOKEN)}`);
    }
  });
})();
