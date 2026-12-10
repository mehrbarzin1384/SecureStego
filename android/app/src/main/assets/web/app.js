(() => {
  "use strict";

  const Bridge = window.AndroidBridge;

  let carrierFile = null;
  let carrierB64 = "";
  let carrierMaxBytes = 0;
  let payloadMode = "text";
  let payloadFiles = [];
  let extractFile = null;
  let extractB64 = "";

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

  function fileToBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const res = reader.result || "";
        const idx = res.indexOf(",");
        resolve(idx >= 0 ? res.substring(idx + 1) : res);
      };
      reader.onerror = () => reject(new Error("خطا در خواندن فایل"));
      reader.readAsDataURL(file);
    });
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

  function setupDropzone(dropEl, inputEl, onFiles) {
    dropEl.addEventListener("click", (e) => {
      if (e.target.closest(".btn-icon-remove")) return;
      inputEl.click();
    });
    inputEl.addEventListener("change", () => {
      if (inputEl.files.length) onFiles(Array.from(inputEl.files));
      inputEl.value = "";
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
      carrierB64 = await fileToBase64(file);
      const info = JSON.parse(Bridge.inspectImage(carrierB64, file.name));
      if (!info.ok) throw new Error(info.error);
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
    carrierB64 = "";
    carrierMaxBytes = 0;
    $("embedCarrierImg").src = "";
    $("embedCarrierPreview").classList.add("hidden");
    $("embedCarrierEmpty").classList.remove("hidden");
    $("embedImageStats").classList.add("hidden");
    $("capacityMeter").classList.add("hidden");
  });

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

  async function pollJob(jobId, onProgress, onDone, onError) {
    while (true) {
      await new Promise((r) => setTimeout(r, 250));
      try {
        const data = JSON.parse(Bridge.getProgress(jobId));
        onProgress(data.progress || 0, data.message || "");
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

  function bindSaveButton(btnEl, resultId) {
    btnEl.removeAttribute("href");
    btnEl.onclick = (e) => {
      e.preventDefault();
      const res = JSON.parse(Bridge.saveResult(resultId));
      if (res.ok) {
        showToast(`ذخیره شد: ${res.path}`, "success");
      } else {
        showToast(res.error || "خطا در ذخیره فایل", "error");
      }
    };
  }

  $("btnEmbedStart").addEventListener("click", async () => {
    if (!carrierFile || !carrierB64) return showToast("ابتدا تصویر پایه را انتخاب کنید.", "error");
    const pw = $("embedPassword").value;
    const pwc = $("embedPasswordConfirm").value;
    if (!pw) return showToast("رمز عبور را وارد کنید.", "error");
    if (pw !== pwc) return showToast("رمز عبور و تکرار آن یکسان نیستند.", "error");

    const layers = Array.from(document.querySelectorAll(".layer-chk:checked")).map((c) => c.value);
    if (!layers.length) return showToast("حداقل یک الگوریتم رمزنگاری انتخاب کنید.", "error");

    let textContent = "";

    if (payloadMode === "text") {
      textContent = $("secretTextInput").value;
      if (!textContent.trim()) return showToast("متن محرمانه خالی است.", "error");
    } else {
      if (!payloadFiles.length) return showToast("حداقل یک فایل اضافه کنید.", "error");
      const totalBytes = getPayloadByteSize();
      if (carrierMaxBytes && totalBytes > carrierMaxBytes * 1.15) {
        return showToast(
          `حجم فایل‌ها (${formatBytes(totalBytes)}) بیشتر از ظرفیت تصویر پایه (${formatBytes(carrierMaxBytes)}) است! تصویر پایه بزرگ‌تری انتخاب کنید.`,
          "error"
        );
      }
    }

    const btn = $("btnEmbedStart");
    btn.disabled = true;
    $("embedProgressCard").classList.remove("hidden");
    $("embedResultBanner").classList.add("hidden");
    $("embedProgressBar").style.width = "0%";
    $("embedProgressBar").style.background = "";
    $("embedProgressPct").textContent = "0%";
    $("embedProgressMsg").style.color = "";
    $("embedProgressMsg").textContent = "در حال پردازش...";

    let sessionId = "";
    try {
      sessionId = Bridge.beginEmbedSession();
      if (payloadMode === "files") {
        for (let i = 0; i < payloadFiles.length; i++) {
          const f = payloadFiles[i];
          $("embedProgressMsg").textContent = `در حال آماده‌سازی فایل ${i + 1} از ${payloadFiles.length}...`;
          const b64 = await fileToBase64(f);
          if (!Bridge.addEmbedFile(sessionId, f.name, b64)) {
            throw new Error("خطا در ارسال فایل به موتور رمزنگاری");
          }
        }
      }

      const startRes = JSON.parse(
        Bridge.startEmbedSession(
          sessionId,
          carrierB64,
          carrierFile.name,
          pw,
          payloadMode,
          textContent,
          layers.join(",")
        )
      );
      sessionId = "";
      await pollJob(
        startRes.job_id,
        (pct, msg) => {
          $("embedProgressBar").style.width = `${pct}%`;
          $("embedProgressPct").textContent = `${pct}%`;
          $("embedProgressMsg").textContent = msg;
        },
        (res) => {
          $("embedResultMeta").textContent = `نام فایل: ${res.filename} • حجم خروجی: ${formatBytes(res.output_size)} • لایه‌ها: ${res.layers_used}`;
          bindSaveButton($("embedDownloadBtn"), res.result_id);
          $("embedResultBanner").classList.remove("hidden");
          showToast("تصویر رمزنگاری‌شده آماده ذخیره است!", "success");
        },
        (errMsg) => {
          $("embedProgressBar").style.background = "#ef4444";
          $("embedProgressMsg").style.color = "#fca5a5";
          $("embedProgressMsg").textContent = `❌ ${errMsg}`;
          showToast(errMsg, "error");
        }
      );
    } catch (err) {
      if (sessionId) {
        try { Bridge.cancelEmbedSession(sessionId); } catch (_) {}
      }
      $("embedProgressBar").style.background = "#ef4444";
      $("embedProgressMsg").style.color = "#fca5a5";
      $("embedProgressMsg").textContent = `❌ ${err.message}`;
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });

  // -------------------------------------------------------------------------
  // EXTRACT TAB
  // -------------------------------------------------------------------------

  setupDropzone($("extractImageDrop"), $("extractImageInput"), async (files) => {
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
    extractB64 = await fileToBase64(file);
  });

  $("extractImageClear").addEventListener("click", (e) => {
    e.stopPropagation();
    extractFile = null;
    extractB64 = "";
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
    if (!extractFile || !extractB64) return showToast("ابتدا تصویر رمزنگاری‌شده را انتخاب کنید.", "error");
    const pw = $("extractPassword").value;
    if (!pw) return showToast("رمز عبور را وارد کنید.", "error");

    const btn = $("btnExtractStart");
    btn.disabled = true;
    $("extractProgressBox").classList.remove("hidden");
    $("extractProgressBar").style.width = "0%";
    $("extractProgressPct").textContent = "0%";
    $("extractProgressMsg").textContent = "در حال استخراج...";

    try {
      const startRes = JSON.parse(Bridge.startExtract(extractB64, pw));
      if (startRes.error) {
        showToast(startRes.error, "error");
        btn.disabled = false;
        return;
      }
      await pollJob(
        startRes.job_id,
        (pct, msg) => {
          $("extractProgressBar").style.width = `${pct}%`;
          $("extractProgressPct").textContent = `${pct}%`;
          $("extractProgressMsg").textContent = msg;
        },
        (res) => {
          updateRatePill(res.rate_limit);
          hideExtractResults();
          $("extractResultBadge").textContent = `حجم داده: ${formatBytes(res.size)}`;

          if (res.preview_text !== null && res.preview_text !== undefined) {
            $("extractedTextPre").textContent = res.preview_text;
            bindSaveButton($("downloadExtractedText"), res.result_id);
            $("extractTextResult").classList.remove("hidden");
          } else if (res.preview_image) {
            $("extractedImgPreview").src = res.preview_image;
            bindSaveButton($("downloadExtractedImg"), res.result_id);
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
            bindSaveButton($("downloadExtractedFile"), res.result_id);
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

  try {
    const h = JSON.parse(Bridge.getHealth());
    updateRatePill(h.rate_limit);
  } catch (_) {}
})();
