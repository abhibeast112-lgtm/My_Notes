// ============================================================================
// Bāng Wǒ — Daily Cybersecurity Notes & Workspace Controller
// ============================================================================
// Architecture:
//   1. Domain constants, validation, and normalization
//   2. Notes Repository (localStorage adapter behind an async API interface
//      so it can later be swapped to a backend API / Supabase without UI changes)
//   3. Pure filtering & XSS-safe Markdown + DOMPurify rendering
//   4. DOM / UI state & event wiring (browser-only bootstrap)
// ============================================================================

const STORAGE_KEY = "bangwo_cyber_notes_v1";

const CYBER_DOMAINS = [
  "Network Security",
  "AppSec",
  "SOC/SIEM",
  "Cryptography",
  "Malware Analysis",
  "Cloud Security",
  "Incident Response",
  "Other",
];

const COMMON_TOOLS = [
  "Nmap",
  "Wireshark",
  "Burp Suite",
  "Metasploit",
  "Splunk",
  "CyberChef",
  "Ghidra",
  "Snort",
];

const CONFIDENCE_LABELS = {
  1: "1 · Exposed",
  2: "2 · Exploring",
  3: "3 · Practicing",
  4: "4 · Solid",
  5: "5 · Fluent",
};

const QUOTES = [
  { text: "The secret of getting ahead is getting started.", author: "Mark Twain" },
  { text: "Small daily improvements are the key to staggering long-term results.", author: "Anonymous" },
  { text: "You don't have to be great to start, but you have to start to be great.", author: "Zig Ziglar" },
  { text: "Discipline is choosing between what you want now and what you want most.", author: "Anonymous" },
];

// ----------------------------------------------------------------------------
// 1. Validation & Normalization Helpers
// ----------------------------------------------------------------------------

function generateNoteId() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `note-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

function getTodayDateString() {
  const now = new Date();
  const year = now.getFullYear();
  const month = String(now.getMonth() + 1).padStart(2, "0");
  const day = String(now.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

function isValidIsoDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return false;
  }
  const [y, m, d] = value.split("-").map(Number);
  const parsed = new Date(Date.UTC(y, m - 1, d));
  return (
    parsed.getUTCFullYear() === y &&
    parsed.getUTCMonth() === m - 1 &&
    parsed.getUTCDate() === d
  );
}

function parseStringList(value) {
  const rawItems = Array.isArray(value)
    ? value
    : typeof value === "string"
      ? value.split(/[\n,]+/)
      : [];

  const seen = new Set();
  const result = [];
  for (const item of rawItems) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim();
    if (!trimmed) continue;
    const dedupeKey = trimmed.toLowerCase();
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    result.push(trimmed);
  }
  return result;
}

function clampConfidence(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) return 3;
  return Math.min(5, Math.max(1, Math.round(num)));
}

function isSafeHttpUrl(value) {
  if (typeof value !== "string" || !value.trim()) return false;
  try {
    const parsed = new URL(value.trim());
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function normalizeNoteInput(input, existingNote = null) {
  const source = existingNote ? { ...existingNote, ...input } : { ...input };

  const title = typeof source.title === "string" ? source.title.trim() : "";
  if (!title) {
    throw new Error("Title is required.");
  }

  let date = typeof source.date === "string" ? source.date.trim() : "";
  if (!date) {
    date = getTodayDateString();
  } else if (!isValidIsoDate(date)) {
    throw new Error("Date must be a valid YYYY-MM-DD value.");
  }

  const domain =
    typeof source.domain === "string" && source.domain.trim()
      ? source.domain.trim()
      : CYBER_DOMAINS[0];

  const content = typeof source.content === "string" ? source.content : "";
  const toolsUsed = parseStringList(source.toolsUsed);
  const confidenceLevel = clampConfidence(source.confidenceLevel);

  const rawRepo =
    typeof source.linkedGithubRepo === "string" ? source.linkedGithubRepo.trim() : "";
  if (rawRepo && !isSafeHttpUrl(rawRepo)) {
    throw new Error("Linked GitHub repo must be a valid http:// or https:// URL.");
  }

  const linkedClassFiles = parseStringList(source.linkedClassFiles);
  const nowIso = new Date().toISOString();

  return {
    id: existingNote ? existingNote.id : (typeof source.id === "string" && source.id.trim() ? source.id.trim() : generateNoteId()),
    title,
    date,
    content,
    domain,
    toolsUsed,
    confidenceLevel,
    linkedGithubRepo: rawRepo,
    linkedClassFiles,
    createdAt: existingNote?.createdAt || source.createdAt || nowIso,
    updatedAt: nowIso,
  };
}

// ----------------------------------------------------------------------------
// 2. Async Notes Repository (localStorage adapter, API-ready interface)
// ----------------------------------------------------------------------------

function sortNotesNewestFirst(notes) {
  return [...notes].sort((a, b) => {
    const dateCmp = (b.date || "").localeCompare(a.date || "");
    if (dateCmp !== 0) return dateCmp;
    return (b.updatedAt || "").localeCompare(a.updatedAt || "");
  });
}

function createLocalStorageNotesRepository(storageKey = STORAGE_KEY, storageProvider = null) {
  function getStorage() {
    if (storageProvider) return storageProvider;
    if (typeof window !== "undefined" && window.localStorage) {
      return window.localStorage;
    }
    throw new Error("localStorage is not available in this environment.");
  }

  function readAllRaw() {
    const storage = getStorage();
    const raw = storage.getItem(storageKey);
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      const valid = [];
      for (const item of parsed) {
        try {
          valid.push({
            ...normalizeNoteInput(item, item),
            updatedAt: item.updatedAt || item.createdAt || new Date().toISOString(),
          });
        } catch {
          // Skip malformed stored items rather than crashing the workspace
        }
      }
      return valid;
    } catch {
      return [];
    }
  }

  function writeAllRaw(notes) {
    const storage = getStorage();
    storage.setItem(storageKey, JSON.stringify(notes));
  }

  return {
    async list() {
      return sortNotesNewestFirst(readAllRaw());
    },

    async getById(id) {
      const notes = readAllRaw();
      return notes.find((note) => note.id === id) || null;
    },

    async create(noteInput) {
      const notes = readAllRaw();
      const created = normalizeNoteInput(noteInput, null);
      notes.push(created);
      writeAllRaw(notes);
      return created;
    },

    async update(id, updates) {
      const notes = readAllRaw();
      const index = notes.findIndex((note) => note.id === id);
      if (index === -1) {
        throw new Error("Note not found.");
      }
      const updated = normalizeNoteInput(updates, notes[index]);
      notes[index] = updated;
      writeAllRaw(notes);
      return updated;
    },

    async remove(id) {
      const notes = readAllRaw();
      const filtered = notes.filter((note) => note.id !== id);
      if (filtered.length === notes.length) {
        return false;
      }
      writeAllRaw(filtered);
      return true;
    },

    async seedSample() {
      const sample = {
        title: "TCP SYN Scan & Packet Capture Lab",
        date: getTodayDateString(),
        domain: "Network Security",
        toolsUsed: ["Nmap", "Wireshark"],
        confidenceLevel: 4,
        linkedGithubRepo: "https://github.com/example/cyber-study-labs",
        linkedClassFiles: ["lab03_syn_scan.pcap", "week03_tcp_states.pdf"],
        content: [
          "## Lab Objective",
          "Observed half-open TCP handshakes using `nmap -sS` and verified RST behavior on closed ports.",
          "",
          "### Key Takeaways",
          "- Open ports reply with `SYN, ACK`, followed by client `RST` instead of completing the 3-way handshake.",
          "- Closed ports immediately reply with `RST, ACK`.",
          "",
          "```bash",
          "nmap -sS -Pn -p 22,80,443 192.168.56.101",
          "```",
          "",
          "> Follow-up: compare Wireshark display filter `tcp.flags.syn == 1 && tcp.flags.ack == 0` against firewall logs.",
        ].join("\n"),
      };
      return this.create(sample);
    },
  };
}

// ----------------------------------------------------------------------------
// 3. Filtering & XSS-Safe Markdown + DOMPurify Rendering
// ----------------------------------------------------------------------------

function filterNotes(notes, filters = {}) {
  const domainFilter = (filters.domain || "all").trim().toLowerCase();
  const toolFilter = (filters.tool || "all").trim().toLowerCase();
  const query = (filters.search || "").trim().toLowerCase();

  return notes.filter((note) => {
    if (domainFilter && domainFilter !== "all") {
      if ((note.domain || "").toLowerCase() !== domainFilter) {
        return false;
      }
    }

    if (toolFilter && toolFilter !== "all") {
      const hasTool = (note.toolsUsed || []).some(
        (tool) => tool.toLowerCase() === toolFilter
      );
      if (!hasTool) return false;
    }

    if (query) {
      const searchableParts = [
        note.title,
        note.date,
        note.domain,
        note.content,
        note.linkedGithubRepo,
        ...(note.toolsUsed || []),
        ...(note.linkedClassFiles || []),
      ];
      const haystack = searchableParts.filter(Boolean).join("\n").toLowerCase();
      if (!haystack.includes(query)) {
        return false;
      }
    }

    return true;
  });
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function fallbackMarkdownToHtml(markdown) {
  const escaped = escapeHtml(markdown || "");
  const lines = escaped.split(/\r?\n/);
  const html = [];
  let inCodeBlock = false;
  let inList = false;

  const formatInline = (text) =>
    text
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/\*([^*]+)\*/g, "<em>$1</em>");

  for (const line of lines) {
    if (line.startsWith("```")) {
      if (inList) {
        html.push("</ul>");
        inList = false;
      }
      if (inCodeBlock) {
        html.push("</code></pre>");
        inCodeBlock = false;
      } else {
        html.push("<pre><code>");
        inCodeBlock = true;
      }
      continue;
    }

    if (inCodeBlock) {
      html.push(`${line}\n`);
      continue;
    }

    if (/^[-*]\s+/.test(line)) {
      if (!inList) {
        html.push("<ul>");
        inList = true;
      }
      html.push(`<li>${formatInline(line.replace(/^[-*]\s+/, ""))}</li>`);
      continue;
    }

    if (inList) {
      html.push("</ul>");
      inList = false;
    }

    if (/^###\s+/.test(line)) {
      html.push(`<h3>${formatInline(line.replace(/^###\s+/, ""))}</h3>`);
    } else if (/^##\s+/.test(line)) {
      html.push(`<h2>${formatInline(line.replace(/^##\s+/, ""))}</h2>`);
    } else if (/^#\s+/.test(line)) {
      html.push(`<h1>${formatInline(line.replace(/^#\s+/, ""))}</h1>`);
    } else if (/^&gt;\s?/.test(line)) {
      html.push(`<blockquote>${formatInline(line.replace(/^&gt;\s?/, ""))}</blockquote>`);
    } else if (!line.trim()) {
      html.push("");
    } else {
      html.push(`<p>${formatInline(line)}</p>`);
    }
  }

  if (inList) html.push("</ul>");
  if (inCodeBlock) html.push("</code></pre>");
  return html.join("\n");
}

let domPurifyHookRegistered = false;

function ensureDomPurifyHooks(purifier) {
  if (domPurifyHookRegistered || !purifier || typeof purifier.addHook !== "function") {
    return;
  }
  purifier.addHook("afterSanitizeAttributes", (node) => {
    if (node.tagName === "A") {
      const href = node.getAttribute("href") || "";
      if (href && !isSafeHttpUrl(href) && !href.startsWith("#")) {
        node.removeAttribute("href");
      } else if (href.startsWith("http://") || href.startsWith("https://")) {
        node.setAttribute("target", "_blank");
        node.setAttribute("rel", "noopener noreferrer");
      }
    }
  });
  domPurifyHookRegistered = true;
}

function renderMarkdownToSafeHtml(markdownText, libs = {}) {
  const source = typeof markdownText === "string" ? markdownText : "";
  if (!source.trim()) {
    return "<p><em>No markdown notes recorded yet.</em></p>";
  }

  const markedLib = libs.marked || (typeof window !== "undefined" ? window.marked : null);
  const purifier = libs.DOMPurify || (typeof window !== "undefined" ? window.DOMPurify : null);

  if (purifier && typeof purifier.sanitize === "function") {
    ensureDomPurifyHooks(purifier);
    const rawHtml =
      markedLib && typeof markedLib.parse === "function"
        ? markedLib.parse(source, { gfm: true, breaks: true })
        : fallbackMarkdownToHtml(source);

    return purifier.sanitize(rawHtml, {
      USE_PROFILES: { html: true },
    });
  }

  // Offline / fallback safety: fallbackMarkdownToHtml escapes all raw HTML first.
  return fallbackMarkdownToHtml(source);
}

// ----------------------------------------------------------------------------
// 4. Browser Application & UI Wiring
// ----------------------------------------------------------------------------

function initApp() {
  const notesApi = createLocalStorageNotesRepository(STORAGE_KEY);

  const state = {
    activeSection: "tasks",
    notes: [],
    selectedNoteId: null,
    mode: "idle", // "idle" | "view" | "create" | "edit"
    editingNoteId: null,
    filters: {
      search: "",
      domain: "all",
      tool: "all",
    },
  };

  // Core layout elements
  const navItems = document.querySelectorAll(".nav-item");
  const heroSection = document.getElementById("heroSection");
  const notesSection = document.getElementById("notesSection");
  const placeholderSection = document.getElementById("placeholderSection");
  const placeholderEyebrow = document.getElementById("placeholderEyebrow");
  const placeholderTitle = document.getElementById("placeholderTitle");
  const placeholderCopy = document.getElementById("placeholderCopy");
  const goToNotesBtn = document.getElementById("goToNotesBtn");
  const statusToast = document.getElementById("statusToast");

  // Notes header & filters
  const notesCountEl = document.getElementById("notesCount");
  const newNoteBtn = document.getElementById("newNoteBtn");
  const seedSampleBtn = document.getElementById("seedSampleBtn");
  const noteSearchInput = document.getElementById("noteSearchInput");
  const domainFilter = document.getElementById("domainFilter");
  const toolFilter = document.getElementById("toolFilter");
  const clearFiltersBtn = document.getElementById("clearFiltersBtn");

  // List pane
  const notesList = document.getElementById("notesList");
  const notesListEmpty = document.getElementById("notesListEmpty");
  const notesEmptyTitle = document.getElementById("notesEmptyTitle");
  const notesEmptyCopy = document.getElementById("notesEmptyCopy");
  const emptyNewNoteBtn = document.getElementById("emptyNewNoteBtn");
  const emptyClearFiltersBtn = document.getElementById("emptyClearFiltersBtn");

  // Detail pane & viewer
  const noteDetailIdle = document.getElementById("noteDetailIdle");
  const noteViewer = document.getElementById("noteViewer");
  const viewerDomain = document.getElementById("viewerDomain");
  const viewerDate = document.getElementById("viewerDate");
  const viewerConfidence = document.getElementById("viewerConfidence");
  const viewerTitle = document.getElementById("viewerTitle");
  const viewerToolsBlock = document.getElementById("viewerToolsBlock");
  const viewerTools = document.getElementById("viewerTools");
  const viewerRepoBlock = document.getElementById("viewerRepoBlock");
  const viewerRepoLink = document.getElementById("viewerRepoLink");
  const viewerFilesBlock = document.getElementById("viewerFilesBlock");
  const viewerFiles = document.getElementById("viewerFiles");
  const noteRenderedContent = document.getElementById("noteRenderedContent");
  const editNoteBtn = document.getElementById("editNoteBtn");
  const deleteNoteBtn = document.getElementById("deleteNoteBtn");

  // Form elements
  const noteForm = document.getElementById("noteForm");
  const noteFormHeading = document.getElementById("noteFormHeading");
  const noteTitleInput = document.getElementById("noteTitleInput");
  const noteDateInput = document.getElementById("noteDateInput");
  const noteDomainInput = document.getElementById("noteDomainInput");
  const noteConfidenceInput = document.getElementById("noteConfidenceInput");
  const confidenceBtns = document.querySelectorAll(".confidence-btn");
  const noteToolsInput = document.getElementById("noteToolsInput");
  const quickToolsBar = document.getElementById("quickToolsBar");
  const noteRepoInput = document.getElementById("noteRepoInput");
  const noteFilesInput = document.getElementById("noteFilesInput");
  const noteFilePicker = document.getElementById("noteFilePicker");
  const noteContentInput = document.getElementById("noteContentInput");
  const notePreviewPane = document.getElementById("notePreviewPane");
  const writeTabBtn = document.getElementById("writeTabBtn");
  const previewTabBtn = document.getElementById("previewTabBtn");
  const noteFormError = document.getElementById("noteFormError");
  const cancelFormBtn = document.getElementById("cancelFormBtn");
  const cancelFormBottomBtn = document.getElementById("cancelFormBottomBtn");

  let toastTimer = null;

  function showToast(message) {
    if (!statusToast) return;
    statusToast.textContent = message;
    statusToast.hidden = false;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      statusToast.hidden = true;
    }, 2800);
  }

  function setDailyQuote() {
    const dayIndex = new Date().getDate() % QUOTES.length;
    const quote = QUOTES[dayIndex];
    const quoteText = document.getElementById("quoteText");
    const quoteAuthor = document.getElementById("quoteAuthor");
    if (quoteText) quoteText.textContent = quote.text;
    if (quoteAuthor) quoteAuthor.textContent = `— ${quote.author}`;
  }

  function switchSection(section) {
    state.activeSection = section;
    navItems.forEach((item) => {
      item.classList.toggle("active", item.dataset.section === section);
    });

    heroSection.hidden = section !== "tasks";
    notesSection.hidden = section !== "notes";

    const sectionMeta = {
      duedates: {
        eyebrow: "Schedule",
        title: "Due dates",
        copy: "Deadlines and lab submissions will live here once task syncing is added.",
      },
      upload: {
        eyebrow: "Resources",
        title: "Class uploads",
        copy: "Centralized file storage is planned for backend integration. You can already link class filenames directly inside Notes.",
      },
      highlights: {
        eyebrow: "Review",
        title: "Highlights",
        copy: "Pinned takeaways and weekly cybersecurity summaries will appear here.",
      },
    };

    if (sectionMeta[section]) {
      placeholderEyebrow.textContent = sectionMeta[section].eyebrow;
      placeholderTitle.textContent = sectionMeta[section].title;
      placeholderCopy.textContent = sectionMeta[section].copy;
      placeholderSection.hidden = false;
    } else {
      placeholderSection.hidden = true;
    }
  }

  function buildConfidenceDots(level) {
    const dots = document.createElement("span");
    dots.className = "confidence-dots";
    dots.setAttribute("aria-hidden", "true");
    for (let i = 1; i <= 5; i += 1) {
      const dot = document.createElement("span");
      dot.className = i <= level ? "confidence-dot filled" : "confidence-dot";
      dots.appendChild(dot);
    }
    return dots;
  }

  function populateDomainSelects() {
    const existingDomains = new Set(CYBER_DOMAINS);
    for (const note of state.notes) {
      if (note.domain) existingDomains.add(note.domain);
    }
    const orderedDomains = Array.from(existingDomains);

    // Filter select
    const prevFilter = state.filters.domain;
    domainFilter.innerHTML = "";
    const allOpt = document.createElement("option");
    allOpt.value = "all";
    allOpt.textContent = "All domains";
    domainFilter.appendChild(allOpt);

    for (const domain of orderedDomains) {
      const opt = document.createElement("option");
      opt.value = domain;
      opt.textContent = domain;
      domainFilter.appendChild(opt);
    }
    domainFilter.value = orderedDomains.includes(prevFilter) ? prevFilter : "all";
    state.filters.domain = domainFilter.value;

    // Form select
    const prevFormDomain = noteDomainInput.value;
    noteDomainInput.innerHTML = "";
    for (const domain of orderedDomains) {
      const opt = document.createElement("option");
      opt.value = domain;
      opt.textContent = domain;
      noteDomainInput.appendChild(opt);
    }
    if (prevFormDomain && orderedDomains.includes(prevFormDomain)) {
      noteDomainInput.value = prevFormDomain;
    }
  }

  function populateToolFilter() {
    const toolMap = new Map();
    for (const note of state.notes) {
      for (const tool of note.toolsUsed || []) {
        const key = tool.toLowerCase();
        if (!toolMap.has(key)) {
          toolMap.set(key, tool);
        }
      }
    }

    const sortedTools = Array.from(toolMap.values()).sort((a, b) =>
      a.localeCompare(b, undefined, { sensitivity: "base" })
    );

    const prevTool = state.filters.tool;
    toolFilter.innerHTML = "";
    const allOpt = document.createElement("option");
    allOpt.value = "all";
    allOpt.textContent = "All tools";
    toolFilter.appendChild(allOpt);

    for (const tool of sortedTools) {
      const opt = document.createElement("option");
      opt.value = tool;
      opt.textContent = tool;
      toolFilter.appendChild(opt);
    }

    const match = sortedTools.find(
      (tool) => tool.toLowerCase() === prevTool.toLowerCase()
    );
    toolFilter.value = match || "all";
    state.filters.tool = toolFilter.value;
  }

  function renderQuickToolsBar() {
    quickToolsBar.innerHTML = "";
    for (const tool of COMMON_TOOLS) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip chip-btn";
      btn.textContent = `+ ${tool}`;
      btn.addEventListener("click", () => {
        const current = parseStringList(noteToolsInput.value);
        const exists = current.some((item) => item.toLowerCase() === tool.toLowerCase());
        const next = exists
          ? current.filter((item) => item.toLowerCase() !== tool.toLowerCase())
          : [...current, tool];
        noteToolsInput.value = next.join(", ");
      });
      quickToolsBar.appendChild(btn);
    }
  }

  function hasActiveFilters() {
    return (
      state.filters.domain !== "all" ||
      state.filters.tool !== "all" ||
      state.filters.search.trim() !== ""
    );
  }

  function renderNotesList() {
    const filtered = filterNotes(state.notes, state.filters);
    const activeFilters = hasActiveFilters();

    notesCountEl.textContent = activeFilters
      ? `${filtered.length} / ${state.notes.length}`
      : String(state.notes.length);

    clearFiltersBtn.hidden = !activeFilters;
    seedSampleBtn.hidden = state.notes.length > 0;
    notesList.innerHTML = "";

    if (filtered.length === 0) {
      notesListEmpty.hidden = false;
      if (state.notes.length === 0) {
        notesEmptyTitle.textContent = "No notes yet";
        notesEmptyCopy.textContent =
          "Capture today's lab, tools used, confidence level, and Markdown takeaways.";
        emptyNewNoteBtn.hidden = false;
        emptyClearFiltersBtn.hidden = true;
      } else {
        notesEmptyTitle.textContent = "No matching notes";
        notesEmptyCopy.textContent =
          "Try clearing a domain, tool, or search filter.";
        emptyNewNoteBtn.hidden = true;
        emptyClearFiltersBtn.hidden = false;
      }
      return;
    }

    notesListEmpty.hidden = true;

    for (const note of filtered) {
      const card = document.createElement("button");
      card.type = "button";
      card.className =
        note.id === state.selectedNoteId ? "note-card active" : "note-card";
      card.dataset.noteId = note.id;

      const topRow = document.createElement("div");
      topRow.className = "note-card-top";

      const domainBadge = document.createElement("span");
      domainBadge.className = "domain-badge";
      domainBadge.textContent = note.domain;

      const dateEl = document.createElement("span");
      dateEl.textContent = note.date;

      topRow.append(domainBadge, dateEl);

      const titleEl = document.createElement("h3");
      titleEl.className = "note-card-title";
      titleEl.textContent = note.title;

      const bottomRow = document.createElement("div");
      bottomRow.className = "note-card-bottom";

      const chipsWrap = document.createElement("div");
      chipsWrap.className = "chip-list";
      const visibleTools = (note.toolsUsed || []).slice(0, 3);
      for (const tool of visibleTools) {
        const chip = document.createElement("span");
        chip.className = "chip";
        chip.textContent = tool;
        chipsWrap.appendChild(chip);
      }
      if ((note.toolsUsed || []).length > 3) {
        const extra = document.createElement("span");
        extra.className = "chip";
        extra.textContent = `+${note.toolsUsed.length - 3}`;
        chipsWrap.appendChild(extra);
      }

      const confEl = document.createElement("span");
      confEl.className = "confidence-badge";
      confEl.title = CONFIDENCE_LABELS[note.confidenceLevel] || "";
      confEl.appendChild(buildConfidenceDots(note.confidenceLevel));

      bottomRow.append(chipsWrap, confEl);
      card.append(topRow, titleEl, bottomRow);

      card.addEventListener("click", () => {
        state.selectedNoteId = note.id;
        state.mode = "view";
        renderWorkspace();
      });

      notesList.appendChild(card);
    }
  }

  function renderDetailPanel() {
    const selectedNote = state.notes.find((n) => n.id === state.selectedNoteId) || null;

    if (state.mode === "create" || state.mode === "edit") {
      noteDetailIdle.hidden = true;
      noteViewer.hidden = true;
      noteForm.hidden = false;
      return;
    }

    noteForm.hidden = true;

    if (!selectedNote) {
      state.mode = "idle";
      noteDetailIdle.hidden = false;
      noteViewer.hidden = true;
      return;
    }

    state.mode = "view";
    noteDetailIdle.hidden = true;
    noteViewer.hidden = false;

    viewerDomain.textContent = selectedNote.domain;
    viewerDate.textContent = selectedNote.date;
    viewerDate.setAttribute("datetime", selectedNote.date);

    viewerConfidence.innerHTML = "";
    viewerConfidence.appendChild(buildConfidenceDots(selectedNote.confidenceLevel));
    const confText = document.createElement("span");
    confText.textContent =
      CONFIDENCE_LABELS[selectedNote.confidenceLevel] ||
      `${selectedNote.confidenceLevel}/5`;
    viewerConfidence.appendChild(confText);

    viewerTitle.textContent = selectedNote.title;

    // Tools used
    viewerTools.innerHTML = "";
    if (selectedNote.toolsUsed && selectedNote.toolsUsed.length > 0) {
      viewerToolsBlock.hidden = false;
      for (const tool of selectedNote.toolsUsed) {
        const chipBtn = document.createElement("button");
        chipBtn.type = "button";
        chipBtn.className = "chip chip-btn";
        chipBtn.textContent = tool;
        chipBtn.title = `Filter by ${tool}`;
        chipBtn.addEventListener("click", () => {
          state.filters.tool = tool;
          toolFilter.value = tool;
          renderWorkspace();
        });
        viewerTools.appendChild(chipBtn);
      }
    } else {
      viewerToolsBlock.hidden = true;
    }

    // Linked GitHub repo (strict http/https URL check)
    if (selectedNote.linkedGithubRepo && isSafeHttpUrl(selectedNote.linkedGithubRepo)) {
      viewerRepoBlock.hidden = false;
      viewerRepoLink.href = selectedNote.linkedGithubRepo;
      viewerRepoLink.textContent = selectedNote.linkedGithubRepo;
    } else {
      viewerRepoBlock.hidden = true;
      viewerRepoLink.removeAttribute("href");
      viewerRepoLink.textContent = "";
    }

    // Linked class files
    viewerFiles.innerHTML = "";
    if (selectedNote.linkedClassFiles && selectedNote.linkedClassFiles.length > 0) {
      viewerFilesBlock.hidden = false;
      for (const fileName of selectedNote.linkedClassFiles) {
        const chip = document.createElement("span");
        chip.className = "chip";
        chip.textContent = fileName;
        viewerFiles.appendChild(chip);
      }
    } else {
      viewerFilesBlock.hidden = true;
    }

    // Sanitized Markdown rendering via DOMPurify
    noteRenderedContent.innerHTML = renderMarkdownToSafeHtml(selectedNote.content);
  }

  function renderWorkspace() {
    populateDomainSelects();
    populateToolFilter();
    renderNotesList();
    renderDetailPanel();
  }

  function setFormConfidence(level) {
    const clamped = clampConfidence(level);
    noteConfidenceInput.value = String(clamped);
    confidenceBtns.forEach((btn) => {
      const btnLevel = Number(btn.dataset.level);
      const isSelected = btnLevel === clamped;
      btn.classList.toggle("selected", isSelected);
      btn.setAttribute("aria-pressed", String(isSelected));
    });
  }

  function setEditorTab(tab) {
    const isPreview = tab === "preview";
    writeTabBtn.classList.toggle("active", !isPreview);
    writeTabBtn.setAttribute("aria-selected", String(!isPreview));
    previewTabBtn.classList.toggle("active", isPreview);
    previewTabBtn.setAttribute("aria-selected", String(isPreview));

    noteContentInput.hidden = isPreview;
    notePreviewPane.hidden = !isPreview;
    if (isPreview) {
      notePreviewPane.innerHTML = renderMarkdownToSafeHtml(noteContentInput.value);
    }
  }

  function openCreateForm() {
    state.mode = "create";
    state.editingNoteId = null;
    noteFormHeading.textContent = "New cybersecurity note";
    noteTitleInput.value = "";
    noteDateInput.value = getTodayDateString();
    noteDomainInput.value =
      state.filters.domain !== "all" ? state.filters.domain : CYBER_DOMAINS[0];
    setFormConfidence(3);
    noteToolsInput.value = state.filters.tool !== "all" ? state.filters.tool : "";
    noteRepoInput.value = "";
    noteFilesInput.value = "";
    noteFilePicker.value = "";
    noteContentInput.value = "";
    noteFormError.hidden = true;
    setEditorTab("write");
    renderDetailPanel();
    noteTitleInput.focus();
  }

  function openEditForm(note) {
    state.mode = "edit";
    state.editingNoteId = note.id;
    noteFormHeading.textContent = "Edit cybersecurity note";
    noteTitleInput.value = note.title;
    noteDateInput.value = note.date;
    noteDomainInput.value = note.domain;
    setFormConfidence(note.confidenceLevel);
    noteToolsInput.value = (note.toolsUsed || []).join(", ");
    noteRepoInput.value = note.linkedGithubRepo || "";
    noteFilesInput.value = (note.linkedClassFiles || []).join(", ");
    noteFilePicker.value = "";
    noteContentInput.value = note.content || "";
    noteFormError.hidden = true;
    setEditorTab("write");
    renderDetailPanel();
    noteTitleInput.focus();
  }

  function closeForm() {
    noteFormError.hidden = true;
    state.editingNoteId = null;
    state.mode = state.selectedNoteId ? "view" : "idle";
    renderDetailPanel();
  }

  async function refreshNotes(selectId = null) {
    state.notes = await notesApi.list();
    if (selectId) {
      state.selectedNoteId = selectId;
    } else if (
      state.selectedNoteId &&
      !state.notes.some((note) => note.id === state.selectedNoteId)
    ) {
      state.selectedNoteId = state.notes[0]?.id || null;
    }
    renderWorkspace();
  }

  // Event listeners: Navigation & topbar
  navItems.forEach((item) => {
    item.addEventListener("click", (e) => {
      e.preventDefault();
      switchSection(item.dataset.section);
    });
  });

  goToNotesBtn.addEventListener("click", () => switchSection("notes"));

  document.getElementById("settingsBtn").addEventListener("click", () => {
    showToast("Settings panel will connect once backend preferences are added.");
  });

  document.getElementById("logoutBtn").addEventListener("click", () => {
    showToast("Log out will connect once Supabase auth is wired in.");
  });

  document.getElementById("signupBtn").addEventListener("click", () => {
    showToast("Sign up will connect once Supabase auth is wired in.");
  });

  // Event listeners: Filters
  noteSearchInput.addEventListener("input", (e) => {
    state.filters.search = e.target.value;
    renderNotesList();
  });

  domainFilter.addEventListener("change", (e) => {
    state.filters.domain = e.target.value;
    renderNotesList();
  });

  toolFilter.addEventListener("change", (e) => {
    state.filters.tool = e.target.value;
    renderNotesList();
  });

  function clearAllFilters() {
    state.filters.search = "";
    state.filters.domain = "all";
    state.filters.tool = "all";
    noteSearchInput.value = "";
    domainFilter.value = "all";
    toolFilter.value = "all";
    renderNotesList();
  }

  clearFiltersBtn.addEventListener("click", clearAllFilters);
  emptyClearFiltersBtn.addEventListener("click", clearAllFilters);

  // Event listeners: Note CRUD actions
  newNoteBtn.addEventListener("click", openCreateForm);
  emptyNewNoteBtn.addEventListener("click", openCreateForm);

  seedSampleBtn.addEventListener("click", async () => {
    const sample = await notesApi.seedSample();
    state.mode = "view";
    await refreshNotes(sample.id);
    showToast("Sample cybersecurity note added.");
  });

  editNoteBtn.addEventListener("click", () => {
    const selected = state.notes.find((note) => note.id === state.selectedNoteId);
    if (selected) openEditForm(selected);
  });

  deleteNoteBtn.addEventListener("click", async () => {
    const selected = state.notes.find((note) => note.id === state.selectedNoteId);
    if (!selected) return;

    const confirmed = window.confirm(`Delete "${selected.title}"?`);
    if (!confirmed) return;

    await notesApi.remove(selected.id);
    state.selectedNoteId = null;
    state.mode = "idle";
    await refreshNotes();
    showToast("Note deleted.");
  });

  // Form controls
  confidenceBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      setFormConfidence(btn.dataset.level);
    });
  });

  noteFilePicker.addEventListener("change", (e) => {
    const files = Array.from(e.target.files || []).map((file) => file.name);
    if (files.length === 0) return;
    const merged = parseStringList([...parseStringList(noteFilesInput.value), ...files]);
    noteFilesInput.value = merged.join(", ");
    noteFilePicker.value = "";
  });

  writeTabBtn.addEventListener("click", () => setEditorTab("write"));
  previewTabBtn.addEventListener("click", () => setEditorTab("preview"));
  cancelFormBtn.addEventListener("click", closeForm);
  cancelFormBottomBtn.addEventListener("click", closeForm);

  noteForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    noteFormError.hidden = true;

    const payload = {
      title: noteTitleInput.value,
      date: noteDateInput.value,
      domain: noteDomainInput.value,
      confidenceLevel: Number(noteConfidenceInput.value),
      toolsUsed: noteToolsInput.value,
      linkedGithubRepo: noteRepoInput.value,
      linkedClassFiles: noteFilesInput.value,
      content: noteContentInput.value,
    };

    try {
      let saved;
      if (state.mode === "edit" && state.editingNoteId) {
        saved = await notesApi.update(state.editingNoteId, payload);
        showToast("Note updated.");
      } else {
        saved = await notesApi.create(payload);
        showToast("Note saved.");
      }
      state.editingNoteId = null;
      state.mode = "view";
      await refreshNotes(saved.id);
    } catch (err) {
      noteFormError.textContent = err.message || "Unable to save note.";
      noteFormError.hidden = false;
    }
  });

  // Initialize
  setDailyQuote();
  renderQuickToolsBar();
  refreshNotes().then(() => {
    if (state.notes.length > 0) {
      state.selectedNoteId = state.notes[0].id;
      state.mode = "view";
      renderDetailPanel();
      renderNotesList();
    }
  });
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  initApp();
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    STORAGE_KEY,
    CYBER_DOMAINS,
    COMMON_TOOLS,
    CONFIDENCE_LABELS,
    normalizeNoteInput,
    createLocalStorageNotesRepository,
    filterNotes,
    renderMarkdownToSafeHtml,
    isSafeHttpUrl,
    parseStringList,
    isValidIsoDate,
  };
}
