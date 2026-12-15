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
const ROADMAP_STORAGE_KEY = "bangwo_weekly_roadmap_v1";

const TOPIC_PRIORITIES = ["Core", "Deep Dive"];
const DUE_SOON_HOURS = 48;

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

function generateId(prefix = "item") {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

function generateNoteId() {
  return generateId("note");
}

function generateTopicId() {
  return generateId("topic");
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

function formatLocalDateTimeInput(date) {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  const hours = String(date.getHours()).padStart(2, "0");
  const mins = String(date.getMinutes()).padStart(2, "0");
  return `${year}-${month}-${day}T${hours}:${mins}`;
}

function parseDeadlineDate(value) {
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : new Date(value.getTime());
  }
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed) return null;

  const localMatch = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(trimmed);
  if (localMatch) {
    const [, yStr, mStr, dStr, hhStr, mmStr, ssStr] = localMatch;
    const y = Number(yStr);
    const m = Number(mStr);
    const d = Number(dStr);
    const hh = Number(hhStr);
    const mm = Number(mmStr);
    const ss = Number(ssStr || 0);
    const parsed = new Date(y, m - 1, d, hh, mm, ss, 0);
    if (
      parsed.getFullYear() === y &&
      parsed.getMonth() === m - 1 &&
      parsed.getDate() === d &&
      parsed.getHours() === hh &&
      parsed.getMinutes() === mm &&
      parsed.getSeconds() === ss
    ) {
      return parsed;
    }
    return null;
  }

  const parsed = new Date(trimmed);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

function normalizeDeadlineInput(value) {
  const raw = typeof value === "string" ? value.trim() : "";
  if (!raw) {
    throw new Error("Deadline (date & time) is required.");
  }
  const parsed = parseDeadlineDate(raw);
  if (!parsed) {
    throw new Error("Deadline must be a valid date and time.");
  }
  return formatLocalDateTimeInput(parsed);
}

function normalizeTopicPriority(value) {
  if (value === undefined || value === null || String(value).trim() === "") {
    return TOPIC_PRIORITIES[0];
  }
  const normalized = String(value).trim().toLowerCase();
  if (normalized === "core") return "Core";
  if (normalized === "deep dive" || normalized === "deep-dive" || normalized === "deep_dive") {
    return "Deep Dive";
  }
  throw new Error("Priority must be either 'Core' or 'Deep Dive'.");
}

function normalizeTopicInput(input, existingTopic = null) {
  const source = existingTopic ? { ...existingTopic, ...input } : { ...input };

  const title = typeof source.title === "string" ? source.title.trim() : "";
  if (!title) {
    throw new Error("Topic title is required.");
  }

  const priority = normalizeTopicPriority(source.priority);
  const deadline = normalizeDeadlineInput(source.deadline);
  const completed = Boolean(source.completed);
  const nowIso = new Date().toISOString();

  const linkedNoteId =
    typeof source.linkedNoteId === "string" && source.linkedNoteId.trim()
      ? source.linkedNoteId.trim()
      : null;

  let completedAt = null;
  if (completed) {
    completedAt = existingTopic?.completed
      ? existingTopic.completedAt || nowIso
      : source.completedAt || nowIso;
  }

  return {
    id: existingTopic
      ? existingTopic.id
      : typeof source.id === "string" && source.id.trim()
        ? source.id.trim()
        : generateTopicId(),
    title,
    priority,
    deadline,
    completed,
    completedAt,
    linkedNoteId,
    createdAt: existingTopic?.createdAt || source.createdAt || nowIso,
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

function sortTopicsByUrgency(topics) {
  return [...topics].sort((a, b) => {
    if (Boolean(a.completed) !== Boolean(b.completed)) {
      return a.completed ? 1 : -1;
    }
    const aTime = parseDeadlineDate(a.deadline)?.getTime() ?? Number.MAX_SAFE_INTEGER;
    const bTime = parseDeadlineDate(b.deadline)?.getTime() ?? Number.MAX_SAFE_INTEGER;
    if (aTime !== bTime) return aTime - bTime;
    if (a.priority !== b.priority) {
      return a.priority === "Core" ? -1 : 1;
    }
    return (b.updatedAt || "").localeCompare(a.updatedAt || "");
  });
}

function createLocalStorageRepository({
  storageKey,
  entityName,
  normalize,
  sort,
  storageProvider = null,
}) {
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
            ...normalize(item, item),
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

  function writeAllRaw(items) {
    const storage = getStorage();
    storage.setItem(storageKey, JSON.stringify(items));
  }

  return {
    async list() {
      return sort(readAllRaw());
    },

    async getById(id) {
      const items = readAllRaw();
      return items.find((item) => item.id === id) || null;
    },

    async create(input) {
      const items = readAllRaw();
      const created = normalize(input, null);
      items.push(created);
      writeAllRaw(items);
      return created;
    },

    async update(id, updates) {
      const items = readAllRaw();
      const index = items.findIndex((item) => item.id === id);
      if (index === -1) {
        throw new Error(`${entityName} not found.`);
      }
      const updated = normalize(updates, items[index]);
      items[index] = updated;
      writeAllRaw(items);
      return updated;
    },

    async remove(id) {
      const items = readAllRaw();
      const filtered = items.filter((item) => item.id !== id);
      if (filtered.length === items.length) {
        return false;
      }
      writeAllRaw(filtered);
      return true;
    },
  };
}

function createLocalStorageNotesRepository(storageKey = STORAGE_KEY, storageProvider = null) {
  const baseRepo = createLocalStorageRepository({
    storageKey,
    entityName: "Note",
    normalize: normalizeNoteInput,
    sort: sortNotesNewestFirst,
    storageProvider,
  });

  return {
    ...baseRepo,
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

function createLocalStorageRoadmapRepository(
  storageKey = ROADMAP_STORAGE_KEY,
  storageProvider = null
) {
  const baseRepo = createLocalStorageRepository({
    storageKey,
    entityName: "Topic",
    normalize: normalizeTopicInput,
    sort: sortTopicsByUrgency,
    storageProvider,
  });

  return {
    ...baseRepo,
    async seedSample(referenceDate = new Date()) {
      const now = new Date(referenceDate.getTime());
      const { end: weekEnd } = getWeekBounds(now);

      const clampToWeek = (offsetHours) => {
        const candidate = new Date(now.getTime() + offsetHours * 3600 * 1000);
        if (candidate.getTime() > weekEnd.getTime()) {
          return formatLocalDateTimeInput(weekEnd);
        }
        return formatLocalDateTimeInput(candidate);
      };

      const samples = [
        {
          title: "TCP/IP Handshake & SYN Scan Lab",
          priority: "Core",
          deadline: clampToWeek(-6),
          completed: true,
        },
        {
          title: "HTTP Request Smuggling & Burp Proxy Audit",
          priority: "Core",
          deadline: clampToWeek(18),
          completed: false,
        },
        {
          title: "TLS 1.3 Key Exchange & Cipher Suite Notes",
          priority: "Deep Dive",
          deadline: clampToWeek(54),
          completed: false,
        },
      ];

      const created = [];
      for (const sample of samples) {
        created.push(await this.create(sample));
      }
      return created;
    },
  };
}

// ----------------------------------------------------------------------------
// 3. Roadmap Week Progress, Live Countdown, Filtering & Daily Note Linking
// ----------------------------------------------------------------------------

function getWeekBounds(referenceDate = new Date()) {
  const ref = new Date(referenceDate.getTime());
  const day = ref.getDay(); // 0 (Sun) .. 6 (Sat)
  const diffToMonday = day === 0 ? -6 : 1 - day;

  const start = new Date(ref.getFullYear(), ref.getMonth(), ref.getDate() + diffToMonday, 0, 0, 0, 0);
  const end = new Date(start.getFullYear(), start.getMonth(), start.getDate() + 6, 23, 59, 59, 999);

  const fmt = (d) =>
    d.toLocaleDateString("en-US", { month: "short", day: "numeric" });

  return {
    start,
    end,
    label: `Week of ${fmt(start)} – ${fmt(end)}`,
  };
}

function isWithinWeek(deadlineStr, referenceDate = new Date()) {
  const deadline = parseDeadlineDate(deadlineStr);
  if (!deadline) return false;
  const { start, end } = getWeekBounds(referenceDate);
  const ts = deadline.getTime();
  return ts >= start.getTime() && ts <= end.getTime();
}

function getDefaultTopicDeadline(referenceDate = new Date()) {
  const now = new Date(referenceDate.getTime());
  const { end } = getWeekBounds(now);
  const tomorrow = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1, 23, 59, 0, 0);
  if (tomorrow.getTime() <= end.getTime()) {
    return formatLocalDateTimeInput(tomorrow);
  }
  const todayEnd = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 23, 59, 0, 0);
  return formatLocalDateTimeInput(todayEnd);
}

function formatDeadlineDisplay(deadlineStr) {
  const parsed = parseDeadlineDate(deadlineStr);
  if (!parsed) return String(deadlineStr || "");
  return parsed.toLocaleString("en-US", {
    weekday: "short",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  });
}

function getTopicCountdownState(topic, now = new Date()) {
  if (topic.completed) {
    return {
      status: "completed",
      label: "Completed",
      isWarning: false,
      diffMs: 0,
      days: 0,
      hours: 0,
      minutes: 0,
    };
  }

  const deadlineDate = parseDeadlineDate(topic.deadline);
  const nowDate = now instanceof Date ? now : new Date(now);
  if (!deadlineDate || Number.isNaN(nowDate.getTime())) {
    return {
      status: "upcoming",
      label: "Invalid deadline",
      isWarning: false,
      diffMs: 0,
      days: 0,
      hours: 0,
      minutes: 0,
    };
  }

  const diffMs = deadlineDate.getTime() - nowDate.getTime();
  const absMs = Math.abs(diffMs);
  const days = Math.floor(absMs / 86400000);
  const hours = Math.floor((absMs % 86400000) / 3600000);
  const minutes = Math.floor((absMs % 3600000) / 60000);

  const formatDuration = () => {
    if (days > 0) return `${days}d ${hours}h`;
    if (hours > 0) return `${hours}h ${minutes}m`;
    return `${Math.max(1, minutes)}m`;
  };

  if (diffMs <= 0) {
    return {
      status: "overdue",
      label: `Overdue · ${formatDuration()}`,
      isWarning: true,
      diffMs,
      days,
      hours,
      minutes,
    };
  }

  const isDueSoonCore =
    topic.priority === "Core" && diffMs <= DUE_SOON_HOURS * 3600 * 1000;

  if (isDueSoonCore) {
    return {
      status: "due-soon",
      label: `Due soon · ${formatDuration()} left`,
      isWarning: true,
      diffMs,
      days,
      hours,
      minutes,
    };
  }

  return {
    status: "upcoming",
    label: `${formatDuration()} left`,
    isWarning: false,
    diffMs,
    days,
    hours,
    minutes,
  };
}

function calculateWeeklyProgress(topics, referenceDate = new Date()) {
  const { start, end, label } = getWeekBounds(referenceDate);
  const weekTopics = (topics || []).filter((topic) => isWithinWeek(topic.deadline, referenceDate));
  const total = weekTopics.length;
  const completed = weekTopics.filter((topic) => topic.completed).length;
  const percentage = total === 0 ? 0 : Math.round((completed / total) * 100);

  let overdueCount = 0;
  let dueSoonCount = 0;
  let corePendingCount = 0;

  for (const topic of weekTopics) {
    if (topic.completed) continue;
    if (topic.priority === "Core") corePendingCount += 1;
    const countdown = getTopicCountdownState(topic, referenceDate);
    if (countdown.status === "overdue") overdueCount += 1;
    else if (countdown.status === "due-soon") dueSoonCount += 1;
  }

  return {
    total,
    completed,
    percentage,
    overdueCount,
    dueSoonCount,
    corePendingCount,
    weekStart: start,
    weekEnd: end,
    weekLabel: label,
  };
}

function filterRoadmapTopics(topics, filters = {}, now = new Date()) {
  const query = (filters.search || "").trim().toLowerCase();
  const weekScope = filters.week || "all";
  const priorityFilter = filters.priority || "all";
  const statusFilter = filters.status || "all";

  return (topics || []).filter((topic) => {
    if (weekScope === "this-week" && !isWithinWeek(topic.deadline, now)) {
      return false;
    }

    if (priorityFilter !== "all" && topic.priority !== priorityFilter) {
      return false;
    }

    if (statusFilter === "pending" && topic.completed) {
      return false;
    }
    if (statusFilter === "completed" && !topic.completed) {
      return false;
    }
    if (statusFilter === "warning") {
      const countdown = getTopicCountdownState(topic, now);
      if (!countdown.isWarning) return false;
    }

    if (query) {
      const haystack = `${topic.title}\n${topic.priority}\n${topic.deadline}`.toLowerCase();
      if (!haystack.includes(query)) return false;
    }

    return true;
  });
}

function buildDailyNoteFromTopic(topic) {
  const content = [
    "## Weekly Study Topic Completed",
    `- **Topic:** ${topic.title}`,
    `- **Priority:** ${topic.priority}`,
    `- **Deadline:** ${formatDeadlineDisplay(topic.deadline)}`,
    "",
    "## Key Takeaways",
    "- ",
  ].join("\n");

  return {
    title: topic.title,
    date: getTodayDateString(),
    domain: CYBER_DOMAINS[0],
    toolsUsed: [],
    confidenceLevel: 3,
    content,
  };
}

// ----------------------------------------------------------------------------
// 4. Filtering & XSS-Safe Markdown + DOMPurify Rendering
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
// 5. Browser Application & UI Wiring
// ----------------------------------------------------------------------------

function initApp() {
  const notesApi = createLocalStorageNotesRepository(STORAGE_KEY);
  const roadmapApi = createLocalStorageRoadmapRepository(ROADMAP_STORAGE_KEY);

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
    roadmapTopics: [],
    editingTopicId: null,
    recentlyCompletedTopicId: null,
    roadmapFilters: {
      search: "",
      week: "all",
      priority: "all",
      status: "all",
    },
  };

  // Core layout elements
  const navItems = document.querySelectorAll(".nav-item");
  const heroSection = document.getElementById("heroSection");
  const notesSection = document.getElementById("notesSection");
  const roadmapSection = document.getElementById("roadmapSection");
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
  const viewerRoadmapBlock = document.getElementById("viewerRoadmapBlock");
  const viewerRoadmapTopics = document.getElementById("viewerRoadmapTopics");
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

  // Roadmap DOM elements
  const roadmapCountEl = document.getElementById("roadmapCount");
  const seedRoadmapSampleBtn = document.getElementById("seedRoadmapSampleBtn");
  const focusNewTopicBtn = document.getElementById("focusNewTopicBtn");
  const roadmapWeekRangeEl = document.getElementById("roadmapWeekRange");
  const roadmapProgressStatsEl = document.getElementById("roadmapProgressStats");
  const roadmapProgressPctEl = document.getElementById("roadmapProgressPct");
  const roadmapProgressBar = document.getElementById("roadmapProgressBar");
  const roadmapProgressFill = document.getElementById("roadmapProgressFill");
  const roadmapSummaryChips = document.getElementById("roadmapSummaryChips");

  const topicForm = document.getElementById("topicForm");
  const topicFormHeading = document.getElementById("topicFormHeading");
  const cancelTopicEditBtn = document.getElementById("cancelTopicEditBtn");
  const topicTitleInput = document.getElementById("topicTitleInput");
  const topicPriorityInput = document.getElementById("topicPriorityInput");
  const topicDeadlineInput = document.getElementById("topicDeadlineInput");
  const topicCompletedInput = document.getElementById("topicCompletedInput");
  const topicLinkedNoteGroup = document.getElementById("topicLinkedNoteGroup");
  const topicLinkedNoteInput = document.getElementById("topicLinkedNoteInput");
  const topicFormError = document.getElementById("topicFormError");
  const saveTopicBtn = document.getElementById("saveTopicBtn");

  const roadmapSearchInput = document.getElementById("roadmapSearchInput");
  const roadmapWeekFilter = document.getElementById("roadmapWeekFilter");
  const roadmapPriorityFilter = document.getElementById("roadmapPriorityFilter");
  const roadmapStatusFilter = document.getElementById("roadmapStatusFilter");
  const clearRoadmapFiltersBtn = document.getElementById("clearRoadmapFiltersBtn");
  const roadmapList = document.getElementById("roadmapList");
  const roadmapEmpty = document.getElementById("roadmapEmpty");
  const roadmapEmptyTitle = document.getElementById("roadmapEmptyTitle");
  const roadmapEmptyCopy = document.getElementById("roadmapEmptyCopy");
  const emptyFocusTopicBtn = document.getElementById("emptyFocusTopicBtn");
  const emptyClearRoadmapFiltersBtn = document.getElementById("emptyClearRoadmapFiltersBtn");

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
    if (roadmapSection) {
      roadmapSection.hidden = section !== "roadmap";
    }
    if (section === "roadmap") {
      updateLiveCountdowns();
    }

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

    // Linked roadmap topics
    if (viewerRoadmapBlock && viewerRoadmapTopics) {
      viewerRoadmapTopics.innerHTML = "";
      const linkedTopics = state.roadmapTopics.filter(
        (topic) => topic.linkedNoteId === selectedNote.id
      );
      if (linkedTopics.length > 0) {
        viewerRoadmapBlock.hidden = false;
        for (const topic of linkedTopics) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "chip chip-btn";
          btn.textContent = `${topic.priority} · ${topic.title}`;
          btn.title = "View in Weekly Roadmap & Deadlines";
          btn.addEventListener("click", () => {
            switchSection("roadmap");
          });
          viewerRoadmapTopics.appendChild(btn);
        }
      } else {
        viewerRoadmapBlock.hidden = true;
      }
    }

    // Sanitized Markdown rendering via DOMPurify
    noteRenderedContent.innerHTML = renderMarkdownToSafeHtml(selectedNote.content);
  }

  function renderWorkspace() {
    populateDomainSelects();
    populateToolFilter();
    renderNotesList();
    renderDetailPanel();
    populateTopicLinkedNoteSelect();
    renderRoadmapWorkspace();
  }

  // --------------------------------------------------------------------------
  // Weekly Roadmap & Deadlines UI Rendering & Actions
  // --------------------------------------------------------------------------

  function populateTopicLinkedNoteSelect(selectedId = null) {
    if (!topicLinkedNoteInput) return;
    const prevValue = selectedId !== null ? selectedId : topicLinkedNoteInput.value;
    topicLinkedNoteInput.innerHTML = "";

    const emptyOpt = document.createElement("option");
    emptyOpt.value = "";
    emptyOpt.textContent =
      state.notes.length > 0
        ? "No daily note linked (select one or link after saving)"
        : "No daily notes yet — you can auto-create one after saving";
    topicLinkedNoteInput.appendChild(emptyOpt);

    for (const note of state.notes) {
      const opt = document.createElement("option");
      opt.value = note.id;
      opt.textContent = `${note.date} — ${note.title}`;
      topicLinkedNoteInput.appendChild(opt);
    }

    const exists = state.notes.some((n) => n.id === prevValue);
    topicLinkedNoteInput.value = exists ? prevValue : "";
  }

  function syncTopicFormLinkedNoteVisibility() {
    if (!topicLinkedNoteGroup || !topicCompletedInput) return;
    topicLinkedNoteGroup.hidden = !topicCompletedInput.checked;
  }

  function resetTopicForm() {
    state.editingTopicId = null;
    topicFormHeading.textContent = "Add weekly study topic";
    saveTopicBtn.textContent = "Add topic";
    cancelTopicEditBtn.hidden = true;
    topicTitleInput.value = "";
    topicPriorityInput.value = TOPIC_PRIORITIES[0];
    topicDeadlineInput.value = getDefaultTopicDeadline();
    topicCompletedInput.checked = false;
    topicFormError.hidden = true;
    populateTopicLinkedNoteSelect("");
    syncTopicFormLinkedNoteVisibility();
  }

  function startEditTopic(topic) {
    state.editingTopicId = topic.id;
    topicFormHeading.textContent = "Edit weekly study topic";
    saveTopicBtn.textContent = "Save changes";
    cancelTopicEditBtn.hidden = false;
    topicTitleInput.value = topic.title;
    topicPriorityInput.value = topic.priority;
    topicDeadlineInput.value = topic.deadline;
    topicCompletedInput.checked = Boolean(topic.completed);
    topicFormError.hidden = true;
    populateTopicLinkedNoteSelect(topic.linkedNoteId || "");
    syncTopicFormLinkedNoteVisibility();
    topicTitleInput.focus();
  }

  function renderWeeklyProgress() {
    if (!roadmapProgressBar) return;
    const now = new Date();
    const progress = calculateWeeklyProgress(state.roadmapTopics, now);

    roadmapWeekRangeEl.textContent = progress.weekLabel;
    roadmapProgressStatsEl.textContent =
      progress.total === 0
        ? "No topics scheduled for this week yet"
        : `${progress.completed} of ${progress.total} topic${progress.total === 1 ? "" : "s"} completed this week`;

    roadmapProgressPctEl.textContent = `${progress.percentage}%`;
    roadmapProgressFill.style.width = `${progress.percentage}%`;
    roadmapProgressBar.setAttribute("aria-valuenow", String(progress.percentage));

    roadmapSummaryChips.innerHTML = "";
    const addMetaChip = (text, extraClass = "") => {
      const chip = document.createElement("span");
      chip.className = extraClass ? `chip ${extraClass}` : "chip";
      chip.textContent = text;
      roadmapSummaryChips.appendChild(chip);
    };

    if (progress.total > 0) {
      addMetaChip(`${progress.corePendingCount} Core pending`);
      if (progress.overdueCount > 0) {
        addMetaChip(`${progress.overdueCount} Overdue`, "countdown-overdue");
      }
      if (progress.dueSoonCount > 0) {
        addMetaChip(`${progress.dueSoonCount} Core due soon`, "countdown-due-soon");
      }
    }
  }

  function hasActiveRoadmapFilters() {
    return (
      state.roadmapFilters.search.trim() !== "" ||
      state.roadmapFilters.week !== "all" ||
      state.roadmapFilters.priority !== "all" ||
      state.roadmapFilters.status !== "all"
    );
  }

  function openLinkedNote(noteId) {
    const note = state.notes.find((n) => n.id === noteId);
    if (!note) {
      showToast("Linked daily note was not found.");
      return;
    }
    state.selectedNoteId = note.id;
    state.mode = "view";
    switchSection("notes");
    renderWorkspace();
  }

  async function linkTopicToNote(topicId, noteId) {
    await roadmapApi.update(topicId, {
      completed: true,
      linkedNoteId: noteId || null,
    });
    state.recentlyCompletedTopicId = null;
    await refreshRoadmap();
    renderDetailPanel();
  }

  async function createAndLinkDailyNoteForTopic(topic) {
    const createdNote = await notesApi.create(buildDailyNoteFromTopic(topic));
    await roadmapApi.update(topic.id, {
      completed: true,
      linkedNoteId: createdNote.id,
    });
    state.recentlyCompletedTopicId = null;
    await refreshNotes(createdNote.id);
    await refreshRoadmap();
    showToast("Daily note created and linked to completed topic.");
  }

  function buildTopicNoteLinkBar(topic) {
    const bar = document.createElement("div");
    bar.className = "topic-note-link-bar";

    const linkedNote = topic.linkedNoteId
      ? state.notes.find((note) => note.id === topic.linkedNoteId) || null
      : null;

    const label = document.createElement("span");
    label.className = "topic-note-link-label";

    const controls = document.createElement("div");
    controls.className = "topic-note-link-controls";

    if (linkedNote) {
      label.textContent = `Linked daily note: ${linkedNote.title} (${linkedNote.date})`;

      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "primary-btn compact-btn";
      openBtn.textContent = "Open daily note";
      openBtn.addEventListener("click", () => openLinkedNote(linkedNote.id));

      const unlinkBtn = document.createElement("button");
      unlinkBtn.type = "button";
      unlinkBtn.className = "text-btn compact-btn";
      unlinkBtn.textContent = "Unlink";
      unlinkBtn.addEventListener("click", async () => {
        await linkTopicToNote(topic.id, null);
        showToast("Daily note unlinked.");
      });

      controls.append(openBtn, unlinkBtn);
    } else {
      label.textContent =
        state.recentlyCompletedTopicId === topic.id
          ? "Topic completed — link to a daily note:"
          : "Link completed topic to a daily note:";

      if (state.notes.length > 0) {
        const select = document.createElement("select");
        select.className = "input-control topic-note-select";
        select.setAttribute("aria-label", `Link ${topic.title} to a daily note`);

        const placeholderOpt = document.createElement("option");
        placeholderOpt.value = "";
        placeholderOpt.textContent = "Select existing daily note...";
        select.appendChild(placeholderOpt);

        for (const note of state.notes) {
          const opt = document.createElement("option");
          opt.value = note.id;
          opt.textContent = `${note.date} — ${note.title}`;
          select.appendChild(opt);
        }

        select.addEventListener("change", async (e) => {
          const chosenId = e.target.value;
          if (!chosenId) return;
          await linkTopicToNote(topic.id, chosenId);
          showToast("Topic linked to daily note.");
        });

        controls.appendChild(select);
      }

      const createNoteBtn = document.createElement("button");
      createNoteBtn.type = "button";
      createNoteBtn.className = "primary-btn compact-btn";
      createNoteBtn.textContent = "+ Create daily note";
      createNoteBtn.addEventListener("click", async () => {
        await createAndLinkDailyNoteForTopic(topic);
      });

      controls.appendChild(createNoteBtn);
    }

    bar.append(label, controls);
    return bar;
  }

  function applyTopicCardCountdownStyles(card, badge, topic, now = new Date()) {
    const countdown = getTopicCountdownState(topic, now);
    card.classList.toggle("is-overdue", countdown.status === "overdue");
    card.classList.toggle("is-due-soon", countdown.status === "due-soon");
    card.classList.toggle("is-completed", countdown.status === "completed");

    badge.className = `countdown-badge countdown-${countdown.status}`;
    badge.textContent = countdown.label;
  }

  function renderRoadmapList() {
    if (!roadmapList) return;
    const now = new Date();
    const filtered = filterRoadmapTopics(state.roadmapTopics, state.roadmapFilters, now);
    const activeFilters = hasActiveRoadmapFilters();

    roadmapCountEl.textContent = activeFilters
      ? `${filtered.length} / ${state.roadmapTopics.length}`
      : String(state.roadmapTopics.length);

    clearRoadmapFiltersBtn.hidden = !activeFilters;
    seedRoadmapSampleBtn.hidden = state.roadmapTopics.length > 0;
    roadmapList.innerHTML = "";

    if (filtered.length === 0) {
      roadmapEmpty.hidden = false;
      if (state.roadmapTopics.length === 0) {
        roadmapEmptyTitle.textContent = "No study topics yet";
        roadmapEmptyCopy.textContent =
          "Add your weekly Core and Deep Dive topics with deadlines to track live countdowns and progress.";
        emptyFocusTopicBtn.hidden = false;
        emptyClearRoadmapFiltersBtn.hidden = true;
      } else {
        roadmapEmptyTitle.textContent = "No matching study topics";
        roadmapEmptyCopy.textContent =
          "Try clearing the search, week, priority, or status filter.";
        emptyFocusTopicBtn.hidden = true;
        emptyClearRoadmapFiltersBtn.hidden = false;
      }
      return;
    }

    roadmapEmpty.hidden = true;

    for (const topic of filtered) {
      const card = document.createElement("article");
      card.className = "topic-card";
      card.dataset.topicId = topic.id;

      const mainRow = document.createElement("div");
      mainRow.className = "topic-card-main";

      const left = document.createElement("div");
      left.className = "topic-card-left";

      const checkBtn = document.createElement("button");
      checkBtn.type = "button";
      checkBtn.className = topic.completed ? "topic-check-btn checked" : "topic-check-btn";
      checkBtn.setAttribute("aria-pressed", String(Boolean(topic.completed)));
      checkBtn.setAttribute(
        "aria-label",
        topic.completed ? `Mark "${topic.title}" as incomplete` : `Mark "${topic.title}" as completed`
      );
      checkBtn.textContent = topic.completed ? "✓" : "";
      checkBtn.addEventListener("click", async () => {
        const nextCompleted = !topic.completed;
        await roadmapApi.update(topic.id, { completed: nextCompleted });
        state.recentlyCompletedTopicId = nextCompleted ? topic.id : null;
        await refreshRoadmap();
        renderDetailPanel();
        if (nextCompleted) {
          showToast(
            topic.linkedNoteId
              ? "Topic completed."
              : "Topic completed — link it to a daily note below."
          );
        } else {
          showToast("Topic marked as pending.");
        }
      });

      const info = document.createElement("div");
      info.className = "topic-card-info";

      const titleEl = document.createElement("h3");
      titleEl.className = "topic-card-title";
      titleEl.textContent = topic.title;

      const metaRow = document.createElement("div");
      metaRow.className = "topic-card-meta";

      const priorityBadge = document.createElement("span");
      priorityBadge.className =
        topic.priority === "Core"
          ? "priority-badge priority-core"
          : "priority-badge priority-deep";
      priorityBadge.textContent = topic.priority;

      const deadlineText = document.createElement("span");
      deadlineText.textContent = `Due ${formatDeadlineDisplay(topic.deadline)}`;

      metaRow.append(priorityBadge, deadlineText);
      info.append(titleEl, metaRow);
      left.append(checkBtn, info);

      const right = document.createElement("div");
      right.className = "topic-card-right";

      const countdownBadge = document.createElement("span");
      countdownBadge.dataset.countdownFor = topic.id;
      applyTopicCardCountdownStyles(card, countdownBadge, topic, now);

      const actions = document.createElement("div");
      actions.className = "topic-actions";

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "text-btn compact-btn";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", () => startEditTopic(topic));

      const deleteBtn = document.createElement("button");
      deleteBtn.type = "button";
      deleteBtn.className = "text-btn compact-btn danger-text";
      deleteBtn.textContent = "Delete";
      deleteBtn.addEventListener("click", async () => {
        const confirmed = window.confirm(`Delete study topic "${topic.title}"?`);
        if (!confirmed) return;
        await roadmapApi.remove(topic.id);
        if (state.editingTopicId === topic.id) {
          resetTopicForm();
        }
        await refreshRoadmap();
        renderDetailPanel();
        showToast("Study topic deleted.");
      });

      actions.append(editBtn, deleteBtn);
      right.append(countdownBadge, actions);
      mainRow.append(left, right);
      card.appendChild(mainRow);

      // Automatically allow linking a completed topic to a daily note
      if (topic.completed) {
        card.appendChild(buildTopicNoteLinkBar(topic));
      }

      roadmapList.appendChild(card);
    }
  }

  function renderRoadmapWorkspace() {
    renderWeeklyProgress();
    renderRoadmapList();
  }

  function updateLiveCountdowns() {
    if (!roadmapList || state.roadmapTopics.length === 0) return;
    const now = new Date();
    const topicById = new Map(state.roadmapTopics.map((t) => [t.id, t]));
    const cards = roadmapList.querySelectorAll("[data-topic-id]");
    for (const card of cards) {
      const topic = topicById.get(card.dataset.topicId);
      if (!topic) continue;
      const badge = card.querySelector(`[data-countdown-for="${topic.id}"]`);
      if (badge) {
        applyTopicCardCountdownStyles(card, badge, topic, now);
      }
    }
    renderWeeklyProgress();
  }

  async function refreshRoadmap() {
    state.roadmapTopics = await roadmapApi.list();
    renderRoadmapWorkspace();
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
    // Unlink deleted note from any roadmap topics referencing it
    const referencingTopics = state.roadmapTopics.filter(
      (topic) => topic.linkedNoteId === selected.id
    );
    for (const topic of referencingTopics) {
      await roadmapApi.update(topic.id, { linkedNoteId: null });
    }
    state.selectedNoteId = null;
    state.mode = "idle";
    await refreshRoadmap();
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

  // Event listeners: Roadmap & Deadlines
  if (topicCompletedInput) {
    topicCompletedInput.addEventListener("change", () => {
      syncTopicFormLinkedNoteVisibility();
    });
  }

  if (cancelTopicEditBtn) {
    cancelTopicEditBtn.addEventListener("click", resetTopicForm);
  }

  if (focusNewTopicBtn) {
    focusNewTopicBtn.addEventListener("click", () => {
      resetTopicForm();
      topicTitleInput.focus();
    });
  }

  if (emptyFocusTopicBtn) {
    emptyFocusTopicBtn.addEventListener("click", () => {
      resetTopicForm();
      topicTitleInput.focus();
    });
  }

  if (seedRoadmapSampleBtn) {
    seedRoadmapSampleBtn.addEventListener("click", async () => {
      await roadmapApi.seedSample();
      await refreshRoadmap();
      showToast("Sample weekly roadmap topics loaded.");
    });
  }

  if (roadmapSearchInput) {
    roadmapSearchInput.addEventListener("input", (e) => {
      state.roadmapFilters.search = e.target.value;
      renderRoadmapList();
    });
  }

  if (roadmapWeekFilter) {
    roadmapWeekFilter.addEventListener("change", (e) => {
      state.roadmapFilters.week = e.target.value;
      renderRoadmapList();
    });
  }

  if (roadmapPriorityFilter) {
    roadmapPriorityFilter.addEventListener("change", (e) => {
      state.roadmapFilters.priority = e.target.value;
      renderRoadmapList();
    });
  }

  if (roadmapStatusFilter) {
    roadmapStatusFilter.addEventListener("change", (e) => {
      state.roadmapFilters.status = e.target.value;
      renderRoadmapList();
    });
  }

  function clearAllRoadmapFilters() {
    state.roadmapFilters.search = "";
    state.roadmapFilters.week = "all";
    state.roadmapFilters.priority = "all";
    state.roadmapFilters.status = "all";
    roadmapSearchInput.value = "";
    roadmapWeekFilter.value = "all";
    roadmapPriorityFilter.value = "all";
    roadmapStatusFilter.value = "all";
    renderRoadmapList();
  }

  if (clearRoadmapFiltersBtn) {
    clearRoadmapFiltersBtn.addEventListener("click", clearAllRoadmapFilters);
  }
  if (emptyClearRoadmapFiltersBtn) {
    emptyClearRoadmapFiltersBtn.addEventListener("click", clearAllRoadmapFilters);
  }

  if (topicForm) {
    topicForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      topicFormError.hidden = true;

      const isCompleted = topicCompletedInput.checked;
      const payload = {
        title: topicTitleInput.value,
        priority: topicPriorityInput.value,
        deadline: topicDeadlineInput.value,
        completed: isCompleted,
        linkedNoteId: isCompleted ? topicLinkedNoteInput.value || null : null,
      };

      try {
        let saved;
        if (state.editingTopicId) {
          saved = await roadmapApi.update(state.editingTopicId, payload);
          showToast("Study topic updated.");
        } else {
          saved = await roadmapApi.create(payload);
          showToast(
            saved.completed && !saved.linkedNoteId
              ? "Completed topic added — you can link it to a daily note below."
              : "Study topic added."
          );
        }
        state.recentlyCompletedTopicId = saved.completed && !saved.linkedNoteId ? saved.id : null;
        resetTopicForm();
        await refreshRoadmap();
        renderDetailPanel();
      } catch (err) {
        topicFormError.textContent = err.message || "Unable to save study topic.";
        topicFormError.hidden = false;
      }
    });
  }

  // Initialize
  setDailyQuote();
  renderQuickToolsBar();
  resetTopicForm();
  Promise.all([notesApi.list(), roadmapApi.list()]).then(([notes, topics]) => {
    state.notes = notes;
    state.roadmapTopics = topics;
    if (state.notes.length > 0) {
      state.selectedNoteId = state.notes[0].id;
      state.mode = "view";
    }
    renderWorkspace();
  });

  setInterval(() => {
    if (state.activeSection === "roadmap") {
      updateLiveCountdowns();
    }
  }, 10000);
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  initApp();
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    STORAGE_KEY,
    ROADMAP_STORAGE_KEY,
    CYBER_DOMAINS,
    COMMON_TOOLS,
    CONFIDENCE_LABELS,
    TOPIC_PRIORITIES,
    DUE_SOON_HOURS,
    normalizeNoteInput,
    normalizeTopicInput,
    normalizeTopicPriority,
    normalizeDeadlineInput,
    parseDeadlineDate,
    formatLocalDateTimeInput,
    createLocalStorageNotesRepository,
    createLocalStorageRoadmapRepository,
    getWeekBounds,
    isWithinWeek,
    getDefaultTopicDeadline,
    formatDeadlineDisplay,
    sortTopicsByUrgency,
    calculateWeeklyProgress,
    getTopicCountdownState,
    filterRoadmapTopics,
    buildDailyNoteFromTopic,
    filterNotes,
    renderMarkdownToSafeHtml,
    isSafeHttpUrl,
    parseStringList,
    isValidIsoDate,
  };
}
