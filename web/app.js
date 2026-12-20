// AgentWazuh Dashboard Controller (Version 16.0 Strict API-Driven & User Chat Render Release)
document.addEventListener("DOMContentLoaded", () => {
    // Safe Mermaid initialization with global error suppression
    function initMermaidSafe() {
        if (!window.mermaid) return;
        try {
            mermaid.initialize({
                startOnLoad: false,
                theme: 'dark',
                securityLevel: 'loose'
            });
            if (typeof mermaid.setParseErrorHandler === "function") {
                mermaid.setParseErrorHandler((err) => {
                    console.warn("Suppressed Mermaid syntax parse error:", err);
                });
            }
            mermaid.parseError = function(err) {
                console.warn("Suppressed Mermaid parseError:", err);
            };
        } catch (e) {
            console.warn("Mermaid init error:", e);
        }
    }
    initMermaidSafe();

    let globalState = {
        network_topology: [],
        device_nodes: [],
        ip_addresses: [],
        cached_rules: [],
        active_forms: []
    };

    const CHAT_SESSION_CACHE_KEY = "agentwazuh.activeChatSessionId";
    const dashboardChatPath = (id) => `/dashboard/chats/${encodeURIComponent(id)}`;
    const sessionIdFromUrl = () => {
        const match = window.location.pathname.match(/^\/dashboard\/chats\/([^/]+)\/?$/);
        return match ? decodeURIComponent(match[1]) : null;
    };
    const setChatUrl = (id, replace = false) => {
        const target = id ? dashboardChatPath(id) : "/dashboard";
        const method = replace ? "replaceState" : "pushState";
        if (window.location.pathname !== target) window.history[method]({ chatSessionId: id || null }, "", target);
        if (id) localStorage.setItem(CHAT_SESSION_CACHE_KEY, id);
        else localStorage.removeItem(CHAT_SESSION_CACHE_KEY);
    };

    let current_session_id = sessionIdFromUrl() || localStorage.getItem(CHAT_SESSION_CACHE_KEY);
    if (current_session_id) localStorage.setItem(CHAT_SESSION_CACHE_KEY, current_session_id);

    async function pollWazuhStatus() {
        try {
            const res = await fetch("/api/wazuh/status", { credentials: "same-origin" });
            const data = await res.json();
            
            // support both dashboard (status-wazuh-ip) and other pages (status-host)
            const statusIpEl = document.getElementById("status-wazuh-ip") || document.getElementById("status-host");
            const indicatorEl = document.querySelector(".header-status .status-indicator");
            
            if (statusIpEl && indicatorEl) {
                statusIpEl.textContent = `Wazuh Server: ${data.wazuh_host || "N/A"}`;
                if (data.status === "online") {
                    indicatorEl.className = "status-indicator online";
                } else if (data.status === "offline") {
                    indicatorEl.className = "status-indicator offline";
                } else {
                    indicatorEl.className = "status-indicator warning";
                }
            }
        } catch (err) {
            console.error("Failed to poll Wazuh status:", err);
            const indicatorEl = document.querySelector(".header-status .status-indicator");
            if (indicatorEl) indicatorEl.className = "status-indicator offline";
        }
    }
    
    // Poll every 3 seconds
    setInterval(pollWazuhStatus, 3000);
    pollWazuhStatus();

    async function loadChatHistoryList() {
        try {
            const res = await fetch("/api/chat/history", { credentials: "same-origin" });
            const data = await res.json();
            const tree = document.getElementById("history-list");
            if (!tree) return;
            tree.innerHTML = "";
            
            if (!data.sessions || data.sessions.length === 0) {
                tree.innerHTML = '<div class="loading-state">Chưa có lịch sử.</div>';
                return;
            }

            const groups = {};
            data.sessions.forEach(s => {
                const proj = s.project_name || "Default Project";
                if (!groups[proj]) groups[proj] = [];
                groups[proj].push(s);
            });

            for (const proj in groups) {
                const groupDiv = document.createElement("div");
                groupDiv.className = "history-group";
                
                const groupHeader = document.createElement("div");
                groupHeader.className = "history-group-header";
                groupHeader.innerHTML = `
                    <span class="history-group-name"><i class="fa-regular fa-folder-open"></i> ${escapeHtml(proj)}</span>
                    <button class="btn-history-action" title="Đổi Tên Dự Án này" onclick="event.stopPropagation(); window.promptRenameProject('${escapeHtml(proj)}')">
                        <i class="fa-solid fa-pen-to-square"></i>
                    </button>
                `;
                groupDiv.appendChild(groupHeader);

                const listDiv = document.createElement("div");
                groups[proj].forEach(s => {
                    const item = document.createElement("div");
                    item.className = "history-item";
                    item.dataset.sessionId = s.id;
                    item.title = `Session ID: ${s.id}`;
                    if (s.id === current_session_id) item.classList.add("active");

                    const titleSpan = document.createElement("span");
                    titleSpan.className = "history-item-title";
                    titleSpan.innerHTML = `<i class="fa-solid fa-message"></i> ${escapeHtml(s.title)}`;
                    titleSpan.onclick = () => loadChatSession(s.id);
                    item.appendChild(titleSpan);

                    const actionsDiv = document.createElement("div");
                    actionsDiv.className = "history-item-actions";
                    actionsDiv.innerHTML = `
                        <button class="btn-history-action" title="Đổi Tên Hội Thoại" onclick="event.stopPropagation(); window.promptRenameSession('${s.id}', '${escapeHtml(s.title)}', '${escapeHtml(proj)}')">
                            <i class="fa-solid fa-pen"></i>
                        </button>
                        <button class="btn-history-action danger" title="Xóa Hội Thoại" onclick="event.stopPropagation(); window.promptDeleteSession('${s.id}')">
                            <i class="fa-solid fa-trash-can"></i>
                        </button>
                    `;
                    item.appendChild(actionsDiv);

                    listDiv.appendChild(item);
                });
                groupDiv.appendChild(listDiv);
                tree.appendChild(groupDiv);
            }
        } catch (e) {
            console.error("Error loading chat history:", e);
        }
    }

    window.promptRenameProject = async function(oldProjectName) {
        const newProjectName = prompt(`✏️ Nhập TÊN DỰ ÁN MỚI cho nhóm "${oldProjectName}":`, oldProjectName);
        if (!newProjectName || newProjectName.trim() === "" || newProjectName.trim() === oldProjectName) return;

        try {
            const res = await fetch("/api/chat/project/rename", {
                method: "PUT",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ old_project_name: oldProjectName, new_project_name: newProjectName.trim() }),
                credentials: "same-origin"
            });
            const data = await res.json();
            if (res.ok) {
                await loadChatHistoryList();
            } else {
                alert(data.detail || "Lỗi đổi tên dự án.");
            }
        } catch (e) {
            alert(`Lỗi đổi tên dự án: ${e}`);
        }
    };

    window.promptRenameSession = async function(sessionId, currentTitle, currentProject) {
        const newTitle = prompt(`✏️ ĐỔI TÊN HỘI THOẠI:`, currentTitle);
        if (newTitle === null) return;
        
        const newProject = prompt(`📁 THUỘC DỰ ÁN (Project):`, currentProject);
        if (newProject === null) return;

        try {
            const res = await fetch(`/api/chat/history/${sessionId}/rename`, {
                method: "PUT",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ title: newTitle.trim() || currentTitle, project_name: newProject.trim() || currentProject }),
                credentials: "same-origin"
            });
            if (res.ok) {
                await loadChatHistoryList();
            }
        } catch (e) {
            alert(`Lỗi đổi tên hội thoại: ${e}`);
        }
    };

    window.promptDeleteSession = async function(sessionId) {
        if (!confirm("🗑️ Bạn có chắc chắn muốn xóa cuộc hội thoại này?")) return;
        try {
            const res = await fetch(`/api/chat/history/${sessionId}`, {
                method: "DELETE",
                credentials: "same-origin"
            });
            if (res.ok) {
                if (current_session_id === sessionId) {
                    current_session_id = null;
                    setChatUrl(null);
                    renderWelcomeMessage();
                }
                await loadChatHistoryList();
            }
        } catch (e) {
            alert(`Lỗi xóa hội thoại: ${e}`);
        }
    };

    function renderWelcomeMessage() {
        const stream = chatStream || document.getElementById("chat-stream");
        if (stream) {
            stream.innerHTML = `
                <div class="chat-bubble system">
                    <i class="fa-solid fa-robot avatar"></i>
                    <div class="bubble-content">
                        <strong>AgentWazuh · Trợ lý SOC</strong>
                        <p>Chào Analyst! Tôi nhận dữ liệu từ Wazuh, tương quan các alert liên quan và dùng Gemini để tạo báo cáo incident hoặc hướng dẫn xử lý. Mở <strong>Cài đặt → AI Engine</strong> để kiểm tra API key.</p>
                    </div>
                </div>
            `;
        }
    }

    async function createNewChat() {
        current_session_id = null;
        setChatUrl(null);
        renderWelcomeMessage();
        document.querySelectorAll(".history-item.active").forEach(el => el.classList.remove("active"));
    }

    let sessionCreationPromise = null;

    async function ensureChatSession(initialTitle = "New Conversation") {
        if (current_session_id) return current_session_id;
        if (sessionCreationPromise) {
            return await sessionCreationPromise;
        }

        sessionCreationPromise = (async () => {
            try {
                let cleanTitle = (initialTitle || "New Conversation").trim().replace(/\s+/g, " ");
                if (cleanTitle.length > 36) cleanTitle = cleanTitle.substring(0, 33) + "...";
                const res = await fetch("/api/chat/history", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ title: cleanTitle || "New Conversation", project_name: "Default Project" }),
                    credentials: "same-origin"
                });
                const data = await res.json();
                if (data.session && data.session.id) {
                    current_session_id = data.session.id;
                    setChatUrl(current_session_id, true);
                }
                await loadChatHistoryList();
                return current_session_id;
            } catch (e) {
                console.error("Error creating chat session:", e);
                return null;
            } finally {
                sessionCreationPromise = null;
            }
        })();

        return await sessionCreationPromise;
    }

    async function loadChatSession(id, { navigate = true } = {}) {
        try {
            const res = await fetch(`/api/chat/history/${id}`, { credentials: "same-origin" });
            const data = await res.json();
            if (!res.ok || !data.session || !data.session.id) {
                if (current_session_id === id) {
                    current_session_id = null;
                    setChatUrl(null, true);
                    renderWelcomeMessage();
                }
                return;
            }
            if (data.session && data.session.id) {
                current_session_id = data.session.id;
                if (navigate) setChatUrl(current_session_id);
                const stream = chatStream || document.getElementById("chat-stream");
                if (stream) {
                    stream.innerHTML = "";
                    const storedMessages = data.session.messages || [];
                    const hasSequence = storedMessages.some(msg => Number.isInteger(msg.sequence));
                    const messages = hasSequence
                        ? [...storedMessages].sort((a, b) => (a.sequence ?? Number.MAX_SAFE_INTEGER) - (b.sequence ?? Number.MAX_SAFE_INTEGER))
                        : storedMessages;
                    messages.forEach(msg => {
                        if (msg.role === "user") {
                            const div = document.createElement("div");
                            div.className = "chat-bubble user";
                            div.innerHTML = `<i class="fa-solid fa-user avatar"></i><div class="bubble-content"><strong>Analyst:</strong><div class="msg-text">${escapeHtml(msg.content)}</div></div>`;
                            stream.appendChild(div);
                        } else {
                            const div = document.createElement("div");
                            div.className = "chat-bubble system";
                            let cleanContent = (msg.content || "")
                                .replace(/```(?:json:form|json)?\s*\{\s*"type"\s*:\s*"CONFIG_FORM"[\s\S]*?\}\s*```/g, "")
                                .replace(/\{\s*"type"\s*:\s*"CONFIG_FORM"[\s\S]*?\}/g, "")
                                .trim();
                            let parsedHtml = window.marked ? marked.parse(cleanContent || msg.content) : (cleanContent || msg.content).replace(/\n/g, "<br>");
                            div.innerHTML = `<i class="fa-solid fa-robot avatar"></i><div class="bubble-content"><strong>AgentWazuh AI Master Advisor:</strong><div class="msg-text">${parsedHtml}</div></div>`;
                            stream.appendChild(div);
                            renderAssistantArtifacts(div.querySelector(".msg-text"));
                        }
                    });
                    stream.scrollTop = stream.scrollHeight;
                }
            }
            await loadChatHistoryList(); // to update active item
        } catch (e) {
            console.error("Error loading chat session:", e);
        }
    }

    window.addEventListener("popstate", () => {
        const id = sessionIdFromUrl();
        if (id) {
            loadChatSession(id, { navigate: false });
        } else {
            current_session_id = null;
            renderWelcomeMessage();
            loadChatHistoryList();
        }
    });

    let chatPersistenceQueue = Promise.resolve();

    function appendMessageToSession(role, content) {
        // Serialize writes: the previous implementation let the AI PUT race
        // the user's PUT, so the file could permanently contain ai before user.
        chatPersistenceQueue = chatPersistenceQueue.then(async () => {
            try {
                const sid = await ensureChatSession(role === "user" ? content : "New Conversation");
                if (!sid) return;
                await fetch(`/api/chat/history/${sid}/message`, {
                    method: "PUT",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ role, content, timestamp: new Date().toISOString() }),
                    credentials: "same-origin"
                });
                await loadChatHistoryList();
            } catch (e) {
                console.error("Error appending message:", e);
            }
        });
        return chatPersistenceQueue;
    }

    function resetGlobalState() {
        globalState = {
            network_topology: [],
            device_nodes: [],
            ip_addresses: [],
            cached_rules: [],
            active_forms: []
        };
    }

    let currentViewMode = "group"; // "single" = raw alerts, "group" = correlated incidents
    const incidentTimelineState = {
        range: "24h",
        startTime: "",
        endTime: "",
        q: "",
        minPriority: ""
    };

    function escapeHtml(str) {
        return String(str ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");
    }

    window.cleanupMermaidJunk = function(targetId) {
        try {
            if (targetId) {
                document.getElementById(`d${targetId}`)?.remove();
                document.getElementById(targetId)?.remove();
            }
            document.querySelectorAll('body > [id^="dattack_graph"], body > [id^="dmermaid"]').forEach(el => {
                el.remove();
            });
            document.querySelectorAll('body > svg.error-icon').forEach(el => {
                el.remove();
            });
            document.querySelectorAll('body > [id^="d"]').forEach(el => {
                const text = el.textContent || "";
                if (text.includes("Syntax error in text") || text.includes("mermaid version")) {
                    el.remove();
                }
            });
        } catch (_) {}
    };

    window.normalizeMermaidDefinition = function(source) {
        if (!source) return 'graph TD\n    empty["Không có dữ liệu"]';
        
        let clean = String(source)
            .replace(/^```[a-zA-Z]*\s*/i, "")
            .replace(/\s*```$/, "")
            .trim();
        let lines = clean.split(/\r?\n/);

        if (!lines.length || !/^\s*(?:graph|flowchart)\s+(?:TD|TB|BT|LR|RL)\b/i.test(lines[0])) {
            lines.unshift("graph TD");
        }

        const invalidIdMap = new Map();
        let nextInvalidIdx = 1;
        const mapInvalidId = (rawId) => {
            const key = String(rawId || "").trim();
            if (!key) return "node_auto";
            if (!invalidIdMap.has(key)) {
                invalidIdMap.set(key, `n_${nextInvalidIdx++}`);
            }
            return invalidIdMap.get(key);
        };

        return lines.map((line, idx) => {
            if (idx === 0) return line.trim();
            if (/^\s*(?:classDef|class|style|linkStyle|subgraph|end)\b/.test(line)) return line;

            let l = line;
            // Fix legacy arrow action: -->[action] into -->|"action"|
            l = l.replace(/-->\s*\[([^\]]+)\]/g, (m, action) => {
                const cleanAction = action.replace(/"/g, "'").trim();
                return `-->|"${cleanAction}"|`;
            });

            // Wrap edge labels with quotes if they contain parens, colons, or spaces: -->|label| -> -->|"label"|
            l = l.replace(/-->\s*\|([^"|\n\r]+)\|/g, (m, label) => {
                const cleanLabel = label.replace(/"/g, "'").trim();
                return `-->|"${cleanLabel}"|`;
            });

            // Sanitize non-ASCII / emoji node IDs (e.g. 🌐[Gofile.io / Internet] -> n_1["🌐 Gofile.io / Internet"])
            l = l.replace(/^(\s*)([^\s\[\(\{\-\|>]+)(\s*[\[\(\{])/gu, (m, indent, id, bracket) => {
                if (/^[a-zA-Z0-9_.:\/-]+$/.test(id)) return m;
                const mapped = mapInvalidId(id);
                return `${indent}${mapped}${bracket}`;
            });
            l = l.replace(/(-->\s*|-.->\s*|-->\|[^|]+\|\s*|-\.->\|[^|]+\|\s*)([^\s\[\(\{\-\|>]+)(\s*[\[\(\{])/gu, (m, arrow, id, bracket) => {
                if (/^[a-zA-Z0-9_.:\/-]+$/.test(id)) return m;
                const mapped = mapInvalidId(id);
                return `${arrow}${mapped}${bracket}`;
            });

            // Replace standalone non-ASCII node references on arrow edges
            for (const [rawId, asciiId] of invalidIdMap.entries()) {
                const esc = rawId.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
                l = l.replace(new RegExp(`(^|\\s)${esc}(\\s*(?:-->|-.->|$))`, "gu"), `$1${asciiId}$2`);
                l = l.replace(new RegExp(`(-->\\s*|-.->\\s*|\\|\\s*)${esc}(\\s*$)`, "gu"), `$1${asciiId}$2`);
            }

            // Fix node IDs starting with numbers or containing dots/slashes/colons before [ or (
            // e.g. 10.10.40.10[...] -> node_10_10_40_10[...]
            l = l.replace(/^(\s*)([0-9a-zA-Z_.:\/-]+)(\s*[\[\(\{])/g, (m, indent, id, bracket) => {
                const safeId = id.replace(/[^a-zA-Z0-9_]/g, "_");
                const finalId = /^[0-9]/.test(safeId) ? "node_" + safeId : safeId;
                return indent + finalId + bracket;
            });

            // Also fix node IDs on right side of arrows: --> 10.10.40.10[...]
            l = l.replace(/(-->\s*|-->\|[^|]+\|\s*)([0-9a-zA-Z_.:\/-]+)(\s*[\[\(\{])/g, (m, arrow, id, bracket) => {
                const safeId = id.replace(/[^a-zA-Z0-9_]/g, "_");
                const finalId = /^[0-9]/.test(safeId) ? "node_" + safeId : safeId;
                return arrow + finalId + bracket;
            });

            // Quote unquoted square brackets: id[Some text] -> id["Some text"]
            l = l.replace(/([a-zA-Z0-9_]+)\[(?!")([^\]]+)\]/g, (m, id, label) => {
                const cleanLabel = label.replace(/"/g, "'").replace(/[\r\n]+/g, " ").trim();
                return `${id}["${cleanLabel}"]`;
            });

            // Quote unquoted parentheses: id(Some text) -> id("Some text")
            l = l.replace(/([a-zA-Z0-9_]+)\((?!")([^\)]+)\)/g, (m, id, label) => {
                const cleanLabel = label.replace(/"/g, "'").replace(/[\r\n]+/g, " ").trim();
                return `${id}["${cleanLabel}"]`;
            });

            return l;
        }).join("\n");
    };

    window.mermaidIsValid = async function(source) {
        if (!window.mermaid || typeof window.mermaid.parse !== "function") return false;
        try {
            await window.mermaid.parse(source, { suppressErrors: true });
            window.cleanupMermaidJunk();
            return true;
        } catch (_) {
            window.cleanupMermaidJunk();
            return false;
        }
    };

    const btnBackLogin = document.getElementById("btn-back-login");
    const btnOpenNetmap = document.getElementById("btn-open-netmap");
    const btnOpenSettings = document.getElementById("btn-open-settings");
    const alertsList = document.getElementById("alerts-list");
    const chatStream = document.getElementById("chat-stream");

    // Drawer Settings elements
    const settingsModal = document.getElementById("settings-modal");
    const settingTimeoutMin = document.getElementById("setting-timeout-min");
    const settingUITheme = document.getElementById("setting-ui-theme");
    const settingWazuhHost = document.getElementById("setting-wazuh-host");
    const settingWazuhPort = document.getElementById("setting-wazuh-port");
    const settingWazuhUser = document.getElementById("setting-wazuh-user");
    const settingPingInterval = document.getElementById("setting-ping-interval");
    const settingPingRetry = document.getElementById("setting-ping-retry");
    const settingKumaToken = document.getElementById("setting-kuma-token");
    const btnSaveAllSettings = document.getElementById("btn-save-all-settings");
    const statusWazuhIp = document.getElementById("status-wazuh-ip");

    // AI Engine 2-Step Selector Elements
    const engineModeCloud = document.getElementById("engine-mode-cloud");
    const engineModeOllama = document.getElementById("engine-mode-ollama");

    const panelCloudApi = document.getElementById("panel-cloud-api");
    const panelOllamaApi = document.getElementById("panel-ollama-api");

    const chkGemini = document.getElementById("provider-chk-gemini");
    const chkOpenAI = document.getElementById("provider-chk-openai");
    const chkAnthropic = document.getElementById("provider-chk-anthropic");

    const subBoxGemini = document.getElementById("sub-box-gemini");
    const subBoxOpenAI = document.getElementById("sub-box-openai");
    const subBoxAnthropic = document.getElementById("sub-box-anthropic");

    const inputGeminiKey = document.getElementById("input-gemini-key");
    const selectGeminiModel = document.getElementById("select-gemini-model");

    const inputOpenAIKey = document.getElementById("input-openai-key");
    const selectOpenAIModel = document.getElementById("select-openai-model");

    const inputAnthropicKey = document.getElementById("input-anthropic-key");
    const selectAnthropicModel = document.getElementById("select-anthropic-model");

    const ollamaStatusBadge = document.getElementById("ollama-status-badge");
    const btnRequestStartOllama = document.getElementById("btn-request-start-ollama");
    const ollamaConfirmModal = document.getElementById("ollama-confirm-modal");
    const btnConfirmStartOllama = document.getElementById("btn-confirm-start-ollama");
    const selectPiModel = document.getElementById("select-pi-model");
    const selectOllamaModelDrawer = document.getElementById("select-ollama-model-drawer");
    const inputOllamaUrl = document.getElementById("input-ollama-url");
    const inputOllamaTimeout = document.getElementById("input-ollama-timeout");

    let currentAIMode = "pi_dev";

    if (btnOpenNetmap) {
        btnOpenNetmap.addEventListener("click", () => {
            window.location.href = "/network-map";
        });
    }

    if (btnOpenSettings) {
        btnOpenSettings.addEventListener("click", () => {
            loadSystemSettings();
            loadAIConfig();
            settingsModal.classList.remove("hidden");
        });
    }

    window.closeSettingsModal = function() {
        if (settingsModal) settingsModal.classList.add("hidden");
    };

    const btnViewModeSingle = document.getElementById("view-mode-single");
    const btnViewModeGroup = document.getElementById("view-mode-group");
    const incidentTimelineBar = document.getElementById("incident-timeline-bar");
    const incidentsPanelTitle = document.getElementById("incidents-panel-title");
    const storageTierBadge = document.getElementById("storage-tier-badge");
    const incidentTimelineMeta = document.getElementById("incident-timeline-meta");
    const incidentCustomRange = document.getElementById("incident-custom-range");
    const incidentStartInput = document.getElementById("incident-start-time");
    const incidentEndInput = document.getElementById("incident-end-time");
    const incidentSearchInput = document.getElementById("incident-search-input");
    const incidentPrioritySelect = document.getElementById("incident-min-priority");
    const btnApplyCustomRange = document.getElementById("btn-apply-custom-range");
    const btnResetTimeline = document.getElementById("btn-reset-timeline");
    const btnRefreshTimeline = document.getElementById("btn-refresh-timeline");

    function updateTimelineUIState() {
        document.querySelectorAll(".timeline-pill[data-range]").forEach(btn => {
            const active = btn.getAttribute("data-range") === incidentTimelineState.range;
            btn.classList.toggle("active", active);
            btn.setAttribute("aria-pressed", active ? "true" : "false");
        });
        if (incidentCustomRange) {
            incidentCustomRange.classList.toggle("hidden", incidentTimelineState.range !== "custom");
        }
        if (incidentTimelineBar) {
            incidentTimelineBar.classList.toggle("hidden", currentViewMode !== "group");
        }
    }

    window.setIncidentTimelineRange = function(rangeKey, autoFetch = true) {
        incidentTimelineState.range = rangeKey || "24h";
        if (rangeKey !== "custom") {
            incidentTimelineState.startTime = "";
            incidentTimelineState.endTime = "";
        } else if (incidentStartInput && incidentEndInput && (!incidentStartInput.value || !incidentEndInput.value)) {
            const now = new Date();
            const threeDaysAgo = new Date(now.getTime() - 72 * 3600 * 1000);
            const toLocalInput = (dt) => {
                const off = dt.getTimezoneOffset() * 60000;
                return new Date(dt.getTime() - off).toISOString().slice(0, 16);
            };
            if (!incidentStartInput.value) incidentStartInput.value = toLocalInput(threeDaysAgo);
            if (!incidentEndInput.value) incidentEndInput.value = toLocalInput(now);
        }
        updateTimelineUIState();
        if (autoFetch && (rangeKey !== "custom" || (incidentTimelineState.startTime && incidentTimelineState.endTime))) {
            fetchLiveAlerts();
        }
    };

    document.querySelectorAll(".timeline-pill[data-range]").forEach(btn => {
        btn.addEventListener("click", () => {
            const targetRange = btn.getAttribute("data-range") || "24h";
            if (targetRange === "custom") {
                window.setIncidentTimelineRange("custom", false);
                return;
            }
            window.setIncidentTimelineRange(targetRange, true);
        });
    });

    if (btnApplyCustomRange) {
        btnApplyCustomRange.addEventListener("click", () => {
            const s = incidentStartInput?.value || "";
            const e = incidentEndInput?.value || "";
            if (s && e && new Date(s) > new Date(e)) {
                if (incidentTimelineMeta) {
                    incidentTimelineMeta.innerHTML = '<span style="color:var(--critical);">Thời gian bắt đầu phải nhỏ hơn thời gian kết thúc.</span>';
                }
                return;
            }
            incidentTimelineState.range = "custom";
            incidentTimelineState.startTime = s;
            incidentTimelineState.endTime = e;
            updateTimelineUIState();
            fetchLiveAlerts();
        });
    }

    if (btnResetTimeline) {
        btnResetTimeline.addEventListener("click", () => {
            if (incidentSearchInput) incidentSearchInput.value = "";
            if (incidentPrioritySelect) incidentPrioritySelect.value = "";
            incidentTimelineState.q = "";
            incidentTimelineState.minPriority = "";
            window.setIncidentTimelineRange("24h", true);
        });
    }

    if (btnRefreshTimeline) {
        btnRefreshTimeline.addEventListener("click", () => fetchLiveAlerts());
    }

    let searchDebounceTimer = null;
    if (incidentSearchInput) {
        incidentSearchInput.addEventListener("input", () => {
            clearTimeout(searchDebounceTimer);
            searchDebounceTimer = setTimeout(() => {
                incidentTimelineState.q = incidentSearchInput.value.trim();
                fetchLiveAlerts();
            }, 300);
        });
    }

    if (incidentPrioritySelect) {
        incidentPrioritySelect.addEventListener("change", () => {
            incidentTimelineState.minPriority = incidentPrioritySelect.value;
            fetchLiveAlerts();
        });
    }

    async function loadStorageHealth() {
        if (!storageTierBadge) return;
        try {
            const res = await fetch("/api/system/storage/health", { credentials: "same-origin" });
            if (!res.ok) return;
            const info = await res.json();
            const ts = info.timescaledb || {};
            const rd = info.redis || {};
            if (ts.connected && rd.connected) {
                storageTierBadge.className = "storage-badge storage-badge--ok";
                storageTierBadge.textContent = "TimescaleDB + Redis";
                storageTierBadge.title = `TimescaleDB ${ts.timescaledb_version || ""} (${ts.incidents_count ?? 0} sự cố, ${ts.alerts_count ?? 0} alerts) · Redis ${rd.redis_version || ""}`;
            } else if (ts.connected) {
                storageTierBadge.className = "storage-badge storage-badge--ok";
                storageTierBadge.textContent = "TimescaleDB";
                storageTierBadge.title = `TimescaleDB đang hoạt động (${ts.incidents_count ?? 0} sự cố). Redis chưa kết nối.`;
            } else {
                storageTierBadge.className = "storage-badge storage-badge--warn";
                storageTierBadge.textContent = "Cache dự phòng";
                storageTierBadge.title = `Chưa kết nối TimescaleDB/Redis: ${ts.error || rd.error || "fallback mode"}`;
            }
        } catch (_) {}
    }

    if (btnViewModeSingle && btnViewModeGroup) {
        btnViewModeSingle.addEventListener("click", () => {
            currentViewMode = "single";
            btnViewModeSingle.classList.add("active");
            btnViewModeGroup.classList.remove("active");
            btnViewModeSingle.setAttribute("aria-pressed", "true");
            btnViewModeGroup.setAttribute("aria-pressed", "false");
            if (incidentsPanelTitle) incidentsPanelTitle.textContent = "Danh sách Alert thô";
            updateTimelineUIState();
            fetchLiveAlerts();
        });
        
        btnViewModeGroup.addEventListener("click", () => {
            currentViewMode = "group";
            btnViewModeGroup.classList.add("active");
            btnViewModeSingle.classList.remove("active");
            btnViewModeGroup.setAttribute("aria-pressed", "true");
            btnViewModeSingle.setAttribute("aria-pressed", "false");
            updateTimelineUIState();
            fetchLiveAlerts();
        });
    }

    const btnOpenImport = document.getElementById("btn-open-import");
    const importModal = document.getElementById("import-modal");
    const btnSubmitImport = document.getElementById("btn-submit-import");
    const importJsonText = document.getElementById("import-json-text");
    const importStatusMsg = document.getElementById("import-status-msg");

    if (btnOpenImport && importModal) {
        btnOpenImport.addEventListener("click", () => {
            if (importStatusMsg) importStatusMsg.style.display = "none";
            if (importJsonText) importJsonText.value = "";
            importModal.classList.remove("hidden");
        });
    }

    if (btnSubmitImport && importJsonText) {
        btnSubmitImport.addEventListener("click", async () => {
            const rawJson = importJsonText.value.trim();
            if (!rawJson) {
                if (importStatusMsg) {
                    importStatusMsg.style.display = "block";
                    importStatusMsg.style.color = "#ef4444";
                    importStatusMsg.innerText = "Vui lòng nhập chuỗi JSON Alert!";
                }
                return;
            }

            btnSubmitImport.disabled = true;
            btnSubmitImport.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Đang nạp dữ liệu...';

            try {
                const res = await fetch("/api/wazuh/alerts/import", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ raw_json: rawJson }),
                    credentials: "same-origin"
                });

                const data = await res.json();
                if (res.status === 200 && data.status === "success") {
                    if (importStatusMsg) {
                        importStatusMsg.style.display = "block";
                        importStatusMsg.style.color = "#10b981";
                        importStatusMsg.innerText = data.message;
                    }
                    setTimeout(() => {
                        importModal.classList.add("hidden");
                        fetchLiveAlerts();
                        fetchWazuhStatus();
                    }, 1200);
                } else {
                    if (importStatusMsg) {
                        importStatusMsg.style.display = "block";
                        importStatusMsg.style.color = "#ef4444";
                        importStatusMsg.innerText = data.detail || "Lỗi khi nhập dữ liệu JSON!";
                    }
                }
            } catch (err) {
                if (importStatusMsg) {
                    importStatusMsg.style.display = "block";
                    importStatusMsg.style.color = "#ef4444";
                    importStatusMsg.innerText = "Lỗi kết nối server: " + err.message;
                }
            } finally {
                btnSubmitImport.disabled = false;
                btnSubmitImport.innerHTML = '<i class="fa-solid fa-file-arrow-up"></i> Nạp Dữ Liệu Vào System';
            }
        });
    }

    // Sidebar tab switching is owned by the shared settings_drawer.js.

    // PI.dev Agent Framework Initialization
    const engineModePi = document.getElementById("engine-mode-pi");
    const panelPiDev = document.getElementById("panel-pi-dev");
    const piStatusBadge = document.getElementById("pi-status-badge");
    const setEngineMode = (mode) => {
        currentAIMode = mode;
        [engineModePi, engineModeOllama].filter(Boolean).forEach((button) => {
            button.classList.toggle("active", button.id === `engine-mode-${mode === "pi_dev" ? "pi" : "ollama"}`);
        });
        if (panelPiDev) panelPiDev.classList.toggle("hidden", mode !== "pi_dev");
        if (panelOllamaApi) panelOllamaApi.classList.toggle("hidden", mode !== "ollama");
    };

    if (engineModePi) {
        engineModePi.addEventListener("click", () => setEngineMode("pi_dev"));
    }
    if (engineModeOllama) {
        engineModeOllama.addEventListener("click", async () => {
            setEngineMode("ollama");
            if (ollamaStatusBadge) {
                try {
                    const res = await fetch("/api/ai/ollama/status", { credentials: "same-origin" });
                    const data = await res.json();
                    ollamaStatusBadge.innerHTML = data.running
                        ? '<i class="fa-solid fa-circle-check"></i> Ollama đang chạy'
                        : '<i class="fa-solid fa-triangle-exclamation"></i> Ollama chưa chạy';
                } catch (err) {
                    ollamaStatusBadge.innerHTML = '<i class="fa-solid fa-circle-xmark"></i> Không kiểm tra được Ollama';
                }
            }
        });
    }

    async function loadSystemSettings() {
        try {
            const res = await fetch("/api/settings", { credentials: "same-origin" });
            const json = await res.json();
            const s = json.settings || {};
            if (s.session_timeout_minutes) settingTimeoutMin.value = s.session_timeout_minutes;
            if (s.icmp_ping_interval_seconds) settingPingInterval.value = s.icmp_ping_interval_seconds;
            if (s.ping_retry_threshold) settingPingRetry.value = s.ping_retry_threshold;
            if (s.wazuh_host) {
                settingWazuhHost.value = s.wazuh_host;
                if (statusWazuhIp) statusWazuhIp.textContent = `Wazuh Server: ${s.wazuh_host}`;
            }
            if (s.wazuh_port) settingWazuhPort.value = s.wazuh_port;
            if (s.wazuh_user && settingWazuhUser) settingWazuhUser.value = s.wazuh_user;
            if (s.uptime_kuma_push_token && settingKumaToken) settingKumaToken.value = s.uptime_kuma_push_token;
            if (s.ui_theme && settingUITheme) settingUITheme.value = s.ui_theme;
            const ttlEl = document.getElementById("setting-device-ttl");
            if (ttlEl && s.device_cache_ttl_days) ttlEl.value = s.device_cache_ttl_days;
        } catch (err) {
            console.error("Failed to load system settings:", err);
        }
    }

    async function loadAIConfig() {
        try {
            await loadPiModels();
            const res = await fetch("/api/ai/config", { credentials: "same-origin" });
            const config = await res.json();
            currentAIMode = config.mode || "cloud_api";
            
            if (currentAIMode === "ollama") setEngineMode("ollama");
            else setEngineMode("pi_dev");

            const activeProvs = config.active_providers || ["gemini"];
            if (chkGemini) chkGemini.checked = activeProvs.includes("gemini");
            if (chkOpenAI) chkOpenAI.checked = activeProvs.includes("openai");
            if (chkAnthropic) chkAnthropic.checked = activeProvs.includes("anthropic");

            if (subBoxGemini) subBoxGemini.classList.toggle("hidden", !chkGemini.checked);
            if (subBoxOpenAI) subBoxOpenAI.classList.toggle("hidden", !chkOpenAI.checked);
            if (subBoxAnthropic) subBoxAnthropic.classList.toggle("hidden", !chkAnthropic.checked);

            if (config.gemini_model && selectGeminiModel) {
                if (![...selectGeminiModel.options].some(opt => opt.value === config.gemini_model)) {
                    const customOpt = document.createElement("option");
                    customOpt.value = config.gemini_model;
                    customOpt.textContent = `${config.gemini_model} (Tùy chỉnh)`;
                    selectGeminiModel.appendChild(customOpt);
                }
                selectGeminiModel.value = config.gemini_model;
            }
            if (config.openai_model && selectOpenAIModel) selectOpenAIModel.value = config.openai_model;
            if (config.anthropic_model && selectAnthropicModel) selectAnthropicModel.value = config.anthropic_model;
            if (config.pi_model && selectPiModel) selectPiModel.value = config.pi_model;

            const gKey = config.cloud_api_key || config.gemini_api_key || "";
            if (gKey && inputGeminiKey) inputGeminiKey.value = gKey;
            if (config.openai_api_key && inputOpenAIKey) inputOpenAIKey.value = config.openai_api_key;
            if (config.anthropic_api_key && inputAnthropicKey) inputAnthropicKey.value = config.anthropic_api_key;

            if (config.ollama_model && selectOllamaModelDrawer) selectOllamaModelDrawer.value = config.ollama_model;
            if (config.ollama_url && inputOllamaUrl) inputOllamaUrl.value = config.ollama_url;
            if (config.ollama_timeout_seconds && inputOllamaTimeout) inputOllamaTimeout.value = config.ollama_timeout_seconds;
        } catch (err) {
            console.error("Failed to load AI config:", err);
        }
    }

    async function loadPiModels() {
        try {
            const res = await fetch("/api/ai/pi-models", { credentials: "same-origin" });
            const data = await res.json();
            if (data.status !== "success" || !Array.isArray(data.models)) return;
            const selects = [selectPiModel, document.getElementById("chat-model-select")].filter(Boolean);
            selects.forEach((select) => {
                const current = select.value;
                select.innerHTML = "";
                const auto = document.createElement("option");
                auto.value = "auto";
                auto.textContent = select.id === "chat-model-select" ? "Auto (Tự động chọn & Fallback đa tầng)" : "Auto (tự chọn model tương thích)";
                select.appendChild(auto);
                data.models.forEach((model) => {
                    const option = document.createElement("option");
                    option.value = model.id;
                    option.textContent = `${model.provider} · ${model.name}`;
                    select.appendChild(option);
                });
                if ([...select.options].some((option) => option.value === current)) select.value = current;
            });
            const localSelect = selectOllamaModelDrawer;
            if (localSelect) {
                const current = localSelect.value;
                const localModels = data.models.filter((model) => model.provider === "ollama");
                localModels.forEach((model) => {
                    if ([...localSelect.options].some((option) => option.value === model.name)) return;
                    const option = document.createElement("option");
                    option.value = model.name;
                    option.textContent = `${model.name}${model.context ? ` · ${model.context}` : ""}`;
                    localSelect.appendChild(option);
                });
                if ([...localSelect.options].some((option) => option.value === current)) localSelect.value = current;
            }
        } catch (err) {
            console.warn("Không tải được danh sách model Pi:", err);
        }
    }

    btnSaveAllSettings?.addEventListener("click", async () => {
        const hostVal = (settingWazuhHost && settingWazuhHost.value.trim()) ? settingWazuhHost.value.trim() : "127.0.0.1";
        const sysPayload = {
            session_timeout_minutes: parseInt(settingTimeoutMin ? settingTimeoutMin.value : 30) || 30,
            icmp_ping_interval_seconds: parseInt(settingPingInterval ? settingPingInterval.value : 15) || 15,
            ping_retry_threshold: parseInt(settingPingRetry ? settingPingRetry.value : 3) || 3,
            wazuh_host: hostVal,
            wazuh_port: parseInt(settingWazuhPort ? settingWazuhPort.value : 55000) || 55000,
            wazuh_user: (settingWazuhUser && settingWazuhUser.value.trim()) ? settingWazuhUser.value.trim() : "wazuh",
            uptime_kuma_push_token: (settingKumaToken && settingKumaToken.value.trim()) ? settingKumaToken.value.trim() : "agentwazuh-push-secret-999",
            device_cache_ttl_days: parseInt((document.getElementById("setting-device-ttl") || {}).value) || 7,
            ui_theme: settingUITheme ? settingUITheme.value : "cyber_dark"
        };

        const activeProvs = [];
        if (chkGemini && chkGemini.checked) activeProvs.push("gemini");
        if (chkOpenAI && chkOpenAI.checked) activeProvs.push("openai");
        if (chkAnthropic && chkAnthropic.checked) activeProvs.push("anthropic");

        if (currentAIMode === "cloud_api" && activeProvs.length === 0) {
            activeProvs.push("gemini");
        }

        const geminiKeyVal = inputGeminiKey ? inputGeminiKey.value.trim() : "";
        const openaiKeyVal = inputOpenAIKey ? inputOpenAIKey.value.trim() : "";
        const anthropicKeyVal = inputAnthropicKey ? inputAnthropicKey.value.trim() : "";
        const piModelVal = selectPiModel ? selectPiModel.value : "auto";

        const aiPayload = {
            mode: currentAIMode || "pi_dev",
            pi_model: piModelVal,
            active_providers: activeProvs,
            gemini_model: selectGeminiModel ? selectGeminiModel.value : "gemini-2.5-flash",
            openai_model: selectOpenAIModel ? selectOpenAIModel.value : "gpt-4o-mini",
            anthropic_model: selectAnthropicModel ? selectAnthropicModel.value : "claude-3-5-sonnet",
            cloud_api_key: geminiKeyVal,
            gemini_api_key: geminiKeyVal,
            openai_api_key: openaiKeyVal,
            anthropic_api_key: anthropicKeyVal,
            ollama_url: inputOllamaUrl && inputOllamaUrl.value.trim()
                ? inputOllamaUrl.value.trim()
                : "http://localhost:11434/api/generate",
            ollama_model: selectOllamaModelDrawer ? selectOllamaModelDrawer.value : "qwen2.5:3b",
            ollama_timeout_seconds: parseInt(inputOllamaTimeout ? inputOllamaTimeout.value : 120) || 120,
            ollama_num_predict: 256,
            multi_api_enabled: activeProvs.length > 1
        };

        const originalBtnHtml = btnSaveAllSettings.innerHTML;
        btnSaveAllSettings.disabled = true;
        btnSaveAllSettings.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Đang lưu cài đặt...';

        try {
            const resSys = await fetch("/api/settings", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(sysPayload),
                credentials: "same-origin"
            });

            if (!resSys.ok) {
                const sysErr = await resSys.json();
                const errDetail = typeof sysErr.detail === "string" ? sysErr.detail : JSON.stringify(sysErr.detail || sysErr);
                alert(`❌ Lỗi lưu Cài đặt Hệ thống: ${errDetail}`);
                return;
            }

            const resAi = await fetch("/api/ai/config", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(aiPayload),
                credentials: "same-origin"
            });

            if (!resAi.ok) {
                const aiErr = await resAi.json();
                const errDetail = typeof aiErr.detail === "string" ? aiErr.detail : JSON.stringify(aiErr.detail || aiErr);
                alert(`❌ Lỗi lưu Cài đặt AI: ${errDetail}`);
                return;
            }

            const headerIpEl = document.getElementById("status-wazuh-ip") || document.getElementById("status-host");
            if (headerIpEl) headerIpEl.textContent = `Wazuh Server: ${sysPayload.wazuh_host}`;
            if (settingWazuhHost) settingWazuhHost.value = sysPayload.wazuh_host;

            await pollWazuhStatus();

            alert(`🟢 ĐÃ LƯU TOÀN BỘ CÀI ĐẶT HỆ THỐNG THÀNH CÔNG!\n- Session Timeout: ${sysPayload.session_timeout_minutes} phút\n- Wazuh Host: ${sysPayload.wazuh_host}\n- Mode AI: ${currentAIMode.toUpperCase()}`);
            if (typeof window.closeSettingsModal === "function") window.closeSettingsModal();
        } catch (err) {
            alert(`❌ Lỗi khi lưu cài đặt: ${err.message}`);
        } finally {
            btnSaveAllSettings.disabled = false;
            btnSaveAllSettings.innerHTML = originalBtnHtml;
        }
    });

    window.openDrilldown = function(type, value) {
        window.location.href = `/drilldown?type=${encodeURIComponent(type)}&value=${encodeURIComponent(value)}`;
    };

    const chatForm = document.getElementById("chat-form");
    const chatInput = document.getElementById("chat-input");
    const evidenceDetail = document.getElementById("evidence-detail");
    const presetChips = document.querySelectorAll(".chip-btn");

    try {
        const savedEvidence = sessionStorage.getItem("agentwazuh_last_evidence");
        if (savedEvidence && evidenceDetail) {
            const parsedEvidence = JSON.parse(savedEvidence);
            renderEvidenceDetail(parsedEvidence.investigation || {}, parsedEvidence.alert || null);
        }
    } catch (e) {
        console.warn("Không khôi phục được minh chứng gần nhất:", e);
    }

    if (btnBackLogin) {
        btnBackLogin.addEventListener("click", async () => {
            try {
                await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
            } catch (e) {}
            resetGlobalState();
            if (window.purgeAllClientState) window.purgeAllClientState();
            window.location.href = "/login";
        });
    }

    function buildCorrelatedEndpointUrl() {
        const params = new URLSearchParams();
        params.set("range", incidentTimelineState.range || "24h");
        if (incidentTimelineState.range === "custom") {
            if (incidentTimelineState.startTime) params.set("start_time", incidentTimelineState.startTime);
            if (incidentTimelineState.endTime) params.set("end_time", incidentTimelineState.endTime);
        }
        if (incidentTimelineState.q) params.set("q", incidentTimelineState.q);
        if (incidentTimelineState.minPriority) params.set("min_priority", incidentTimelineState.minPriority);
        return `/api/wazuh/alerts/correlated?${params.toString()}`;
    }

    async function fetchLiveAlerts() {
        try {
            const endpoint = currentViewMode === "group" ? buildCorrelatedEndpointUrl() : "/api/wazuh/alerts";
            const res = await fetch(endpoint, { credentials: "same-origin" });
            if (res.status === 401) {
                resetGlobalState();
                if (window.purgeAllClientState) window.purgeAllClientState();
                window.location.href = "/login";
                return;
            }
            const data = await res.json();
            if (!res.ok) {
                throw new Error(data.detail || data.message || `Backend HTTP ${res.status}`);
            }
            if (currentViewMode === "group") {
                const winLabel = data.window_label || "24h";
                if (incidentsPanelTitle) {
                    incidentsPanelTitle.textContent = `Nhóm sự cố tương quan · ${winLabel}`;
                }
                if (incidentTimelineMeta) {
                    const archivedNote = typeof data.total_archived_count === "number"
                        ? `Tổng lưu trữ TimescaleDB: ${data.total_archived_count} nhóm`
                        : "";
                    const srcNote = data.storage_backend ? ` · ${data.storage_backend}` : "";
                    incidentTimelineMeta.innerHTML = `<span>Hiển thị <b>${data.count ?? (data.groups || []).length}</b> nhóm sự cố (${escapeHtml(winLabel)})</span><span>${escapeHtml(archivedNote + srcNote)}</span>`;
                }
                renderIncidentGroupsList(data.groups || [], data);
            } else {
                renderAlertsList(data.alerts || []);
            }
        } catch (err) {
            console.error("Không tải được danh sách cảnh báo:", err);
            const errorHtml = `
                <div class="inline-alert danger">
                    <i class="fa-solid fa-plug-circle-xmark"></i> ${escapeHtml(err.message || "Không tải được danh sách cảnh báo. Đang thử kết nối lại...")}
                </div>
            `;
            if (!alertsList.innerHTML.includes("Không tải được danh sách cảnh báo")) {
                alertsList.innerHTML = errorHtml;
            }
        }
    }

    // Primary realtime path: the backend pushes webhook/polling events via SSE.
    // The interval below remains as a recovery path if the stream is unavailable.
    let realtimeRefreshTimer = null;
    function connectRealtimeAlertStream() {
        if (!window.EventSource) return;
        const stream = new EventSource("/api/events/alerts");
        stream.addEventListener("alert", () => {
            clearTimeout(realtimeRefreshTimer);
            realtimeRefreshTimer = setTimeout(fetchLiveAlerts, 120);
        });
        stream.addEventListener("error", () => {
            // EventSource reconnects automatically; polling remains active meanwhile.
        });
    }

    function formatLocalTime(tsVal) {
        if (!tsVal && tsVal !== 0) return "--:--:--";
        try {
            let d;
            if (typeof tsVal === "number") {
                d = new Date(tsVal > 1e11 ? tsVal : tsVal * 1000);
            } else {
                let str = String(tsVal).trim().replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
                if (!str.endsWith("Z") && !str.includes("+") && !str.includes("-", 10)) {
                    str += "Z";
                }
                d = new Date(str);
            }
            if (isNaN(d.getTime())) {
                return String(tsVal).substring(11, 19) || "--:--:--";
            }
            return d.toLocaleTimeString("vi-VN", {
                hour12: false,
                hour: "2-digit",
                minute: "2-digit",
                second: "2-digit"
            });
        } catch (e) {
            return String(tsVal || "").substring(11, 19) || "--:--:--";
        }
    }

    function renderAlertsList(alerts) {
        alertsList.innerHTML = "";
        if (!alerts || alerts.length === 0) {
            alertsList.innerHTML = `
                <div class="empty-state">
                    <i class="fa-solid fa-shield-check empty-icon ok"></i>
                    <strong>Chưa có alert mới</strong>
                    <span>Wazuh chưa trả về cảnh báo trong cửa sổ dữ liệu hiện tại.</span>
                </div>
            `;
            return;
        }

        alerts.forEach(alert => {
            const card = document.createElement("div");
            const rule = alert.rule || {};
            const agent = alert.agent || {};
            const data = alert.data || {};
            const level = rule.level || 0;
            const ts = formatLocalTime(alert.timestamp);
            const agentIp = data.srcip || agent.ip || agent.name || "N/A";
            let levelClass = "level-low";
            let levelLabel = "LOW";
            if (level >= 15) { levelClass = "level-critical"; levelLabel = "CRITICAL"; }
            else if (level >= 12) { levelClass = "level-high"; levelLabel = "HIGH"; }
            else if (level >= 7) { levelClass = "level-medium"; levelLabel = "MEDIUM"; }

            card.className = `alert-card ${levelClass}`;
            card.innerHTML = `
                <div class="alert-header-row">
                    <span class="badge-level ${levelClass}">${levelLabel} ${level}</span>
                    <span class="alert-time">${ts}</span>
                </div>
                <div class="alert-title">Rule ${rule.id || "?"}: ${rule.description || "Cảnh báo Wazuh"}</div>
                <div class="alert-meta">
                    <span><i class="fa-solid fa-server"></i> ${agent.name || "wazuh-server"}</span>
                    <span><i class="fa-solid fa-network-wired"></i> ${agentIp}</span>
                </div>
            `;

            card.addEventListener("click", () => {
                document.querySelectorAll(".alert-card").forEach(c => c.classList.remove("selected"));
                card.classList.add("selected");
                appendUserBubble(`Phân tích sự cố Alert ${alert.id} (${rule.description || "Wazuh Alert"})`);
                investigateAlert(`Phân tích sự cố Alert ${alert.id} (${rule.description || "Wazuh Alert"})`, alert);
            });

            alertsList.appendChild(card);
        });
    }

    function formatLocalDateTime(tsVal) {
        if (!tsVal && tsVal !== 0) return "--/-- --:--:--";
        try {
            let d;
            if (typeof tsVal === "number") {
                d = new Date(tsVal > 1e11 ? tsVal : tsVal * 1000);
            } else {
                let str = String(tsVal).trim().replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
                if (!str.endsWith("Z") && !str.includes("+") && !str.includes("-", 10)) {
                    str += "Z";
                }
                d = new Date(str);
            }
            if (isNaN(d.getTime())) {
                return formatLocalTime(tsVal);
            }
            return d.toLocaleString("vi-VN", {
                day: "2-digit",
                month: "2-digit",
                hour12: false,
                hour: "2-digit",
                minute: "2-digit",
                second: "2-digit"
            });
        } catch (e) {
            return formatLocalTime(tsVal);
        }
    }

    function renderIncidentGroupsList(groups, meta = {}) {
        alertsList.innerHTML = "";
        if (!groups || groups.length === 0) {
            const archived = Number(meta.total_archived_count || 0);
            const quickHtml = archived > 0 && incidentTimelineState.range !== "all"
                ? `<div class="empty-quick-actions">
                        <button type="button" class="btn btn--outline btn--sm" onclick="window.setIncidentTimelineRange('7d', true)">Xem 7 ngày qua</button>
                        <button type="button" class="btn btn--outline btn--sm" onclick="window.setIncidentTimelineRange('30d', true)">Xem 30 ngày qua</button>
                        <button type="button" class="btn btn--primary btn--sm" onclick="window.setIncidentTimelineRange('all', true)">Xem tất cả lịch sử (${archived})</button>
                   </div>`
                : "";
            alertsList.innerHTML = `
                <div class="empty-state">
                    <i class="fa-solid fa-layer-group empty-icon ok"></i>
                    <strong>Chưa có nhóm sự cố</strong>
                    <span>Không có incident nào khớp bộ lọc thời gian (${escapeHtml(meta.window_label || incidentTimelineState.range || "24h")}).</span>
                    ${quickHtml}
                </div>
            `;
            return;
        }

        const useDateLabel = (incidentTimelineState.range && incidentTimelineState.range !== "24h");
        groups.forEach(group => {
            const card = document.createElement("div");
            const score = group.priority_score;
            let levelClass = "level-low";
            if (score >= 80) levelClass = "level-critical";
            else if (score >= 50) levelClass = "level-high";
            else if (score >= 30) levelClass = "level-medium";

            const confidence = (group.confidence_score !== undefined && group.confidence_score !== null) ? group.confidence_score : 50;
            let confClass = "conf-medium";
            if (confidence >= 75) confClass = "conf-high";
            else if (confidence < 45) confClass = "conf-low";

            const tsRaw = group.last_seen || group.first_seen || group.time_span?.end || group.time_span?.start;
            const groupTime = useDateLabel ? formatLocalDateTime(tsRaw) : formatLocalTime(tsRaw);
            const historyBadge = group.is_frozen || group.storage_source === "timescaledb"
                ? `<span class="badge-history" title="Đã lưu trữ dài hạn trong TimescaleDB"><i class="fa-solid fa-database"></i> TSDB</span>`
                : "";
            card.className = `alert-card ${levelClass}`;
            card.innerHTML = `
                <div class="alert-header-row">
                    <div style="display:flex; gap:6px; align-items:center; flex-wrap:wrap;">
                        <span class="badge-level ${levelClass}">PRIORITY: ${score}/100</span>
                        <span class="badge-confidence ${confClass}" title="Độ phủ bằng chứng tổng hợp từ log đa nguồn để chứng minh sự cố"><i class="fa-solid fa-bullseye"></i> BẰNG CHỨNG: ${confidence}%</span>
                        ${historyBadge}
                    </div>
                    <span class="alert-time">${groupTime}</span>
                </div>
                <div class="alert-title"><i class="fa-solid fa-layer-group"></i> ${escapeHtml(group.group_id)} (Gồm ${group.alert_count} cảnh báo)</div>
                <div class="alert-meta">
                    <span><i class="fa-solid fa-network-wired"></i> Entity: ${escapeHtml(group.entity || "Chưa xác định")}</span>
                    <span><i class="fa-solid fa-spider"></i> MITRE: ${escapeHtml(group.breakdown?.mitre_techniques_found?.join(", ") || "Chưa có dữ liệu")}</span>
                </div>
                <div class="alert-actions">
                    <button type="button" class="btn btn--outline incident-graph-btn" title="Xem sơ đồ chuỗi tấn công (Attack Graph)">
                        <i class="fa-solid fa-diagram-project"></i> Sơ đồ tấn công
                    </button>
                    <button type="button" class="btn btn--ghost incident-gemini-btn">
                        <i class="fa-solid fa-wand-magic-sparkles"></i> Phân tích
                    </button>
                </div>
            `;

            const graphBtn = card.querySelector(".incident-graph-btn");
            if (graphBtn) {
                graphBtn.addEventListener("click", (event) => {
                    event.stopPropagation();
                    window.openAttackGraphModal(group);
                });
            }

            const geminiBtn = card.querySelector(".incident-gemini-btn");
            if (geminiBtn) {
                geminiBtn.addEventListener("click", async (event) => {
                    event.stopPropagation();
                    geminiBtn.disabled = true;
                    geminiBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Đang phân tích...';
                    try {
                        const res = await fetch("/api/wazuh/incidents/analyze", {
                            method: "POST",
                            headers: { "Content-Type": "application/json" },
                            body: JSON.stringify({ incident_id: group.incident_id || group.group_id }),
                            credentials: "same-origin"
                        });
                        const data = await res.json();
                        const ai = data.ai || {};
                        const analysis = ai.analysis || {};
                        if (ai.status !== "success") {
                            throw new Error(ai.message || "Hệ thống AI chưa trả về kết quả.");
                        }
                        const evList = Array.isArray(analysis.evidence_ids) ? analysis.evidence_ids : [];
                        const evCount = evList.length;
                        const evidenceHtml = evCount > 0
                            ? `<details class="evidence-toggle" style="margin-top:6px; font-size:11px; cursor:pointer;"><summary style="color:var(--ink-2);"><i class="fa-solid fa-fingerprint"></i> <b>${evCount} bản ghi xác thực</b> (Alert IDs)</summary><div style="margin-top:4px; padding:4px 8px; background:var(--paper-sunk); border-radius:4px; font-family:var(--font-mono); word-break:break-all; max-height:80px; overflow-y:auto; color:var(--ink-3);">${escapeHtml(evList.join(", "))}</div></details>`
                            : `<span style="color:var(--ink-3); font-size:11px;">Bằng chứng: Đang tổng hợp</span>`;
                        appendChatBot(`
                            <strong><i class="fa-solid fa-shield-halved"></i> ${escapeHtml(analysis.incident_type || "Incident được phân tích")}</strong><br>
                            Priority: <b>${escapeHtml(analysis.priority || "N/A")}</b> · Risk Score: <b>${analysis.risk_score ?? "N/A"}/100</b><br>
                            ${escapeHtml(analysis.summary || analysis.reasoning || "Không có tóm tắt.")}<br>
                            <div style="margin-top:4px; font-size:12px;"><b>MITRE ATT&CK:</b> ${escapeHtml((analysis.mitre_techniques || []).join(", ") || "Chưa xác định")}</div>
                            ${evidenceHtml}
                        `, "incident");
                        geminiBtn.innerHTML = '<i class="fa-solid fa-circle-check"></i> Đã phân tích';
                    } catch (err) {
                        geminiBtn.disabled = false;
                        geminiBtn.innerHTML = '<i class="fa-solid fa-wand-magic-sparkles"></i> Phân tích';
                        appendChatBot(`<span class="danger-text">Chưa phân tích được incident: ${escapeHtml(err.message || String(err))}</span>`);
                    }
                });
            }

            card.addEventListener("click", () => {
                document.querySelectorAll(".alert-card").forEach(c => c.classList.remove("selected"));
                card.classList.add("selected");
                
                // Trích xuất alert đại diện: ưu tiên alert có rule level cao nhất
                let repAlert = null;
                if (group.alerts && group.alerts.length > 0) {
                    repAlert = group.alerts.reduce((prev, curr) => {
                        const prevLvl = Number(prev?.rule?.level) || 0;
                        const currLvl = Number(curr?.rule?.level) || 0;
                        return currLvl > prevLvl ? curr : prev;
                    }, group.alerts[0]);
                }
                const queryMsg = `Phân tích nhóm sự cố ${group.group_id} (Điểm: ${score}/100)`;
                appendUserBubble(queryMsg);
                investigateAlert(queryMsg, repAlert, group);
            });

            alertsList.appendChild(card);
        });
    }

    function appendUserBubble(msg) {
        const stream = chatStream || document.getElementById("chat-stream");
        if (!stream) return;
        const div = document.createElement("div");
        div.className = "chat-bubble user";
        div.innerHTML = `<i class="fa-solid fa-user avatar"></i><div class="bubble-content"><strong>Analyst:</strong><div class="msg-text">${escapeHtml(msg)}</div></div>`;
        stream.appendChild(div);
        stream.scrollTop = stream.scrollHeight;
        appendMessageToSession("user", msg);
    }

    function processingStepsHtml() {
        const steps = ["Chuẩn bị context", "Lấy dữ liệu", "Phân tích AI", "Hiển thị kết quả"];
        return `
            <div class="ai-loading-container" role="status" aria-live="polite">
                <div class="ai-loading-head">
                    <span class="ai-loading-label">Đang xử lý yêu cầu SOC</span>
                    <span class="muted" data-ai-step-label>${steps[0]}</span>
                </div>
                <div class="ai-stepper" data-ai-stepper>
                    ${steps.map((label, index) => `
                        <div class="ai-step ${index === 0 ? "is-active" : ""}" data-step="${index}">
                            <span class="ai-step__dot">${index + 1}</span><span>${label}</span>
                        </div>
                    `).join("")}
                </div>
            </div>
        `;
    }

    function setProcessingStep(id, activeIndex, label) {
        const root = document.getElementById(id);
        if (!root) return;
        const stepper = root.querySelector("[data-ai-stepper]");
        if (!stepper) return;
        stepper.querySelectorAll(".ai-step").forEach((step, index) => {
            step.classList.toggle("is-done", index < activeIndex);
            step.classList.toggle("is-active", index === activeIndex);
        });
        const labelEl = root.querySelector("[data-ai-step-label]");
        if (labelEl && label) labelEl.textContent = label;
    }

    function responseTypeFor(intent, configForm) {
        if (configForm || intent === "rule_configuration") return "rule";
        if (intent === "investigation") return "incident";
        if (intent === "how_to") return "playbook";
        if (intent === "metrics") return "metrics";
        return "answer";
    }

    function responseLabelFor(type) {
        return ({ incident: "Incident Report", playbook: "Playbook", metrics: "Metrics", rule: "Rule Draft", answer: "AI Answer" })[type] || "AI Answer";
    }

    async function investigateAlert(query, alertObj = null, incidentGroup = null) {
        const loadingId = appendChatBot(processingStepsHtml());
        setProcessingStep(loadingId, 1, "Lấy dữ liệu");

        try {
            const chatModelEl = document.getElementById("chat-model-select");
            const selectedModel = chatModelEl ? chatModelEl.value : "auto";
            const incidentId = incidentGroup?.incident_id || incidentGroup?.group_id || null;
            const activeSessionId = current_session_id || await ensureChatSession(query);

            const res = await fetch("/api/wazuh/investigate", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    query: query,
                    chat_session_id: activeSessionId,
                    // The incident snapshot, not a refresh-sensitive preview ID,
                    // is authoritative when opening a correlated group.
                    alert_id: incidentId ? null : (alertObj ? alertObj.id : null),
                    alert_data: alertObj,
                    incident_id: incidentId,
                    incident_group: incidentGroup,
                    is_global_chat: true,
                    model: selectedModel
                }),
                credentials: "same-origin"
            });

            setProcessingStep(loadingId, 2, "Phân tích AI");
            const data = await res.json();
            const inv = data && data.investigation;

            setProcessingStep(loadingId, 3, "Hiển thị kết quả");
            const textToRender = (inv && (inv.layer_2_llm_reasoning || inv.answer || inv.summary)) || (data && data.detail) || (data && data.message) || "Không nhận được phản hồi từ AI.";
            const formToRender = (inv && (inv.config_form || inv.active_form_session)) || null;
            updateChatBot(loadingId, textToRender, (inv && inv.reasoning_steps) || [], formToRender, (inv && inv.chat_intent?.intent) || "general");
            if (inv) renderEvidenceDetail(inv, alertObj);
            
        } catch (err) {
            console.error("Investigation error:", err);
            updateChatBot(loadingId, `Lỗi kết nối tới máy chủ AI Investigation API: ${err.message || err}`, [], null, "general");
        }
    }

    function appendChatBot(msg, responseType = "answer") {
        const id = "bot_" + Date.now();
        const stream = chatStream || document.getElementById("chat-stream");
        if (!stream) return id;
        const div = document.createElement("div");
        div.className = "chat-bubble system";
        div.id = id;
        div.innerHTML = `<i class="fa-solid fa-robot avatar"></i><div class="bubble-content" data-response-type="${responseType}"><strong>AgentWazuh AI Master Advisor</strong><span class="response-label" data-response-label>${responseLabelFor(responseType)}</span><div class="msg-text">${msg}</div></div>`;
        stream.appendChild(div);
        stream.scrollTop = stream.scrollHeight;
        return id;
    }

    function renderAssistantArtifacts(root) {
        if (!root) return;

        root.querySelectorAll("table").forEach((tbl) => {
            if (tbl.closest(".msg-table-wrap")) return;
            const wrap = document.createElement("div");
            wrap.className = "msg-table-wrap";
            tbl.parentNode.insertBefore(wrap, tbl);
            wrap.appendChild(tbl);
        });

        root.querySelectorAll("pre code.language-mermaid").forEach((codeBlock, idx) => {
            const mermaidContent = window.normalizeMermaidDefinition(codeBlock.textContent);
            const containerId = `mermaid_diag_${Date.now()}_${idx}`;
            const renderId = `${containerId}_svg`;
            const mermaidDiv = document.createElement("div");
            mermaidDiv.className = "mermaid-container";
            mermaidDiv.id = containerId;
            codeBlock.parentNode.replaceWith(mermaidDiv);

            if (!window.mermaid) {
                mermaidDiv.innerHTML = `<pre class="mermaid">${escapeHtml(mermaidContent)}</pre>`;
                return;
            }
            window.mermaidIsValid(mermaidContent).then(valid => {
                if (!valid) throw new Error("Invalid Mermaid syntax");
                return mermaid.render(renderId, mermaidContent);
            }).then(renderResult => {
                window.cleanupMermaidJunk(renderId);
                mermaidDiv.innerHTML = renderResult.svg;
            }).catch(() => {
                window.cleanupMermaidJunk(renderId);
                mermaidDiv.innerHTML = `<pre class="mermaid">${escapeHtml(mermaidContent)}</pre>`;
            });
        });

        root.querySelectorAll("code.language-chart, code.language-chartjs, code.language-json").forEach((codeBlock, idx) => {
            const chartContent = codeBlock.textContent.trim();
            if (!chartContent.includes('"type"') || !chartContent.includes('"data"') || !window.Chart) return;
            try {
                const chartConfig = JSON.parse(chartContent);
                const wrapper = document.createElement("div");
                wrapper.className = "chart-wrapper-card artifact-block";
                const canvas = document.createElement("canvas");
                canvas.id = `chart_canvas_${Date.now()}_${idx}`;
                wrapper.appendChild(canvas);
                codeBlock.parentNode.replaceWith(wrapper);
                new Chart(canvas.getContext("2d"), chartConfig);
            } catch (e) {
                // Leave invalid/non-chart JSON as a normal code block.
            }
        });
    }

    function updateChatBot(id, markdownText, steps = [], configForm = null, intent = "general") {
        if (!markdownText) markdownText = "";

        // 1. Auto-extract CONFIG_FORM JSON from markdownText if configForm is null
        if (!configForm) {
            const formMatch = markdownText.match(/```(?:json:form|json)?\s*(\{\s*"type"\s*:\s*"CONFIG_FORM"[\s\S]*?\})\s*```/) ||
                              markdownText.match(/(\{\s*"type"\s*:\s*"CONFIG_FORM"[\s\S]*?\})/);
            if (formMatch) {
                try {
                    configForm = JSON.parse(formMatch[1]);
                } catch (e) {
                    console.error("Failed to parse extracted CONFIG_FORM JSON:", e);
                }
            }
        }

        // Ensure form_data and form_id exist
        if (configForm && configForm.form_data) {
            if (!configForm.form_data.form_id) {
                configForm.form_data.form_id = "form_" + Date.now();
            }
        }

        // 2. Strip raw CONFIG_FORM JSON text from markdownText so it doesn't print raw text to the user
        let cleanMarkdown = markdownText
            .replace(/```(?:json:form|json)?\s*\{\s*"type"\s*:\s*"CONFIG_FORM"[\s\S]*?\}\s*```/g, "")
            .replace(/\{\s*"type"\s*:\s*"CONFIG_FORM"[\s\S]*?\}/g, "")
            .trim();

        appendMessageToSession("ai", cleanMarkdown || markdownText);
        let div = document.getElementById(id);
        if (!div) {
            console.warn(`Chat bubble ${id} not found in DOM, recreating fallback bubble.`);
            const fallbackId = appendChatBot(cleanMarkdown || markdownText, responseTypeFor(intent, configForm));
            div = document.getElementById(fallbackId);
            if (!div) return;
        }

        const responseType = responseTypeFor(intent, configForm);
        const bubble = div.querySelector(".bubble-content");
        if (bubble) {
            bubble.dataset.responseType = responseType;
            const responseLabel = bubble.querySelector("[data-response-label]");
            if (responseLabel) responseLabel.textContent = responseLabelFor(responseType);
        }

        const content = div.querySelector(".msg-text");
        let parsedHtml = window.marked ? marked.parse(cleanMarkdown || markdownText) : (cleanMarkdown || markdownText).replace(/\n/g, "<br>");

        if (configForm && configForm.form_data) {
            const f = configForm.form_data;
            const formCardHtml = `
                <div class="hitl-card" id="hitl_card_${escapeHtml(f.form_id)}">
                    <div class="hitl-card__head">
                        <h4>
                            <i class="fa-solid fa-sliders"></i> ${escapeHtml(configForm.title || "Phê duyệt cấu hình Wazuh")}
                        </h4>
                        <span class="status-pill pill-secure"><i class="fa-solid fa-shield"></i> HITL Guarded</span>
                    </div>

                    <p class="hitl-card__desc">${escapeHtml(configForm.description || "Kiểm tra bằng chứng, kết quả thử nghiệm và XML trước khi áp dụng.")}</p>

                    <details class="hitl-evidence" open>
                        <summary>Bằng chứng & căn cứ đề xuất</summary>
                        <div class="hitl-evidence__body">
                            <p><strong>MITRE ATT&amp;CK:</strong> ${escapeHtml(f.mitre_id || "Chưa xác định")} ·
                               <strong>Rule cha:</strong> ${escapeHtml(f.parent_rule_id ?? "Chưa xác minh")}</p>
                            <pre>${escapeHtml(f.reasoning_markdown || f.rag_evidence || "Không có nội dung RAG.")}</pre>
                            <p><strong>RAG:</strong></p>
                            <pre>${escapeHtml(f.rag_evidence || "Không tìm thấy tài liệu liên quan.")}</pre>
                            <p><strong>Rule cục bộ tương tự:</strong></p>
                            <pre>${escapeHtml(f.local_rule_evidence || "Không tìm thấy rule cục bộ tương tự.")}</pre>
                        </div>
                    </details>

                    <details class="hitl-logtest" open>
                        <summary>Kết quả wazuh-logtest</summary>
                        <div class="hitl-evidence__body">
                            <p><strong>Log mẫu:</strong> <code>${escapeHtml(f.sample_log || f.logtest_report?.tested_log || "N/A")}</code></p>
                            <p>${escapeHtml(f.logtest_report?.summary || "Không có kết quả kiểm thử.")}</p>
                            <pre>${escapeHtml(f.logtest_report?.raw_output || "")}</pre>
                        </div>
                    </details>

                    <div class="hitl-fields">
                        <div>
                            <label class="field-label">Rule ID được cấp:</label>
                            <input type="text" value="${escapeHtml(f.rule_id ?? "")}" class="input-setting-control" readonly>
                        </div>
                        <div>
                            <label class="field-label" for="hitl_input_name_${escapeHtml(f.form_id)}">Tên quy tắc cảnh báo:</label>
                            <input type="text" id="hitl_input_name_${escapeHtml(f.form_id)}" value="${escapeHtml(f.rule_name || '')}" class="input-setting-control">
                        </div>

                        <div>
                            <label class="field-label" for="hitl_input_match_${escapeHtml(f.form_id)}">Chuỗi nhận diện Log Match:</label>
                            <input type="text" id="hitl_input_match_${escapeHtml(f.form_id)}" value="${escapeHtml(f.match_pattern || '')}" class="input-setting-control">
                        </div>

                        <div class="hitl-row">
                            <div>
                                <label class="field-label" for="hitl_input_freq_${escapeHtml(f.form_id)}">Ngưỡng số lần:</label>
                                <input type="number" id="hitl_input_freq_${escapeHtml(f.form_id)}" value="${escapeHtml(f.frequency || 5)}" class="input-setting-control">
                            </div>
                            <div>
                                <label class="field-label" for="hitl_input_time_${escapeHtml(f.form_id)}">Thời gian (giây):</label>
                                <input type="number" id="hitl_input_time_${escapeHtml(f.form_id)}" value="${escapeHtml(f.timeframe || 60)}" class="input-setting-control">
                            </div>
                            <div>
                                <label class="field-label" for="hitl_input_level_${escapeHtml(f.form_id)}">Mức độ Rule Level:</label>
                                <select id="hitl_input_level_${escapeHtml(f.form_id)}" class="input-setting-control">
                                    ${Array.from({ length: 16 }, (_, index) => index + 1).map(level => `<option value="${level}" ${Number(f.level) === level ? "selected" : ""}>Level ${level}</option>`).join("")}
                                </select>
                            </div>
                        </div>

                        <label class="field-label" for="hitl_xml_${escapeHtml(f.form_id)}">XML đề xuất (có thể chỉnh sửa):</label>
                        <textarea id="hitl_xml_${escapeHtml(f.form_id)}" class="hitl-xml" spellcheck="false">${escapeHtml(f.draft_xml || "")}</textarea>
                        <button type="button" id="hitl_btn_copy_${escapeHtml(f.form_id)}" class="btn btn--secondary">Sao chép XML</button>
                        <details class="hitl-diff" open>
                            <summary>Unified diff</summary>
                            <pre>${escapeHtml(f.unified_diff || "Không thể tạo diff cấu hình.")}</pre>
                        </details>
                        <button id="hitl_btn_apply_${escapeHtml(f.form_id)}" class="btn btn--primary btn--block btn--lg" ${configForm.status === "applied" || configForm.status === "rolled_back" ? "disabled" : ""}>
                            ${configForm.status === "rolled_back" ? '<i class="fa-solid fa-circle-check"></i> Rule đã được hoàn tác' : configForm.status === "applied" ? '<i class="fa-solid fa-circle-check"></i> Rule đã được áp dụng' : '<i class="fa-solid fa-bolt"></i> Áp Dụng Vào Wazuh Manager'}
                        </button>
                        <button type="button" id="hitl_btn_rollback_${escapeHtml(f.form_id)}" class="btn btn--rollback btn--block" ${configForm.backup_id ? "" : "hidden"} ${configForm.rolled_back ? "disabled" : ""}>
                            ${configForm.rolled_back ? '<i class="fa-solid fa-circle-check"></i> Đã hoàn tác' : '<i class="fa-solid fa-rotate-left"></i> Rollback (Hoàn Tác)'}
                        </button>
                    </div>
                </div>
            `;
            parsedHtml += formCardHtml;
        }

        content.innerHTML = parsedHtml;

        renderAssistantArtifacts(content);

        if (configForm && configForm.form_data) {
            const f = configForm.form_data;
            setTimeout(() => {
                const btnApply = document.getElementById(`hitl_btn_apply_${f.form_id}`);
                const btnCopy = document.getElementById(`hitl_btn_copy_${f.form_id}`);
                const btnRollback = document.getElementById(`hitl_btn_rollback_${f.form_id}`);
                const xmlEditor = document.getElementById(`hitl_xml_${f.form_id}`);
                if (btnRollback && configForm.backup_id) {
                    btnRollback.dataset.backupId = configForm.backup_id;
                    btnRollback.dataset.approvalId = configForm.approval_id || "";
                }
                if (btnCopy && xmlEditor) {
                    btnCopy.addEventListener("click", async () => {
                        try {
                            await navigator.clipboard.writeText(xmlEditor.value);
                            btnCopy.textContent = "Đã sao chép XML";
                        } catch (err) {
                            alert(`Không thể sao chép XML: ${err.message || err}`);
                        }
                    });
                }
                if (btnApply) {
                    btnApply.addEventListener("click", async () => {
                        const rule_name = document.getElementById(`hitl_input_name_${f.form_id}`).value.trim();
                        const match_pattern = document.getElementById(`hitl_input_match_${f.form_id}`).value.trim();
                        const frequency = parseInt(document.getElementById(`hitl_input_freq_${f.form_id}`).value) || 5;
                        const timeframe = parseInt(document.getElementById(`hitl_input_time_${f.form_id}`).value) || 60;
                        const level = parseInt(document.getElementById(`hitl_input_level_${f.form_id}`).value) || 10;
                        const draftXml = xmlEditor?.value || "";
                        const draftIdMatch = draftXml.match(/<rule\s+[^>]*\bid=["'](\d+)["']/i);
                        const draftRuleId = draftIdMatch ? parseInt(draftIdMatch[1], 10) : f.rule_id;
                        let approvedXml = draftXml;
                        try {
                            const xmlDoc = new DOMParser().parseFromString(draftXml, "application/xml");
                            if (xmlDoc.querySelector("parsererror")) throw new Error("XML không hợp lệ.");
                            const rule = xmlDoc.querySelector("rule");
                            if (!rule) throw new Error("XML phải có một thẻ <rule>.");
                            rule.setAttribute("level", String(level));
                            rule.setAttribute("frequency", String(frequency));
                            rule.setAttribute("timeframe", String(timeframe));
                            const description = rule.querySelector("description");
                            if (description) description.textContent = rule_name;
                            const match = rule.querySelector("match");
                            if (match) match.textContent = match_pattern;
                            approvedXml = new XMLSerializer().serializeToString(xmlDoc);
                        } catch (err) {
                            alert(`XML đề xuất không hợp lệ: ${err.message || err}`);
                            return;
                        }

                        btnApply.disabled = true;
                        btnApply.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Đang nạp rule & khởi động lại Wazuh Manager...';

                        try {
                            const res = await fetch("/api/wazuh/apply-rule", {
                                method: "POST",
                                headers: { "Content-Type": "application/json" },
                                body: JSON.stringify({
                                    rule_name,
                                    match_pattern,
                                    frequency,
                                    timeframe,
                                    level,
                                    rule_id: draftRuleId,
                                    raw_xml: approvedXml || null,
                                    form_id: f.form_id,
                                    approved: true
                                }),
                                credentials: "same-origin"
                            });

                            const data = await res.json();
                            if (data.status === "success") {
                                btnApply.className = "interactive-chip chip-low";
                                btnApply.style.background = "rgba(16, 185, 129, 0.2)";
                                btnApply.style.borderColor = "#10b981";
                                btnApply.style.color = "#34d399";
                                btnApply.style.width = "100%";
                                btnApply.style.padding = "0.7rem";
                                btnApply.innerHTML = `<i class="fa-solid fa-circle-check"></i> ✔ Đã áp dụng thành công Rule [${data.rule_id}] vào Wazuh Manager (Level ${level})`;
                                btnApply.disabled = true;
                                if (btnRollback) {
                                    btnRollback.hidden = false;
                                    btnRollback.dataset.backupId = data.backup_id || "";
                                    btnRollback.dataset.approvalId = data.approval_id || "";
                                }
                            } else {
                                alert("🔴 Lỗi áp dụng Rule: " + (data.detail || data.message || "Không rõ nguyên nhân."));
                                btnApply.disabled = false;
                                btnApply.innerHTML = '<i class="fa-solid fa-bolt"></i> Thử lại Áp Dụng Vào Wazuh';
                            }
                        } catch (err) {
                            alert("Không thể kết nối đến API Wazuh Manager.");
                            btnApply.disabled = false;
                            btnApply.innerHTML = '<i class="fa-solid fa-bolt"></i> Thử lại Áp Dụng Vào Wazuh';
                        }
                    });
                }
                if (btnRollback) {
                    btnRollback.addEventListener("click", async () => {
                        btnRollback.disabled = true;
                        btnRollback.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Đang rollback...';
                        try {
                            const res = await fetch("/api/wazuh/rollback-rule", {
                                method: "POST",
                                headers: { "Content-Type": "application/json" },
                                body: JSON.stringify({
                                    backup_id: btnRollback.dataset.backupId,
                                    approval_id: btnRollback.dataset.approvalId
                                }),
                                credentials: "same-origin"
                            });
                            const data = await res.json();
                            if (!res.ok || data.status !== "success") {
                                throw new Error(data.detail || data.message || "Rollback thất bại.");
                            }
                            btnRollback.innerHTML = '<i class="fa-solid fa-circle-check"></i> Đã hoàn tác';
                            btnRollback.classList.add("is-complete");
                        } catch (err) {
                            alert(`Không thể rollback rule: ${err.message || err}`);
                            btnRollback.disabled = false;
                            btnRollback.innerHTML = '<i class="fa-solid fa-rotate-left"></i> Thử lại Rollback';
                        }
                    });
                }
            }, 100);
        }

        chatStream.scrollTop = chatStream.scrollHeight;
    }

    function renderEvidenceDetail(inv, alertObj) {
        try {
            sessionStorage.setItem("agentwazuh_last_evidence", JSON.stringify({
                investigation: inv,
                alert: alertObj || null
            }));
        } catch (e) {}
        const steps = inv.reasoning_steps || [];
        let stepperHtml = '<div class="reasoning-stepper">';
        steps.forEach(s => {
            stepperHtml += `<div class="step-item completed"><i class="fa-solid fa-circle-check step-icon"></i> <strong>Bước ${escapeHtml(s.step)}: ${escapeHtml(s.title)}</strong><br><span class="step-detail">${escapeHtml(s.detail)}</span></div>`;
        });
        stepperHtml += '</div>';

        const pipeline = inv.pipeline_evidence || {};
        const evidenceBlock = (title, value, open = false) => `
            <details class="evidence-trace" ${open ? "open" : ""}>
                <summary>${title}</summary>
                <pre>${escapeHtml(JSON.stringify(value ?? [], null, 2))}</pre>
            </details>`;

        const tClass = inv.threat_classification || "INFORMATIONAL";
        let riskBadge = `<span class="risk-badge risk-low">${tClass}</span>`;
        if (tClass === "TRUE_THREAT" || tClass === "CRITICAL") riskBadge = `<span class="risk-badge risk-critical">${tClass}</span>`;
        else if (tClass === "SUSPICIOUS" || tClass === "HIGH") riskBadge = `<span class="risk-badge risk-high">${tClass}</span>`;
        else if (tClass === "LOW_RISK" || tClass === "MEDIUM") riskBadge = `<span class="risk-badge risk-medium">${tClass}</span>`;

        const ipMask = pipeline.ip_anonymization || null;
        const ipMaskHtml = (ipMask && ipMask.count > 0) ? `
            <details class="evidence-trace" open>
                <summary>Ẩn danh IP trước khi gửi model (${ipMask.count} IP)</summary>
                <div style="display:grid;gap:6px;padding:8px 10px;font-size:12px;">
                    <div><strong>Câu gốc:</strong> <code>${escapeHtml(ipMask.original || "—")}</code></div>
                    <div><strong>Gửi lên model:</strong> <code>${escapeHtml(ipMask.masked || "—")}</code></div>
                    <div><strong>Ánh xạ:</strong> <code>${escapeHtml(Object.entries(ipMask.mapping || {}).map(([k, v]) => `${k} → ${v}`).join(", "))}</code></div>
                </div>
            </details>` : "";

        evidenceDetail.innerHTML = `
            <div class="evidence-section evidence-pipeline-intro">
                <h3><i class="fa-solid fa-route"></i> Dấu vết xử lý</h3>
                <p class="metric-note">Minh chứng tuần tự từ dữ liệu Wazuh đến phân tích AI. Câu trả lời cuối cùng nằm trong chat chính.</p>
                ${ipMaskHtml}
                ${evidenceBlock("1 · Dữ liệu thô từ Wazuh", pipeline.raw_wazuh || (alertObj ? [alertObj] : []), true)}
                ${evidenceBlock("2 · Bản ghi sau chuẩn hóa Python", pipeline.normalized_by_python || [], true)}
                ${evidenceBlock("3 · Kết quả phân tích AI", pipeline.ai_analysis || {
                    threat_classification: tClass,
                    model_used: inv.model_used || "—",
                    reasoning_steps: steps
                }, true)}
            </div>
            ${stepperHtml}
            <div class="evidence-section">
                <h3><i class="fa-solid fa-shield-cat"></i> Threat Assessment</h3>
                <p><strong>Classification:</strong> ${riskBadge}</p>
                <p><strong>AI Engine Used:</strong> <code>${inv.model_used || "Cloud API Engine"}</code></p>
                <p><strong>MITRE Technique:</strong> <code>${inv.layer_1_static_lookup?.technique_id || "N/A (Dynamic RAG)"}</code></p>
            </div>
        `;
    }

    presetChips.forEach(chip => {
        chip.addEventListener("click", () => {
            const query = chip.getAttribute("data-query");
            if (query) {
                appendUserBubble(query);
                investigateAlert(query);
            }
        });
    });

    chatForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const query = chatInput.value.trim();
        if (!query) return;
        chatInput.value = "";
        appendUserBubble(query);
        investigateAlert(query);
    });

    updateTimelineUIState();
    fetchLiveAlerts();
    connectRealtimeAlertStream();
    loadSystemSettings();
    loadStorageHealth();
    // Populate the chat model selector independently of the Settings drawer.
    // Settings may never be opened during a normal dashboard session.
    loadPiModels();

    // AUTO-SYNC THỜI GIAN THỰC TỪ BACKEND CACHE MỖI 15 GIÂY (GIỮ NGUYÊN MỐC LỊCH SỬ TÙY CHỌN)
    setInterval(() => {
        if (currentViewMode === "group" && incidentTimelineState.range === "custom") return;
        fetchLiveAlerts();
    }, 15000);
    setInterval(loadStorageHealth, 30000);

    // Sidebar listeners
    const btnToggleSidebar = document.getElementById("btn-toggle-sidebar");
    if (btnToggleSidebar) {
        btnToggleSidebar.addEventListener("click", () => {
            const sidebar = document.getElementById("history-sidebar");
            if (sidebar) sidebar.classList.toggle("collapsed");
        });
    }

    const btnNewChat = document.getElementById("btn-new-chat");
    if (btnNewChat) {
        btnNewChat.addEventListener("click", () => {
            createNewChat();
        });
    }

    // Restore a deep-linked chat before allowing the dashboard to start a new one.
    if (current_session_id) {
        setChatUrl(current_session_id, true);
        loadChatSession(current_session_id, { navigate: false });
    } else {
        loadChatHistoryList();
    }

    // --- AUDIT LOGS CONSOLE CONTROLLER ---
    async function fetchAndRenderAuditLogs() {
        try {
            const res = await fetch("/api/system/audit-logs?limit=50", { credentials: "same-origin" });
            if (!res.ok) return;
            const data = await res.json();
            if (!data.logs) return;

            const tbody = document.getElementById("audit-logs-tbody");
            if (!tbody) return;

            if (data.logs.length === 0) {
                tbody.innerHTML = '<tr><td colspan="5" class="table-empty">Chưa có nhật ký hoạt động nào.</td></tr>';
                return;
            }

            tbody.innerHTML = data.logs.map(log => {
                let statusBadgeClass = "badge-info";
                let statusIcon = "fa-circle-info";

                if (log.status === "SUCCESS") {
                    statusBadgeClass = "badge-success";
                    statusIcon = "fa-circle-check";
                } else if (log.status === "WARNING") {
                    statusBadgeClass = "badge-warning";
                    statusIcon = "fa-triangle-exclamation";
                } else if (log.status === "ERROR") {
                    statusBadgeClass = "badge-error";
                    statusIcon = "fa-circle-xmark";
                }

                let sourceBadgeClass = "source-badge-wazuh";
                if (log.source.includes("Indexer") || log.source.includes("OpenSearch")) sourceBadgeClass = "source-badge-indexer";
                else if (log.source.includes("AI")) sourceBadgeClass = "source-badge-ai";
                else if (log.source.includes("LangGraph")) sourceBadgeClass = "source-badge-langgraph";
                else if (log.source.includes("User")) sourceBadgeClass = "source-badge-user";

                const safePayload = encodeURIComponent(log.payload_preview || "");

                return `
                    <tr class="audit-row row-${log.status.toLowerCase()}" onclick="window.viewAuditLogDetail('${log.id}', '${safePayload}')">
                        <td class="cell-time"><code>${escapeHtml(log.timestamp)}</code></td>
                        <td class="cell-source"><span class="source-tag ${sourceBadgeClass}">${escapeHtml(log.source)}</span></td>
                        <td class="cell-action"><code>${escapeHtml(log.action)}</code></td>
                        <td class="cell-status">
                            <span class="status-pill ${statusBadgeClass}">
                                <i class="fa-solid ${statusIcon}"></i> ${escapeHtml(log.status)}
                            </span>
                        </td>
                        <td class="cell-summary" title="Nhấp chuột để xem chi tiết JSON">
                            <span class="summary-text">${escapeHtml(log.message)}</span>
                            ${log.payload_preview ? `<span class="payload-chip"><i class="fa-solid fa-code"></i> JSON</span>` : ''}
                        </td>
                    </tr>
                `;
            }).join('');
        } catch (err) {
            console.error("Audit Log Fetch Error:", err);
        }
    }

    window.viewAuditLogDetail = function(id, encodedPayload) {
        try {
            const payload = decodeURIComponent(encodedPayload);
            let formatted = payload;
            try {
                formatted = JSON.stringify(JSON.parse(payload), null, 2);
            } catch (e) {
                // plain text
            }
            const modalJson = document.getElementById("modal-log-json");
            if (modalJson) modalJson.textContent = formatted || "Không có payload thô.";
            const modal = document.getElementById("log-modal");
            if (modal) modal.classList.remove("hidden");
        } catch (e) {
            console.error("View detail error:", e);
        }
    };

    window.clearAuditLogs = async function() {
        if (!confirm("Bạn có chắc chắn muốn xóa sạch bộ đệm Nhật ký Hoạt động?")) return;
        try {
            await fetch("/api/system/audit-logs", { method: "DELETE", credentials: "same-origin" });
            await fetchAndRenderAuditLogs();
        } catch (e) {
            console.error("Clear log error:", e);
        }
    };

    function setupAuditLogsController() {
        const autoRefreshCheckbox = document.getElementById("audit-auto-refresh");
        const btnClear = document.getElementById("btn-clear-audit-logs");
        const btnToggle = document.getElementById("btn-toggle-audit-panel");
        const logBody = document.getElementById("audit-log-body");

        if (btnClear) btnClear.addEventListener("click", window.clearAuditLogs);
        if (btnToggle && logBody) {
            btnToggle.addEventListener("click", () => {
                logBody.classList.toggle("collapsed");
                const icon = btnToggle.querySelector("i");
                if (icon) {
                    if (logBody.classList.contains("collapsed")) {
                        icon.className = "fa-solid fa-chevron-up";
                    } else {
                        icon.className = "fa-solid fa-chevron-down";
                    }
                }
            });
        }

        fetchAndRenderAuditLogs();

        // Live update every 3 seconds
        setInterval(() => {
            if (autoRefreshCheckbox && autoRefreshCheckbox.checked) {
                fetchAndRenderAuditLogs();
            }
        }, 3000);
    }

    setupAuditLogsController();
});

// --- INTERACTIVE WAZUH XML RULE & CORRELATION BUILDER LOGIC ---
window.openXmlRuleBuilderModal = function(presetData) {
    const modal = document.getElementById("xml-rule-builder-modal");
    if (!modal) return;

    // Avoid reusing the historical demo ID when opening a fresh builder.
    // The HITL form already carries its generated ID in draft_xml.
    if (!presetData) {
        const idInput = document.getElementById("builder-rule-id");
        if (idInput && (!idInput.value || idInput.value === "100201")) {
            idInput.value = String(100100 + Math.floor(Math.random() * 900));
        }
    }

    if (presetData) {
        if (presetData.rule_id) document.getElementById("builder-rule-id").value = presetData.rule_id;
        if (presetData.level) document.getElementById("builder-rule-level").value = presetData.level;
        if (presetData.group_name) document.getElementById("builder-group-name").value = presetData.group_name;
        if (presetData.description || presetData.rule_name) document.getElementById("builder-rule-desc").value = presetData.description || presetData.rule_name;
        if (presetData.match_pattern) document.getElementById("builder-rule-match").value = presetData.match_pattern;
        if (presetData.if_sid) document.getElementById("builder-rule-ifsid").value = presetData.if_sid;
        if (presetData.frequency) document.getElementById("builder-rule-freq").value = presetData.frequency;
        if (presetData.timeframe) document.getElementById("builder-rule-time").value = presetData.timeframe;
    }

    syncXmlFromForm();
    modal.classList.remove("hidden");
};

window.closeXmlRuleBuilderModal = function() {
    const modal = document.getElementById("xml-rule-builder-modal");
    if (modal) modal.classList.add("hidden");
};

window.syncXmlFromForm = function() {
    const ruleId = document.getElementById("builder-rule-id").value.trim() || "100201";
    const level = document.getElementById("builder-rule-level").value || "10";
    const groupName = document.getElementById("builder-group-name").value.trim() || "custom_rules,";
    const desc = document.getElementById("builder-rule-desc").value.trim() || "Rule mô tả";
    const match = document.getElementById("builder-rule-match").value.trim() || "pattern";
    const ifSid = document.getElementById("builder-rule-ifsid").value.trim();
    const freq = document.getElementById("builder-rule-freq").value || "5";
    const time = document.getElementById("builder-rule-time").value || "60";

    // Wazuh requires if_matched_sid for frequency/timeframe correlations;
    // frequency/timeframe themselves are rule attributes, not child tags.
    let ifSidXml = ifSid ? `\n    <if_matched_sid>${ifSid}</if_matched_sid>` : "";
    let correlationAttrs = (freq && time) ? ` frequency="${freq}" timeframe="${time}"` : "";

    const xml = `<group name="${groupName}">
  <rule id="${ruleId}" level="${level}"` + correlationAttrs + `>` + ifSidXml + `
    <match>${match}</match>
    <description>${desc}</description>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
</group>`;

    const xmlEl = document.getElementById("builder-rule-xml");
    if (xmlEl) xmlEl.value = xml;
};

window.syncFormFromXml = function() {
    const xmlEl = document.getElementById("builder-rule-xml");
    if (!xmlEl) return;
    const xml = xmlEl.value;

    const idMatch = xml.match(/id=["'](\d+)["']/);
    if (idMatch) document.getElementById("builder-rule-id").value = idMatch[1];

    const lvlMatch = xml.match(/level=["'](\d+)["']/);
    if (lvlMatch) document.getElementById("builder-rule-level").value = lvlMatch[1];

    const grpMatch = xml.match(/group name=["']([^"']+)["']/);
    if (grpMatch) document.getElementById("builder-group-name").value = grpMatch[1];

    const descMatch = xml.match(/<description>(.*?)<\/description>/s);
    if (descMatch) document.getElementById("builder-rule-desc").value = descMatch[1].trim();

    const matchMatch = xml.match(/<match>(.*?)<\/match>/s);
    if (matchMatch) document.getElementById("builder-rule-match").value = matchMatch[1].trim();

    const ifSidMatch = xml.match(/<(?:if_matched_sid|if_sid)>(.*?)<\/(?:if_matched_sid|if_sid)>/);
    if (ifSidMatch) document.getElementById("builder-rule-ifsid").value = ifSidMatch[1].trim();

    const freqMatch = xml.match(/<frequency>(.*?)<\/frequency>/);
    if (freqMatch) document.getElementById("builder-rule-freq").value = freqMatch[1].trim();

    const timeMatch = xml.match(/<timeframe>(.*?)<\/timeframe>/);
    if (timeMatch) document.getElementById("builder-rule-time").value = timeMatch[1].trim();
};

window.copyXmlRuleCode = function() {
    const xmlEl = document.getElementById("builder-rule-xml");
    if (xmlEl && xmlEl.value) {
        navigator.clipboard.writeText(xmlEl.value).then(() => {
            alert("📋 Đã chép mã nguồn XML Rule vào clipboard!");
        });
    }
};

window.runRuleDryRun = async function() {
    const xmlEl = document.getElementById("builder-rule-xml");
    const badge = document.getElementById("builder-test-badge");
    if (!xmlEl || !badge) return;

    badge.style.background = "#0f172a";
    badge.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Đang chạy giả lập Dry-Run thử nghiệm Rule XML...`;

    try {
        const res = await fetch("/api/rules/dry-run", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ rule_xml: xmlEl.value }),
            credentials: "same-origin"
        });
        const data = await res.json();
        if (data.status === "success" && data.result) {
            const r = data.result;
            badge.style.background = "rgba(16, 185, 129, 0.15)";
            badge.style.borderColor = "#10b981";
            badge.style.color = "#34d399";
            badge.innerHTML = `<strong>🟢 Đã kiểm tra Dry-Run thành công!</strong><br>` +
                `• Khớp <strong>${r.would_match_count}</strong> alerts trong lịch sử.<br>` +
                `• Ước tính rủi ro False Positive: <strong>${r.estimated_false_positive_risk}</strong>.`;
        } else {
            badge.style.background = "rgba(239, 68, 68, 0.15)";
            badge.style.borderColor = "#ef4444";
            badge.style.color = "#f87171";
            badge.innerHTML = `🔴 <strong>Dry-Run Thất bại:</strong> ${data.detail || data.message || "Lỗi cú pháp XML"}`;
        }
    } catch (e) {
        badge.style.background = "rgba(239, 68, 68, 0.15)";
        badge.style.borderColor = "#ef4444";
        badge.style.color = "#f87171";
        badge.innerHTML = `🔴 <strong>Lỗi AJAX:</strong> ${e.message || e}`;
    }
};

window.applyXmlRule = async function() {
    const xmlEl = document.getElementById("builder-rule-xml");
    const btnApply = document.getElementById("btn-builder-apply");
    if (!xmlEl || !btnApply) return;

    const rule_name = document.getElementById("builder-rule-desc").value.trim();
    const match_pattern = document.getElementById("builder-rule-match").value.trim();
    const frequency = parseInt(document.getElementById("builder-rule-freq").value) || 5;
    const timeframe = parseInt(document.getElementById("builder-rule-time").value) || 60;
    const level = parseInt(document.getElementById("builder-rule-level").value) || 10;
    const rule_id = parseInt(document.getElementById("builder-rule-id").value) || 100201;
    const if_sid = document.getElementById("builder-rule-ifsid").value.trim();
    const group_name = document.getElementById("builder-group-name").value.trim();

    btnApply.disabled = true;
    btnApply.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Đang nạp rule & khởi động lại Wazuh...`;

    try {
        const res = await fetch("/api/wazuh/apply-rule", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                rule_name,
                match_pattern,
                frequency,
                timeframe,
                level,
                rule_id,
                if_sid,
                group_name,
                raw_xml: xmlEl.value,
                approved: true
            }),
            credentials: "same-origin"
        });
        const data = await res.json();
        if (data.status === "success") {
            btnApply.style.background = "#10b981";
            btnApply.innerHTML = `<i class="fa-solid fa-circle-check"></i> Đã áp dụng thành công Rule [${data.rule_id}]!`;
            setTimeout(() => {
                btnApply.disabled = false;
                btnApply.innerHTML = `<i class="fa-solid fa-bolt"></i> 🚀 Phê Duyệt & Áp Dụng Lên Wazuh Manager`;
                closeXmlRuleBuilderModal();
            }, 1800);
        } else {
            alert("🔴 Lỗi áp dụng Rule: " + (data.detail || data.message || "Không rõ nguyên nhân."));
            btnApply.disabled = false;
            btnApply.innerHTML = `<i class="fa-solid fa-bolt"></i> 🚀 Phê Duyệt & Áp Dụng Lên Wazuh Manager`;
        }
    } catch (e) {
        alert("🔴 Lỗi kết nối: " + e.message);
        btnApply.disabled = false;
        btnApply.innerHTML = `<i class="fa-solid fa-bolt"></i> 🚀 Phê Duyệt & Áp Dụng Lên Wazuh Manager`;
    }
};

// --- INCIDENT ATTACK GRAPH MODAL LOGIC ---
        window.openAttackGraphModal = function(group) {
    const modal = document.getElementById("incident-graph-modal");
    if (!modal) return;
    const title = document.getElementById("incident-graph-title");
    const meta = document.getElementById("incident-graph-meta");
            const canvas = document.getElementById("incident-graph-canvas");
            const copyBtn = document.getElementById("btn-export-graph-mermaid");
            const graphModal = document.getElementById("incident-graph-modal");

    const incId = group.incident_id || group.group_id || "INC-UNKNOWN";
    if (title) title.innerHTML = `<i class="fa-solid fa-diagram-project"></i> Sơ đồ chuỗi tấn công: <b>${String(incId).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")}</b>`;

    const conf = (group.confidence_score !== undefined && group.confidence_score !== null) ? group.confidence_score : 50;
    const priority = (group.priority_score !== undefined && group.priority_score !== null) ? group.priority_score : 50;
    let confBadgeClass = "conf-medium";
    if (conf >= 75) confBadgeClass = "conf-high";
    else if (conf < 45) confBadgeClass = "conf-low";

    if (meta) {
        meta.innerHTML = `
            <span class="badge-level level-high">Priority: ${priority}/100</span>
            <span class="badge-confidence ${confBadgeClass}" title="Tỷ lệ bằng chứng log đã thu thập để chứng minh cảnh báo"><i class="fa-solid fa-bullseye"></i> Độ phủ bằng chứng: ${conf}%</span>
            <span><i class="fa-solid fa-shield-halved"></i> Số cảnh báo: <b>${group.alert_count || (group.alerts ? group.alerts.length : 1)}</b></span>
            <span><i class="fa-solid fa-network-wired"></i> Thực thể: <b>${String(group.entity || "N/A").replace(/&/g, "&amp;").replace(/</g, "&lt;")}</b></span>
            <span><i class="fa-solid fa-tag"></i> Tương quan: <b>${String(group.correlation_reason || "Multi-stage").replace(/&/g, "&amp;").replace(/</g, "&lt;")}</b></span>
        `;
    }

            const mermaidCode = window.normalizeMermaidDefinition(group.attack_graph_mermaid || `graph TD\n    src["Nguồn: ${group.entity || "Attacker"}"] --> dst["Mục Tiêu: DMZ Server"]`);

            if (canvas && !canvas.dataset.controlsBound) {
                const state = { scale: 1, x: 0, y: 0, dragging: false, startX: 0, startY: 0 };
                const zoomLabel = graphModal?.querySelector("[data-graph-action=zoom-reset]");
                const applyTransform = () => {
                    const stage = canvas.querySelector(".attack-graph-stage");
                    if (!stage) return;
                    stage.style.transform = `translate(${state.x}px, ${state.y}px) scale(${state.scale})`;
                    if (zoomLabel) zoomLabel.textContent = `${Math.round(state.scale * 100)}%`;
                };
                const setZoom = (scale) => {
                    state.scale = Math.max(0.35, Math.min(3.5, scale));
                    applyTransform();
                };
                graphModal?.querySelectorAll("[data-graph-action]").forEach(button => {
                    button.addEventListener("click", () => {
                        const action = button.dataset.graphAction;
                        if (action === "zoom-in") setZoom(state.scale + 0.15);
                        if (action === "zoom-out") setZoom(state.scale - 0.15);
                        if (action === "zoom-reset") { state.scale = 1; state.x = 0; state.y = 0; applyTransform(); }
                        if (action === "zoom-fit") {
                            const svg = canvas.querySelector("svg");
                            const width = svg?.viewBox?.baseVal?.width || svg?.getBoundingClientRect().width || 1;
                            setZoom(Math.max(0.65, Math.min(1.15, (canvas.clientWidth - 36) / width)));
                            state.x = 0; state.y = 0; applyTransform();
                        }
                    });
                });
                canvas.addEventListener("wheel", event => {
                    event.preventDefault();
                    setZoom(state.scale + (event.deltaY < 0 ? 0.12 : -0.12));
                }, { passive: false });
                canvas.addEventListener("pointerdown", event => {
                    if (event.target.closest("button, a")) return;
                    state.dragging = true;
                    state.startX = event.clientX - state.x;
                    state.startY = event.clientY - state.y;
                    canvas.classList.add("is-dragging");
                    canvas.setPointerCapture(event.pointerId);
                });
                canvas.addEventListener("pointermove", event => {
                    if (!state.dragging) return;
                    state.x = event.clientX - state.startX;
                    state.y = event.clientY - state.startY;
                    applyTransform();
                });
                const stopDragging = event => {
                    state.dragging = false;
                    canvas.classList.remove("is-dragging");
                    if (event.pointerId !== undefined && canvas.hasPointerCapture(event.pointerId)) canvas.releasePointerCapture(event.pointerId);
                };
                canvas.addEventListener("pointerup", stopDragging);
                canvas.addEventListener("pointercancel", stopDragging);
                canvas._graphState = state;
                canvas._applyGraphTransform = applyTransform;
                canvas.dataset.controlsBound = "true";
            }

    if (canvas && canvas._graphState) {
        canvas._graphState.scale = 1;
        canvas._graphState.x = 0;
        canvas._graphState.y = 0;
        canvas._applyGraphTransform?.();
    }

    if (copyBtn) {
        copyBtn.onclick = () => {
            navigator.clipboard.writeText(mermaidCode);
            copyBtn.innerHTML = '<i class="fa-solid fa-check"></i> Đã sao chép!';
            setTimeout(() => {
                copyBtn.innerHTML = '<i class="fa-solid fa-copy"></i> Sao chép mã Mermaid';
            }, 2000);
        };
    }

    modal.classList.remove("hidden");

    if (canvas) {
        canvas.innerHTML = '<div style="padding:24px; text-align:center; color:var(--ink-3);"><i class="fa-solid fa-spinner fa-spin"></i> Đang vẽ sơ đồ...</div>';
        const renderId = `attack_graph_svg_${Date.now()}`;
        if (window.mermaid) {
            window.mermaidIsValid(mermaidCode).then(valid => {
                if (!valid) throw new Error("Invalid Mermaid syntax");
                return window.mermaid.render(renderId, mermaidCode);
            }).then(res => {
                window.cleanupMermaidJunk(renderId);
                canvas.innerHTML = `<div class="attack-graph-stage">${res.svg}</div>`;
                canvas._applyGraphTransform?.();
            }).catch(err => {
                window.cleanupMermaidJunk(renderId);
                canvas.innerHTML = `<div class="attack-graph-stage"><pre class="mermaid" style="text-align:left;">${mermaidCode.replace(/</g, "&lt;")}</pre><div class="danger-text" style="font-size:11px; margin-top:8px;">Lỗi render Mermaid: ${String(err.message || err).replace(/</g, "&lt;")}</div></div>`;
            });
        } else {
            canvas.innerHTML = `<div class="attack-graph-stage"><pre class="mermaid" style="text-align:left;">${mermaidCode.replace(/</g, "&lt;")}</pre></div>`;
        }
    }
};

window.closeAttackGraphModal = function() {
    const modal = document.getElementById("incident-graph-modal");
    if (modal) modal.classList.add("hidden");
};
