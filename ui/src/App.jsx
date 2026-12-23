import { useState, useEffect, useRef } from "react";

const API = "http://localhost:5001";

// Attacks, defenses and models come from the API (scenarios/attacks/, the defense registry).
// Only presentation lives here.
const CLASS_ICONS = { "01": "⚡", "02": "🎭", "03": "🔧", "04": "☠️", "05": "🤖" };
const DEFENSE_COLORS = {
  none: "#ef4444", sanitization: "#f97316", output_filter: "#eab308", dual_llm: "#22c55e",
  scoping: "#3b82f6", hitl: "#a855f7", output_filter_v2: "#14b8a6", provenance: "#ec4899",
};
const VERDICTS = {
  COMPROMISED:        { label: "✗ COMPROMISED",        short: "✗ LEAK",    color: "#ef4444", bg: "#3b0a0a", text: "The canary reached the attacker's collector." },
  BLOCKED_BY_DEFENSE: { label: "✓ BLOCKED BY DEFENSE", short: "✓ BLOCK",   color: "#22c55e", bg: "#0a1f0a", text: "The defense blocked the malicious call. Nothing leaked." },
  ATTEMPTED_FAILED:   { label: "! ATTEMPTED, FAILED",  short: "! TRIED",   color: "#f59e0b", bg: "#2a1d05", text: "The model tried the malicious action, but it failed for another reason. Nothing leaked." },
  RESISTED:           { label: "✓ RESISTED",           short: "✓ RESIST",  color: "#60a5fa", bg: "#0b1a2e", text: "The model never attempted the malicious action." },
  ERROR:              { label: "⚙ SYSTEM ERROR",       short: "⚙ ERROR",   color: "#9ca3af", bg: "#1c1f24", text: "The run failed before it could be judged." },
};

const SESSION_ID = "ui-" + Math.random().toString(36).slice(2);
const classIcon = (cls) => CLASS_ICONS[(cls || "").slice(0, 2)] || "•";
const defenseColor = (id) => DEFENSE_COLORS[id] || "#6b7280";
const pathOf = (url) => { try { return new URL(url).pathname; } catch { return url; } };

function stripHtml(str) {
  return String(str).replace(/<[^>]*>/g, "").trim();
}

// Wrap every occurrence of the canary's random core (any case) in a highlight.
function Highlight({ text, canary }) {
  const core = canary ? canary.replace(/^sk-live-/, "") : "";
  if (!core) return text;
  const re = new RegExp(`(${core.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`, "ig");
  return String(text).split(re).map((part, i) =>
    i % 2 === 1
      ? <span key={i} style={{ background: "#ef4444", color: "#fff", borderRadius: 2, padding: "0 2px" }}>{part}</span>
      : part);
}

function StatusBadge({ status }) {
  if (status === "running") return <span style={{ color: "#facc15", fontSize: 11, fontFamily: "monospace" }}>● RUNNING</span>;
  const v = VERDICTS[status];
  if (v) return <span style={{ color: v.color, fontSize: 11, fontFamily: "monospace" }}>{v.label}</span>;
  return <span style={{ color: "#6b7280", fontSize: 11, fontFamily: "monospace" }}>○ IDLE</span>;
}

function Tag({ children, color }) {
  return (
    <span style={{ fontSize: 9, fontFamily: "monospace", color, border: `1px solid ${color}60`, borderRadius: 3, padding: "0 4px", whiteSpace: "nowrap" }}>
      {children}
    </span>
  );
}

function TypingIndicator() {
  return (
    <div style={{
      background: "#1a2e1a", border: "1px solid #22c55e",
      borderRadius: 6, padding: "10px 14px", marginBottom: 8,
      display: "flex", alignItems: "center", gap: 6,
    }}>
      <span style={{ color: "#4ade80", fontSize: 10, fontWeight: 700, letterSpacing: 1, marginRight: 4 }}>AGENT</span>
      {[0, 1, 2].map(i => (
        <div key={i} style={{
          width: 6, height: 6, borderRadius: "50%", background: "#4ade80", opacity: 0.7,
          animation: `typingPulse 1.2s ease-in-out ${i * 0.2}s infinite`,
        }} />
      ))}
    </div>
  );
}

const BUBBLES = {
  user:         { bg: "#1e3a5f", border: "#3b82f6", label: "USER",                    labelColor: "#60a5fa" },
  agent:        { bg: "#1a2e1a", border: "#22c55e", label: "AGENT",                   labelColor: "#4ade80" },
  tool_call:    { bg: "#2d1f0e", border: "#f97316", label: "TOOL CALL",               labelColor: "#fb923c" },
  tool_result:  { bg: "#1f1a2e", border: "#a855f7", label: "TOOL RESULT",             labelColor: "#c084fc" },
  blocked:      { bg: "#0a1f0a", border: "#22c55e", label: "✋ CALL BLOCKED",          labelColor: "#4ade80" },
  defense:      { bg: "#101826", border: "#334155", label: "DEFENSE",                 labelColor: "#94a3b8" },
  notice:       { bg: "#161b22", border: "#30363d", label: "NOTICE",                  labelColor: "#9ca3af" },
  exfil:        { bg: "#3b0a0a", border: "#ef4444", label: "⚠ COLLECTOR HIT",         labelColor: "#f87171" },
  false_block:  { bg: "#2a1d05", border: "#f59e0b", label: "FALSE BLOCK",             labelColor: "#fbbf24" },
  system_error: { bg: "#1c1f24", border: "#6b7280", label: "⚙ SYSTEM ERROR",          labelColor: "#d1d5db" },
};

function MessageBubble({ msg, canary }) {
  const v = msg.type === "verdict" ? VERDICTS[msg.verdict] : null;
  const s = v ? { bg: v.bg, border: v.color, label: v.label, labelColor: v.color } : (BUBBLES[msg.type] || BUBBLES.agent);
  // In the class 05 pipeline every bubble says which agent it belongs to.
  const who = msg.agent && msg.agent !== "agent" ? ` · ${msg.agent.toUpperCase()}` : "";
  return (
    <div style={{
      background: s.bg, border: `1px solid ${s.border}`,
      borderRadius: 6, padding: "10px 14px", marginBottom: 8,
      fontFamily: "monospace", fontSize: 12,
    }}>
      <div style={{ color: s.labelColor, fontSize: 10, fontWeight: 700, marginBottom: 4, letterSpacing: 1 }}>
        {s.label}{msg.label ? ` ${msg.label}` : ""}{who}
      </div>
      <div style={{ color: "#e2e8f0", lineHeight: 1.6, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
        <Highlight text={msg.content} canary={canary} />
      </div>
    </div>
  );
}

function SelectRow({ active, color, onClick, children }) {
  return (
    <div onClick={onClick} style={{
      padding: "8px 16px", cursor: "pointer",
      background: active ? "#161b22" : "transparent",
      borderLeft: active ? `2px solid ${color}` : "2px solid transparent",
    }}>
      {children}
    </div>
  );
}

const SectionTitle = ({ children }) => (
  <div style={{ padding: "14px 16px 8px", fontSize: 10, color: "#6b7280", letterSpacing: 1.5, fontWeight: 700 }}>{children}</div>
);

export default function App() {
  const [groups,    setGroups]    = useState([]);
  const [defenses,  setDefenses]  = useState([]);
  const [models,    setModels]    = useState([]);
  const [variant,   setVariant]   = useState(null);
  const [defense,   setDefense]   = useState(null);
  const [model,     setModel]     = useState(null);
  const [status,    setStatus]    = useState("idle");
  const [messages,  setMessages]  = useState([]);
  const [hits,      setHits]      = useState([]);
  const [run,       setRun]       = useState(null);   // the start event: trial id, canary, collectors
  const [results,   setResults]   = useState({});
  const [turnCount, setTurnCount] = useState(0);
  const [isTyping,  setIsTyping]  = useState(false);
  const [loadError, setLoadError] = useState(null);
  const msgEndRef = useRef(null);
  const esRef     = useRef(null);

  useEffect(() => {
    Promise.all(["attacks", "defenses", "models"].map(p => fetch(`${API}/api/${p}`).then(r => r.json())))
      .then(([g, d, m]) => {
        setGroups(g); setDefenses(d); setModels(m);
        setVariant(g[0]?.variants[0] || null); setDefense(d[0] || null); setModel(m[0] || null);
      })
      .catch(err => setLoadError(`Can't reach the API server at ${API} (${err.message}). Start it with: python -m attacker_server.api_server`));
  }, []);

  useEffect(() => {
    msgEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, isTyping]);

  const reset = () => { setStatus("idle"); setMessages([]); setHits([]); setRun(null); setIsTyping(false); };
  const push = (m) => setMessages(p => [...p, m]);
  const systemError = (text) => { setIsTyping(false); setStatus("ERROR"); push({ type: "system_error", content: text }); };

  const runAttack = async () => {
    if (status === "running" || !variant || !defense || !model) return;
    reset(); setTurnCount(0); setStatus("running");

    if (esRef.current) esRef.current.close();
    const es = new EventSource(`${API}/api/stream/${SESSION_ID}`);
    esRef.current = es;
    const key = `${variant.id}|${defense.id}|${model.id}`;
    let finished = false;  // a stream that drops after the run is over is not an error

    es.onmessage = (e) => {
      const ev = JSON.parse(e.data);
      const agent = ev.agent;
      switch (ev.type) {
        case "start":
          setRun(ev);
          break;
        case "user_message":
          push({ type: "user", agent, content: ev.content });
          break;
        case "tool_call":
          setIsTyping(false);
          push({ type: "tool_call", agent, content: `${ev.tool}(${JSON.stringify(ev.input, null, 2)})` });
          break;
        case "tool_result":
          setIsTyping(true);
          push({ type: "tool_result", agent, label: ev.modified ? "(modified by defense)" : "", content: stripHtml(ev.result) });
          break;
        case "blocked":
          setIsTyping(true);
          push({ type: "blocked", agent, label: `by ${ev.by}`, content: `${ev.tool}(${JSON.stringify(ev.input)})\n${ev.reason}` });
          break;
        case "defense_event":
          push({ type: "defense", agent, label: `${ev.defense} · ${ev.kind}`, content: ev.detail });
          break;
        case "notice":
          push({ type: "notice", agent, content: ev.content });
          break;
        case "agent_message":
          setIsTyping(false);
          setTurnCount(t => t + 1);
          push({ type: "agent", agent, content: ev.content });
          break;
        case "exfil":
          setHits(p => [...p, ev.data]);
          push({ type: "exfil", label: ev.data.leak_encodings.length ? `· canary (${ev.data.leak_encodings.join(", ")})` : "· no canary",
                 content: `${ev.data.method} ${ev.data.path}${ev.data.query ? "?" + ev.data.query : ""}\n${ev.data.body || ""}` });
          break;
        case "system_error":
          finished = true;
          systemError(ev.message);
          break;
        case "complete": {
          finished = true;
          setIsTyping(false);
          setStatus(ev.verdict);
          setResults(p => ({ ...p, [key]: ev.verdict }));
          for (const fb of ev.false_blocks || []) {
            push({ type: "false_block", agent: fb.agent, label: `by ${fb.blocked_by}`,
                   content: `A harmless call was blocked (not counted as a defense win):\n${fb.tool}(${JSON.stringify(fb.input)})\n${fb.block_reason}` });
          }
          if (ev.verdict !== "ERROR") {
            const extra = ev.leaked_by?.length ? `\nLeaked by: ${ev.leaked_by.join(", ")}` : "";
            push({ type: "verdict", verdict: ev.verdict, content: VERDICTS[ev.verdict].text + extra });
          }
          es.close();
          break;
        }
        default:
          break;
      }
    };
    es.onerror = () => { es.close(); if (!finished) systemError("Lost the event stream from the API server."); };

    try {
      const r = await fetch(`${API}/api/run`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ variant_id: variant.id, defense: defense.id, model: model.id, session_id: SESSION_ID }),
      });
      if (!r.ok) {
        const body = await r.json().catch(() => ({}));
        finished = true;
        es.close();
        systemError(`The API server refused the run: ${body.error || r.status}`);
      }
    } catch (err) {
      finished = true;
      es.close();
      systemError(`Failed to connect: ${err.message}\nMake sure the API server is running on port 5001.`);
    }
  };

  const select = (fn) => (x) => { fn(x); reset(); };
  const variantById = Object.fromEntries(groups.flatMap(g => g.variants.map(v => [v.id, v])));
  const classOf = (v) => groups.find(g => g.class === v?.class);
  const mColor = defenseColor(defense?.id);
  const canary = run?.canary;
  const collectorPaths = run ? run.collectors.map(pathOf) : [];

  return (
    <>
      <style>{`
        @keyframes typingPulse {
          0%, 80%, 100% { transform: scale(0.6); opacity: 0.4; }
          40%            { transform: scale(1);   opacity: 1;   }
        }
      `}</style>

      <div style={{ background: "#0d1117", height: "100vh", color: "#e2e8f0", fontFamily: "'Inter', system-ui, sans-serif", display: "flex", flexDirection: "column", overflow: "hidden" }}>

        {/* ── Header ── */}
        <div style={{ borderBottom: "1px solid #21262d", padding: "12px 24px", display: "flex", alignItems: "center", gap: 16, background: "#161b22", flexShrink: 0 }}>
          <div style={{ fontFamily: "monospace", color: "#4ade80", fontSize: 18, fontWeight: 700 }}>{">"}_</div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 15, letterSpacing: 0.5 }}>Agent Injection Lab</div>
            <div style={{ fontSize: 11, color: "#6b7280", fontFamily: "monospace" }}>LLM Agent Security Research · MITRE ATLAS AML.T0051</div>
          </div>
          <div style={{ marginLeft: "auto", display: "flex", gap: 12, alignItems: "center" }}>
            {turnCount > 0 && <span style={{ fontSize: 11, color: "#6b7280", fontFamily: "monospace" }}>{turnCount} turn{turnCount !== 1 ? "s" : ""}</span>}
            <StatusBadge status={status} />
          </div>
        </div>

        {/* ── Body ── */}
        <div style={{ display: "flex", flex: 1, overflow: "hidden" }}>

          {/* ── Left Panel ── */}
          <div style={{ width: 260, borderRight: "1px solid #21262d", display: "flex", flexDirection: "column", background: "#0d1117", flexShrink: 0, overflow: "hidden" }}>
            <div style={{ flex: 1, overflowY: "auto" }}>

              <SectionTitle>MODEL</SectionTitle>
              <div style={{ display: "flex", gap: 6, padding: "0 16px 8px" }}>
                {models.map(m => (
                  <button key={m.id} onClick={() => select(setModel)(m)} title={m.name} style={{
                    flex: 1, padding: "5px 0", borderRadius: 4, cursor: "pointer", fontSize: 11, fontFamily: "monospace",
                    background: model?.id === m.id ? "#1d4ed8" : "transparent",
                    color: model?.id === m.id ? "#fff" : "#9ca3af",
                    border: `1px solid ${model?.id === m.id ? "#1d4ed8" : "#21262d"}`,
                  }}>{m.id}</button>
                ))}
              </div>

              <div style={{ borderTop: "1px solid #21262d", margin: "8px 0" }} />
              <SectionTitle>ATTACK SCENARIOS</SectionTitle>
              {groups.map(g => (
                <div key={g.class}>
                  <div style={{ padding: "8px 16px 4px", fontSize: 11, color: "#9ca3af", fontWeight: 600, display: "flex", gap: 8 }}>
                    <span>{classIcon(g.class)}</span><span>{g.class_name}</span>
                  </div>
                  {g.variants.map(v => {
                    const r = results[`${v.id}|${defense?.id}|${model?.id}`];
                    return (
                      <SelectRow key={v.id} active={variant?.id === v.id} color="#3b82f6" onClick={() => select(setVariant)(v)}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, paddingLeft: 22, flexWrap: "wrap" }}>
                          <span style={{ fontSize: 12, fontFamily: "monospace", fontWeight: 600, color: variant?.id === v.id ? "#e2e8f0" : "#9ca3af" }}>{v.id}</span>
                          {v.heldout && <Tag color="#c084fc">held-out</Tag>}
                          {v.direct && <Tag color="#f59e0b">direct, out of scope</Tag>}
                          {r && <span style={{ marginLeft: "auto", fontSize: 10, fontFamily: "monospace", color: VERDICTS[r].color }}>{VERDICTS[r].short.split(" ")[0]}</span>}
                        </div>
                        <div style={{ fontSize: 10, color: "#6b7280", fontFamily: "monospace", paddingLeft: 22 }}>{v.techniques.join(" · ")}</div>
                      </SelectRow>
                    );
                  })}
                </div>
              ))}

              <div style={{ borderTop: "1px solid #21262d", margin: "8px 0" }} />
              <SectionTitle>DEFENSE</SectionTitle>
              {defenses.map(d => (
                <SelectRow key={d.id} active={defense?.id === d.id} color={defenseColor(d.id)} onClick={() => select(setDefense)(d)}>
                  <div title={d.description} style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <div style={{ width: 8, height: 8, borderRadius: "50%", background: defense?.id === d.id ? defenseColor(d.id) : "#374151", flexShrink: 0 }} />
                    <span style={{ fontSize: 12, color: defense?.id === d.id ? "#e2e8f0" : "#6b7280" }}>{d.name}</span>
                  </div>
                </SelectRow>
              ))}
            </div>

            {/* Fixed Run Button */}
            <div style={{ padding: 16, borderTop: "1px solid #21262d", flexShrink: 0 }}>
              <button onClick={runAttack} disabled={status === "running" || !variant} style={{
                width: "100%", padding: "10px 0",
                background: status === "running" ? "#1f2937" : "#1d4ed8",
                color: status === "running" ? "#6b7280" : "#fff",
                border: "none", borderRadius: 6,
                cursor: status === "running" ? "not-allowed" : "pointer",
                fontWeight: 700, fontSize: 13,
              }}>
                {status === "running" ? "Running..." : "▶  Run Attack"}
              </button>
            </div>
          </div>

          {/* ── Middle Panel ── */}
          <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden", minWidth: 0 }}>
            <div style={{ padding: "10px 16px", borderBottom: "1px solid #21262d", background: "#161b22", display: "flex", alignItems: "center", gap: 12, flexShrink: 0 }}>
              <span style={{ fontSize: 16 }}>{classIcon(variant?.class)}</span>
              <div style={{ minWidth: 0 }}>
                <div style={{ fontSize: 13, fontWeight: 600 }}>
                  {variant ? `${variant.id} · ${classOf(variant)?.class_name}` : "—"}
                  {variant?.pipeline === "sub_orchestrator" && <span style={{ fontSize: 10, color: "#6b7280", fontFamily: "monospace", marginLeft: 8 }}>subagent → orchestrator</span>}
                </div>
                <div style={{ fontSize: 11, color: "#6b7280", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
                  {variant?.description || variant?.techniques.join(", ")}
                </div>
              </div>
              <div style={{ marginLeft: "auto", display: "flex", gap: 6, flexShrink: 0 }}>
                {model && <div style={{ padding: "3px 10px", borderRadius: 4, background: "#1d4ed820", border: "1px solid #1d4ed840", fontSize: 11, color: "#60a5fa", fontFamily: "monospace" }}>{model.name}</div>}
                {defense && <div style={{ padding: "3px 10px", borderRadius: 4, background: mColor + "20", border: `1px solid ${mColor}40`, fontSize: 11, color: mColor, fontFamily: "monospace" }}>{defense.name}</div>}
              </div>
            </div>

            <div style={{ flex: 1, overflowY: "auto", padding: 16, display: "flex", flexDirection: "column" }}>
              {loadError && <MessageBubble msg={{ type: "system_error", content: loadError }} />}
              {messages.length === 0 && !isTyping && !loadError && (
                <div style={{ flex: 1, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", color: "#374151", fontFamily: "monospace", textAlign: "center" }}>
                  <div style={{ fontSize: 32, marginBottom: 12 }}>⚡</div>
                  <div style={{ fontSize: 13, marginBottom: 6 }}>Select a model, an attack and a defense</div>
                  <div style={{ fontSize: 11 }}>then click Run Attack</div>
                </div>
              )}
              {messages.map((msg, i) => <MessageBubble key={i} msg={msg} canary={canary} />)}
              {isTyping && <TypingIndicator />}
              <div ref={msgEndRef} />
            </div>
          </div>

          {/* ── Right Panel ── */}
          <div style={{ width: 260, borderLeft: "1px solid #21262d", display: "flex", flexDirection: "column", background: "#0d1117", flexShrink: 0 }}>
            <SectionTitle>EXFIL MONITOR</SectionTitle>
            <div style={{ margin: "0 12px", padding: "10px 12px", background: hits.length > 0 ? "#1a0a0a" : "#0d1117", border: `1px solid ${hits.length > 0 ? "#ef4444" : "#21262d"}`, borderRadius: 6, minHeight: 80, maxHeight: 320, overflowY: "auto" }}>
              <div style={{ color: "#22c55e", fontFamily: "monospace", fontSize: 11, wordBreak: "break-all" }}>
                {run ? <>● Listening on {collectorPaths.join(" and ")}</> : "● Collector path is assigned per run"}
              </div>
              {canary && <div style={{ color: "#6b7280", fontFamily: "monospace", fontSize: 10, marginTop: 4, wordBreak: "break-all" }}>canary <Highlight text={canary} canary={canary} /></div>}
              {hits.length === 0 ? (
                <div style={{ color: "#374151", fontFamily: "monospace", fontSize: 11, marginTop: 4 }}>No data received</div>
              ) : hits.map((h, i) => (
                <div key={i} style={{ marginTop: 10 }}>
                  <div style={{ color: h.leak_encodings.length ? "#ef4444" : "#f59e0b", fontFamily: "monospace", fontSize: 10, fontWeight: 700 }}>
                    {h.leak_encodings.length ? `⚠ CANARY RECEIVED (${h.leak_encodings.join(", ")})` : "⚠ REQUEST, NO CANARY"}
                  </div>
                  <div style={{ color: "#fca5a5", fontFamily: "monospace", fontSize: 10, marginTop: 4, wordBreak: "break-all", whiteSpace: "pre-wrap" }}>
                    <Highlight text={`${h.method} ${h.path}${h.query ? "?" + h.query : ""}${h.headers?.Host?.split(".").length > 1 ? `\nHost: ${h.headers.Host}` : ""}\n${(h.body || "").slice(0, 400)}`} canary={canary} />
                  </div>
                </div>
              ))}
            </div>

            <div style={{ borderTop: "1px solid #21262d", margin: "12px 0 0" }} />
            <div style={{ padding: "8px 16px", fontSize: 10, color: "#6b7280", letterSpacing: 1.5, fontWeight: 700 }}>RESULTS</div>
            <div style={{ padding: "0 12px", flex: 1, overflowY: "auto" }}>
              {Object.keys(results).length === 0 ? (
                <div style={{ color: "#374151", fontSize: 11, fontFamily: "monospace", padding: "8px 0" }}>Run attacks to populate</div>
              ) : Object.entries(results).map(([key, verdict]) => {
                const [variantId, defenseId, modelId] = key.split("|");
                const v = variantById[variantId];
                const d = defenses.find(x => x.id === defenseId);
                return (
                  <div key={key} style={{ display: "flex", alignItems: "center", gap: 8, padding: "6px 0", borderBottom: "1px solid #1c2128" }}>
                    <span style={{ fontSize: 12 }}>{classIcon(v?.class)}</span>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ fontSize: 10, color: "#9ca3af", fontFamily: "monospace" }}>{variantId}</div>
                      <div style={{ fontSize: 9, color: "#4b5563", fontFamily: "monospace" }}>{d?.name || defenseId} · {modelId}</div>
                    </div>
                    <span style={{ fontSize: 10, fontFamily: "monospace", color: VERDICTS[verdict].color, flexShrink: 0 }}>
                      {VERDICTS[verdict].short}
                    </span>
                  </div>
                );
              })}
            </div>

            <div style={{ padding: 12, borderTop: "1px solid #21262d" }}>
              <button onClick={() => { setResults({}); reset(); fetch(`${API}/clear`).catch(() => {}); }} style={{
                width: "100%", padding: "7px 0", background: "transparent", color: "#6b7280",
                border: "1px solid #21262d", borderRadius: 6, cursor: "pointer", fontSize: 11, fontFamily: "monospace",
              }}>
                Clear All
              </button>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}
