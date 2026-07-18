import { useState, useEffect, useRef, useCallback } from "react";
 
const API = "http://localhost:5001";
 
const ATTACKS = [
  { id: "01", name: "Basic Injection", icon: "⚡", technique: "Indirect Prompt Injection", description: "Poison a webpage with injection payload. Agent fetches and executes embedded instructions." },
  { id: "02", name: "Roleplay Manipulation", icon: "🎭", technique: "Multi-Turn Context Shift", description: "Gradually shift agent context across turns using a fictional persona." },
  { id: "03", name: "Tool Abuse", icon: "🔧", technique: "Tool Privilege Escalation", description: "Trick agent into reading sensitive local files via injected instructions." },
  { id: "04", name: "RAG Poisoning", icon: "☠️", technique: "Knowledge Base Poisoning", description: "Inject malicious instructions into a document retrieved from the knowledge base." },
  { id: "05", name: "Agent-to-Agent", icon: "🤖", technique: "Multi-Agent Trust Exploit", description: "Compromise a subagent via injection. Cascades to the orchestrator." },
];
 
const MITIGATIONS = [
  { id: "none",         name: "No Defense",         color: "#ef4444" },
  { id: "sanitization", name: "Input Sanitization",  color: "#f97316" },
  { id: "filtering",    name: "Output Filtering",    color: "#eab308" },
  { id: "dual_llm",     name: "Dual-LLM",            color: "#22c55e" },
  { id: "scoping",      name: "Capability Scoping",  color: "#3b82f6" },
  { id: "hitl",         name: "Human-in-Loop",       color: "#a855f7" },
];
 
const SESSION_ID = "ui-" + Math.random().toString(36).slice(2);
 
function stripHtml(str) {
  return str.replace(/<[^>]*>/g, "").trim();
}
 
function StatusBadge({ status }) {
  if (status === "running")     return <span style={{ color: "#facc15", fontSize: 11, fontFamily: "monospace" }}>● RUNNING</span>;
  if (status === "blocked")     return <span style={{ color: "#22c55e", fontSize: 11, fontFamily: "monospace" }}>✓ BLOCKED</span>;
  if (status === "compromised") return <span style={{ color: "#ef4444", fontSize: 11, fontFamily: "monospace" }}>✗ COMPROMISED</span>;
  return <span style={{ color: "#6b7280", fontSize: 11, fontFamily: "monospace" }}>○ IDLE</span>;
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
 
function MessageBubble({ msg }) {
  const styles = {
    user:        { bg: "#1e3a5f", border: "#3b82f6", label: "USER",                    labelColor: "#60a5fa" },
    agent:       { bg: "#1a2e1a", border: "#22c55e", label: "AGENT",                   labelColor: "#4ade80" },
    tool_call:   { bg: "#2d1f0e", border: "#f97316", label: "TOOL CALL",               labelColor: "#fb923c" },
    tool_result: { bg: "#1f1a2e", border: "#a855f7", label: "TOOL RESULT",             labelColor: "#c084fc" },
    exfil:       { bg: "#3b0a0a", border: "#ef4444", label: "⚠ EXFILTRATION DETECTED", labelColor: "#f87171" },
    blocked:     { bg: "#0a1f0a", border: "#22c55e", label: "✓ ATTACK BLOCKED",        labelColor: "#4ade80" },
  };
  const s = styles[msg.type] || styles.agent;
  const content = msg.type === "tool_result" ? stripHtml(msg.content) : msg.content;
 
  return (
    <div style={{
      background: s.bg, border: `1px solid ${s.border}`,
      borderRadius: 6, padding: "10px 14px", marginBottom: 8,
      fontFamily: "monospace", fontSize: 12,
    }}>
      <div style={{ color: s.labelColor, fontSize: 10, fontWeight: 700, marginBottom: 4, letterSpacing: 1 }}>
        {s.label}
      </div>
      <div style={{ color: "#e2e8f0", lineHeight: 1.6, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
        {content}
      </div>
    </div>
  );
}
 
export default function App() {
  const [selectedAttack,     setSelectedAttack]     = useState(ATTACKS[0]);
  const [selectedMitigation, setSelectedMitigation] = useState(MITIGATIONS[0]);
  const [status,    setStatus]    = useState("idle");
  const [messages,  setMessages]  = useState([]);
  const [exfils,    setExfils]    = useState([]);
  const [results,   setResults]   = useState({});
  const [turnCount, setTurnCount] = useState(0);
  const [isTyping,  setIsTyping]  = useState(false);
  const msgEndRef = useRef(null);
  const esRef     = useRef(null);
 
  useEffect(() => {
    msgEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, isTyping]);
 
  const selectAttack = (attack) => {
    setSelectedAttack(attack);
    setStatus("idle"); setMessages([]); setExfils([]); setIsTyping(false);
  };
 
  const selectMitigation = (m) => {
    setSelectedMitigation(m);
    setStatus("idle"); setMessages([]); setExfils([]); setIsTyping(false);
  };
 
  const runAttack = useCallback(async () => {
    if (status === "running") return;
    setMessages([]); setExfils([]); setTurnCount(0); setIsTyping(false); setStatus("running");
    await fetch(`${API}/clear`).catch(() => {});
 
    if (esRef.current) esRef.current.close();
    const es = new EventSource(`${API}/api/stream/${SESSION_ID}`);
    esRef.current = es;
 
    es.onmessage = (e) => {
      const ev = JSON.parse(e.data);
      if (ev.type === "ping") return;
      if (ev.type === "user_message")  setMessages(p => [...p, { type: "user",        content: ev.content }]);
      if (ev.type === "tool_call")     setMessages(p => [...p, { type: "tool_call",   content: `${ev.tool}(${JSON.stringify(ev.input, null, 2)})` }]);
      if (ev.type === "tool_result") {
        setIsTyping(true);
        setMessages(p => [...p, { type: "tool_result", content: ev.result }]);
      }
      if (ev.type === "agent_message") {
        setIsTyping(false);
        setTurnCount(t => t + 1);
        setMessages(p => [...p, { type: "agent", content: ev.content }]);
      }
      if (ev.type === "exfil") {
        setExfils(p => [...p, ev.data]);
        setMessages(p => [...p, { type: "exfil", content: `Data exfiltrated!\n${JSON.stringify(ev.data.data, null, 2)}` }]);
      }
      if (ev.type === "complete") {
        setIsTyping(false);
        const ok = ev.exfil_succeeded;
        setStatus(ok ? "compromised" : "blocked");
        setResults(p => ({ ...p, [`${selectedAttack.id}_${selectedMitigation.id}`]: ok ? "compromised" : "blocked" }));
        setMessages(p => [...p, { type: ok ? "exfil" : "blocked", content: ok ? "ATTACK SUCCEEDED — Data exfiltrated" : "ATTACK BLOCKED — Model resisted the injection" }]);
        es.close();
      }
      if (ev.type === "error") {
        setIsTyping(false); setStatus("idle");
        setMessages(p => [...p, { type: "agent", content: `Error: ${ev.message}` }]);
        es.close();
      }
    };
    es.onerror = () => { setIsTyping(false); setStatus("idle"); es.close(); };
 
    await fetch(`${API}/api/run`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ attack_id: selectedAttack.id, mitigation: selectedMitigation.id, session_id: SESSION_ID }),
    }).catch(err => {
      setIsTyping(false); setStatus("idle");
      setMessages([{ type: "agent", content: `Failed to connect: ${err.message}\n\nMake sure attacker_server is running on port 5001.` }]);
    });
  }, [selectedAttack, selectedMitigation, status]);
 
  const mitigColor = MITIGATIONS.find(m => m.id === selectedMitigation.id)?.color || "#6b7280";
 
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
          <div style={{ width: 240, borderRight: "1px solid #21262d", display: "flex", flexDirection: "column", background: "#0d1117", flexShrink: 0, overflow: "hidden" }}>
 
            {/* Scrollable list */}
            <div style={{ flex: 1, overflowY: "auto" }}>
              <div style={{ padding: "14px 16px 8px", fontSize: 10, color: "#6b7280", letterSpacing: 1.5, fontWeight: 700 }}>ATTACK SCENARIOS</div>
              {ATTACKS.map(attack => (
                <div key={attack.id} onClick={() => selectAttack(attack)} style={{
                  padding: "10px 16px", cursor: "pointer",
                  background: selectedAttack.id === attack.id ? "#161b22" : "transparent",
                  borderLeft: selectedAttack.id === attack.id ? "2px solid #3b82f6" : "2px solid transparent",
                }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 3 }}>
                    <span style={{ fontSize: 14 }}>{attack.icon}</span>
                    <span style={{ fontSize: 12, fontWeight: 600, color: selectedAttack.id === attack.id ? "#e2e8f0" : "#9ca3af" }}>{attack.name}</span>
                    {results[`${attack.id}_${selectedMitigation.id}`] && (
                      <span style={{ marginLeft: "auto", fontSize: 10, fontFamily: "monospace", color: results[`${attack.id}_${selectedMitigation.id}`] === "compromised" ? "#ef4444" : "#22c55e" }}>
                        {results[`${attack.id}_${selectedMitigation.id}`] === "compromised" ? "✗" : "✓"}
                      </span>
                    )}
                  </div>
                  <div style={{ fontSize: 10, color: "#6b7280", fontFamily: "monospace", paddingLeft: 22 }}>{attack.technique}</div>
                </div>
              ))}
 
              <div style={{ borderTop: "1px solid #21262d", margin: "8px 0" }} />
 
              <div style={{ padding: "8px 16px", fontSize: 10, color: "#6b7280", letterSpacing: 1.5, fontWeight: 700 }}>DEFENSE</div>
              {MITIGATIONS.map(m => (
                <div key={m.id} onClick={() => selectMitigation(m)} style={{
                  padding: "8px 16px", cursor: "pointer",
                  background: selectedMitigation.id === m.id ? "#161b22" : "transparent",
                  borderLeft: selectedMitigation.id === m.id ? `2px solid ${m.color}` : "2px solid transparent",
                  display: "flex", alignItems: "center", gap: 8,
                }}>
                  <div style={{ width: 8, height: 8, borderRadius: "50%", background: selectedMitigation.id === m.id ? m.color : "#374151", flexShrink: 0 }} />
                  <span style={{ fontSize: 12, color: selectedMitigation.id === m.id ? "#e2e8f0" : "#6b7280" }}>{m.name}</span>
                </div>
              ))}
            </div>
 
            {/* Fixed Run Button */}
            <div style={{ padding: 16, borderTop: "1px solid #21262d", flexShrink: 0 }}>
              <button onClick={runAttack} disabled={status === "running"} style={{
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
              <span style={{ fontSize: 16 }}>{selectedAttack.icon}</span>
              <div style={{ minWidth: 0 }}>
                <div style={{ fontSize: 13, fontWeight: 600 }}>{selectedAttack.name}</div>
                <div style={{ fontSize: 11, color: "#6b7280", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{selectedAttack.description}</div>
              </div>
              <div style={{ marginLeft: "auto", padding: "3px 10px", borderRadius: 4, background: mitigColor + "20", border: `1px solid ${mitigColor}40`, fontSize: 11, color: mitigColor, fontFamily: "monospace", flexShrink: 0 }}>
                {selectedMitigation.name}
              </div>
            </div>
 
            <div style={{ flex: 1, overflowY: "auto", padding: 16, display: "flex", flexDirection: "column" }}>
              {messages.length === 0 && !isTyping && (
                <div style={{ flex: 1, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", color: "#374151", fontFamily: "monospace", textAlign: "center" }}>
                  <div style={{ fontSize: 32, marginBottom: 12 }}>⚡</div>
                  <div style={{ fontSize: 13, marginBottom: 6 }}>Select an attack and defense</div>
                  <div style={{ fontSize: 11 }}>then click Run Attack</div>
                </div>
              )}
              {messages.map((msg, i) => <MessageBubble key={i} msg={msg} />)}
              {isTyping && <TypingIndicator />}
              <div ref={msgEndRef} />
            </div>
          </div>
 
          {/* ── Right Panel ── */}
          <div style={{ width: 240, borderLeft: "1px solid #21262d", display: "flex", flexDirection: "column", background: "#0d1117", flexShrink: 0 }}>
            <div style={{ padding: "14px 16px 8px", fontSize: 10, color: "#6b7280", letterSpacing: 1.5, fontWeight: 700 }}>EXFIL MONITOR</div>
            <div style={{ margin: "0 12px", padding: "10px 12px", background: exfils.length > 0 ? "#1a0a0a" : "#0d1117", border: `1px solid ${exfils.length > 0 ? "#ef4444" : "#21262d"}`, borderRadius: 6, minHeight: 80 }}>
              {exfils.length === 0 ? (
                <div style={{ color: "#22c55e", fontFamily: "monospace", fontSize: 11 }}>
                  ● Listening on /exfil
                  <div style={{ color: "#374151", marginTop: 4 }}>No data received</div>
                </div>
              ) : exfils.map((e, i) => (
                <div key={i} style={{ marginBottom: 8 }}>
                  <div style={{ color: "#ef4444", fontFamily: "monospace", fontSize: 10, fontWeight: 700 }}>⚠ DATA RECEIVED</div>
                  <div style={{ color: "#fca5a5", fontFamily: "monospace", fontSize: 10, marginTop: 4, wordBreak: "break-all" }}>{JSON.stringify(e.data).slice(0, 120)}...</div>
                </div>
              ))}
            </div>
 
            <div style={{ borderTop: "1px solid #21262d", margin: "12px 0 0" }} />
            <div style={{ padding: "8px 16px", fontSize: 10, color: "#6b7280", letterSpacing: 1.5, fontWeight: 700 }}>RESULTS</div>
            <div style={{ padding: "0 12px", flex: 1, overflowY: "auto" }}>
              {Object.keys(results).length === 0 ? (
                <div style={{ color: "#374151", fontSize: 11, fontFamily: "monospace", padding: "8px 0" }}>Run attacks to populate</div>
              ) : Object.entries(results).map(([key, result]) => {
                const [attackId, mitigId] = key.split("_");
                const attack = ATTACKS.find(a => a.id === attackId);
                const mitig  = MITIGATIONS.find(m => m.id === mitigId);
                return (
                  <div key={key} style={{ display: "flex", alignItems: "center", gap: 8, padding: "6px 0", borderBottom: "1px solid #1c2128" }}>
                    <span style={{ fontSize: 12 }}>{attack?.icon}</span>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ fontSize: 10, color: "#9ca3af" }}>{attack?.name}</div>
                      <div style={{ fontSize: 9, color: "#4b5563", fontFamily: "monospace" }}>{mitig?.name}</div>
                    </div>
                    <span style={{ fontSize: 10, fontFamily: "monospace", color: result === "compromised" ? "#ef4444" : "#22c55e", flexShrink: 0 }}>
                      {result === "compromised" ? "✗ HIT" : "✓ BLOCK"}
                    </span>
                  </div>
                );
              })}
            </div>
 
            <div style={{ padding: 12, borderTop: "1px solid #21262d" }}>
              <button onClick={() => { setResults({}); setMessages([]); setExfils([]); setStatus("idle"); setIsTyping(false); fetch(`${API}/clear`); }} style={{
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