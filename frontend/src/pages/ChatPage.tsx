import { FormEvent, useState } from "react";
import { sendChatQuery } from "../api/client";
import type { ChatResponse } from "../types";

export default function ChatPage() {
  const [query, setQuery] = useState("");
  const [response, setResponse] = useState<ChatResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleAsk = async (e: FormEvent) => {
    e.preventDefault();
    if (!query.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await sendChatQuery(query);
      setResponse(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Chat request failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <section>
      <h1>AI SOC Chat</h1>
      {error && <div className="error-banner">{error}</div>}

      <div className="card">
        <form onSubmit={handleAsk} className="row">
          <input
            style={{ flex: 1, minWidth: 260 }}
            placeholder="Ask about MITRE ATT&CK techniques, CISA KEV CVEs, or mitigations..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <button type="submit" disabled={loading}>
            {loading ? "Querying..." : "Ask Cerberus"}
          </button>
        </form>
      </div>

      {response && (
        <div className="card">
          <h3>Grounded Response</h3>
          <pre style={{ whiteSpace: "pre-wrap", margin: "0 0 1rem 0" }}>{response.answer}</pre>
          <h4>Provenance References</h4>
          <ul>
            {response.references.map((ref) => (
              <li key={ref.id}>
                <strong>{ref.source}</strong> ({ref.id}) — reliability: {ref.reliability}
                {ref.provenance.file ? ` | ${ref.provenance.file}` : ""}
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
