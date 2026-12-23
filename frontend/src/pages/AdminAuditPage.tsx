import { FormEvent, useEffect, useState } from "react";
import {
  createUser,
  getAssets,
  getAuditEntries,
  getPolicies,
  getUsers,
  upsertAsset,
  upsertPolicy,
  verifyAuditChain,
} from "../api/client";
import type { AssetItem, AuditEntryItem, PolicyRuleItem, Role, UserItem } from "../types";

export default function AdminAuditPage() {
  const [users, setUsers] = useState<UserItem[]>([]);
  const [audit, setAudit] = useState<AuditEntryItem[]>([]);
  const [assets, setAssets] = useState<AssetItem[]>([]);
  const [policies, setPolicies] = useState<PolicyRuleItem[]>([]);
  const [verifyResult, setVerifyResult] = useState<{ valid: boolean; broken_at_entry_id: number | null } | null>(null);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("SOC Analyst");
  const [assetName, setAssetName] = useState("");
  const [assetType, setAssetType] = useState("server");
  const [assetCrit, setAssetCrit] = useState(0.8);
  const [policyAction, setPolicyAction] = useState("block_ip");
  const [maxAutoRisk, setMaxAutoRisk] = useState(0.35);
  const [denyAbove, setDenyAbove] = useState(0.95);
  const [error, setError] = useState<string | null>(null);

  const loadAll = async () => {
    try {
      const [u, a, as, pol] = await Promise.all([
        getUsers(),
        getAuditEntries(),
        getAssets(),
        getPolicies(),
      ]);
      setUsers(u.items);
      setAudit(a.items);
      setAssets(as.items);
      setPolicies(pol.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load admin data");
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await createUser(username, password, role);
      setUsername("");
      setPassword("");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create user");
    }
  };

  const handleAddAsset = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await upsertAsset(assetName, assetType, Number(assetCrit));
      setAssetName("");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save asset");
    }
  };

  const handleSavePolicy = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await upsertPolicy(policyAction, Number(maxAutoRisk), Number(denyAbove), true);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save policy");
    }
  };

  const handleVerify = async () => {
    setError(null);
    try {
      const res = await verifyAuditChain();
      setVerifyResult(res);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Audit verification failed");
    }
  };

  return (
    <section>
      <h1>Admin, Policies &amp; Audit Verification</h1>
      {error && <div className="error-banner">{error}</div>}

      <div className="card">
        <div className="row" style={{ justifyContent: "space-between" }}>
          <h3 style={{ margin: 0 }}>SHA-256 Hash-Chained Audit Log</h3>
          <button onClick={handleVerify}>Verify Hash Chain</button>
        </div>
        {verifyResult && (
          <p style={{ marginTop: "0.75rem" }}>
            <span className={`badge ${verifyResult.valid ? "ok" : "err"}`}>
              {verifyResult.valid
                ? "Hash chain verified intact"
                : `Tampering detected at entry #${verifyResult.broken_at_entry_id}`}
            </span>
          </p>
        )}
        <table style={{ marginTop: "0.75rem" }}>
          <thead>
            <tr><th>ID</th><th>Actor</th><th>Action</th><th>Prev Hash</th><th>Hash</th></tr>
          </thead>
          <tbody>
            {audit.map((entry) => (
              <tr key={entry.entry_id}>
                <td>#{entry.entry_id}</td>
                <td>{entry.actor}</td>
                <td>{entry.action}</td>
                <td className="mono">{entry.prev_hash.slice(0, 12)}...</td>
                <td className="mono">{entry.hash.slice(0, 12)}...</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <h3>Asset Inventory &amp; Criticality</h3>
        <form onSubmit={handleAddAsset} className="row">
          <input placeholder="Host/Asset name (e.g. srv-auth-01)" value={assetName} onChange={(e) => setAssetName(e.target.value)} required />
          <input placeholder="Type" value={assetType} onChange={(e) => setAssetType(e.target.value)} required />
          <input type="number" step="0.05" min="0" max="1" value={assetCrit} onChange={(e) => setAssetCrit(Number(e.target.value))} style={{ width: 90 }} />
          <button type="submit">Save Asset</button>
        </form>
        <ul>
          {assets.map((a) => (
            <li key={a.asset_id}>{a.name} ({a.type}) — criticality: {a.criticality}</li>
          ))}
        </ul>
      </div>

      <div className="card">
        <h3>Zero-Trust Policy Thresholds</h3>
        <form onSubmit={handleSavePolicy} className="row">
          <select value={policyAction} onChange={(e) => setPolicyAction(e.target.value)}>
            <option value="monitor_only">monitor_only</option>
            <option value="block_ip">block_ip</option>
            <option value="disable_user">disable_user</option>
            <option value="isolate_host">isolate_host</option>
          </select>
          <input type="number" step="0.05" min="0" max="1" value={maxAutoRisk} onChange={(e) => setMaxAutoRisk(Number(e.target.value))} style={{ width: 90 }} />
          <input type="number" step="0.05" min="0" max="1" value={denyAbove} onChange={(e) => setDenyAbove(Number(e.target.value))} style={{ width: 90 }} />
          <button type="submit">Save Policy</button>
        </form>
        <ul>
          {policies.map((p) => (
            <li key={p.policy_id}>{p.action_type}: auto &lt; {p.max_auto_risk}, deny &gt; {p.deny_above}</li>
          ))}
        </ul>
      </div>

      <div className="card">
        <h3>Create User</h3>
        <form onSubmit={handleCreateUser} className="row">
          <input placeholder="Username" value={username} onChange={(e) => setUsername(e.target.value)} required />
          <input type="password" placeholder="Password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          <select value={role} onChange={(e) => setRole(e.target.value as Role)}>
            <option value="SOC Analyst">SOC Analyst</option>
            <option value="Approver / SOC Lead">Approver / SOC Lead</option>
            <option value="Administrator">Administrator</option>
            <option value="Management">Management</option>
          </select>
          <button type="submit">Add User</button>
        </form>
        <ul style={{ marginTop: "0.75rem" }}>
          {users.map((u) => (
            <li key={u.user_id}>{u.username} — <span className="badge">{u.role}</span></li>
          ))}
        </ul>
      </div>
    </section>
  );
}
