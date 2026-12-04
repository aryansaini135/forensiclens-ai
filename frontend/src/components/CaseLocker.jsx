import { useEffect, useState } from "react";
import {
  CheckCircle2,
  Database,
  FileCheck2,
  FolderPlus,
  Hash,
  Search,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { computeFileSha256 } from "../utils/crypto";

const EVIDENCE_TYPES = [
  "Image",
  "System Log",
  "Statement",
  "Document",
  "Email",
  "Digital Artifact",
];

export default function CaseLocker({
  cases,
  loading,
  searchQuery,
  onSearchChange,
  onCreateCase,
  onDeleteCase,
  onVerifyFile,
  onVerifyText,
  prefillData,
  onClearPrefill,
}) {
  const [evidenceId, setEvidenceId] = useState("");
  const [caseNumber, setCaseNumber] = useState("CASE-2026-105");
  const [evidenceType, setEvidenceType] = useState("Image");
  const [sha256Hash, setSha256Hash] = useState("");
  const [notes, setNotes] = useState("");
  const [riskScore, setRiskScore] = useState(null);
  const [authenticityScore, setAuthenticityScore] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState("");

  // Inline verification state
  const [verifyingId, setVerifyingId] = useState(null);
  const [verifyMode, setVerifyMode] = useState("file");
  const [verifyTextInput, setVerifyTextInput] = useState("");
  const [verifyResult, setVerifyResult] = useState(null);
  const [verifyBusy, setVerifyBusy] = useState(false);

  useEffect(() => {
    if (!prefillData) return;
    setEvidenceId(prefillData.suggestedEvidenceId || "");
    setEvidenceType(prefillData.evidenceType || "Image");
    setSha256Hash(prefillData.sha256Hash || "");
    setNotes(prefillData.notes || "");
    setRiskScore(prefillData.riskScore ?? null);
    setAuthenticityScore(prefillData.authenticityScore ?? null);
    setFormError("");
  }, [prefillData]);

  async function handleComputeLocalHash(e) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const digest = await computeFileSha256(file);
      setSha256Hash(digest);
      if (!notes) {
        setNotes(`File: ${file.name} (${file.size} bytes)`);
      }
      setFormError("");
    } catch {
      setFormError("Unable to compute SHA-256 in this browser.");
    }
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setFormError("");
    const cleanHash = sha256Hash.trim().toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(cleanHash)) {
      setFormError("SHA-256 hash must be exactly 64 hexadecimal characters.");
      return;
    }

    setSubmitting(true);
    try {
      await onCreateCase({
        evidence_id: evidenceId.trim(),
        case_number: caseNumber.trim(),
        evidence_type: evidenceType,
        notes: notes.trim(),
        sha256_hash: cleanHash,
        risk_score: riskScore,
        authenticity_score: authenticityScore,
      });
      setEvidenceId("");
      setSha256Hash("");
      setNotes("");
      setRiskScore(null);
      setAuthenticityScore(null);
      if (onClearPrefill) onClearPrefill();
    } catch (err) {
      setFormError(err.message || "Failed to save case item.");
    } finally {
      setSubmitting(false);
    }
  }

  async function runVerifyFile(caseId, file) {
    if (!file) return;
    setVerifyBusy(true);
    setVerifyResult(null);
    try {
      const res = await onVerifyFile(caseId, file);
      setVerifyResult(res);
    } catch (err) {
      setVerifyResult({ matched: false, message: err.message });
    } finally {
      setVerifyBusy(false);
    }
  }

  async function runVerifyText(caseId) {
    if (!verifyTextInput.trim()) return;
    setVerifyBusy(true);
    setVerifyResult(null);
    try {
      const res = await onVerifyText(caseId, verifyTextInput);
      setVerifyResult(res);
    } catch (err) {
      setVerifyResult({ matched: false, message: err.message });
    } finally {
      setVerifyBusy(false);
    }
  }

  return (
    <section className="card stack">
      <div className="card-header">
        <div>
          <div className="row-wrap">
            <Database size={20} className="accent-icon" />
            <h2>Forensic Case Evidence Locker</h2>
          </div>
          <p className="muted">
            Register chain-of-custody records and verify stored SHA-256 digests against new copies.
          </p>
        </div>
      </div>

      {/* Create Case Item Form */}
      <form className="subpanel stack-sm" onSubmit={handleSubmit}>
        <div className="row-between">
          <h3>
            <FolderPlus size={16} /> Register New Case Item
          </h3>
          {prefillData && (
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => {
                setRiskScore(null);
                setAuthenticityScore(null);
                onClearPrefill?.();
              }}
            >
              Clear Analysis Link
            </button>
          )}
        </div>

        <div className="grid-3">
          <div className="field">
            <label htmlFor="ev-id">Evidence ID</label>
            <input
              id="ev-id"
              type="text"
              placeholder="EV-2026-003"
              value={evidenceId}
              onChange={(e) => setEvidenceId(e.target.value)}
              required
            />
          </div>

          <div className="field">
            <label htmlFor="case-num">Case Number</label>
            <input
              id="case-num"
              type="text"
              placeholder="CASE-2026-105"
              value={caseNumber}
              onChange={(e) => setCaseNumber(e.target.value)}
              required
            />
          </div>

          <div className="field">
            <label htmlFor="ev-type">Evidence Type</label>
            <select
              id="ev-type"
              value={evidenceType}
              onChange={(e) => setEvidenceType(e.target.value)}
            >
              {EVIDENCE_TYPES.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="field">
          <div className="row-between">
            <label htmlFor="ev-hash">SHA-256 Hash (64 hex chars)</label>
            <label className="btn btn-ghost btn-sm file-hash-btn">
              <Hash size={13} />
              Compute from File
              <input type="file" onChange={handleComputeLocalHash} hidden />
            </label>
          </div>
          <input
            id="ev-hash"
            type="text"
            className="mono-input"
            placeholder="Paste 64-char SHA-256 or compute from a local file..."
            value={sha256Hash}
            onChange={(e) => setSha256Hash(e.target.value)}
            required
          />
        </div>

        <div className="field">
          <label htmlFor="ev-notes">Chain-of-Custody / Investigator Notes</label>
          <textarea
            id="ev-notes"
            rows={2}
            placeholder="Describe acquisition source, device, analyst, or preliminary observations..."
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
          />
        </div>

        {formError && <p className="error-text">{formError}</p>}

        <div className="row-between">
          <span className="muted small-text">
            {riskScore !== null
              ? `Linked Scan: Risk ${riskScore}/100 • Authenticity ${authenticityScore}/100`
              : "Tip: Click 'Save to Case Locker' on any report to auto-fill."}
          </span>
          <button type="submit" className="btn btn-primary" disabled={submitting}>
            {submitting ? "Saving..." : "Add Case Evidence"}
          </button>
        </div>
      </form>

      {/* Search & List */}
      <div className="search-row">
        <Search size={16} className="muted" />
        <input
          type="text"
          placeholder="Search by evidence ID, case number, type, notes, or SHA-256..."
          value={searchQuery}
          onChange={(e) => onSearchChange(e.target.value)}
        />
      </div>

      {loading ? (
        <p className="muted">Loading case items...</p>
      ) : cases.length === 0 ? (
        <p className="muted">No forensic case items match your filter.</p>
      ) : (
        <div className="cases-list">
          {cases.map((item) => {
            const isVerifying = verifyingId === item.id;
            return (
              <article key={item.id} className="case-card">
                <div className="case-top">
                  <div className="row-wrap">
                    <strong className="ev-code">{item.evidence_id}</strong>
                    <span className="tag">{item.case_number}</span>
                    <span className="tag tag-accent">{item.evidence_type}</span>
                    {item.risk_score !== null && item.risk_score !== undefined && (
                      <span
                        className={`badge ${
                          item.risk_score >= 50 ? "badge-high" : "badge-low"
                        }`}
                      >
                        Risk {item.risk_score}/100
                      </span>
                    )}
                  </div>

                  <div className="row-wrap">
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => {
                        setVerifyingId(isVerifying ? null : item.id);
                        setVerifyResult(null);
                      }}
                    >
                      <FileCheck2 size={14} />
                      Verify Integrity
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm danger-text"
                      onClick={async () => {
                        try {
                          await onDeleteCase(item.id);
                        } catch (err) {
                          setFormError(err.message || "Failed to delete case item.");
                        }
                      }}
                      title="Delete case item"
                      aria-label={`Delete ${item.evidence_id}`}
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                </div>

                {item.notes && <p className="case-notes">{item.notes}</p>}

                <div className="case-hash">
                  <span className="kv-key">SHA-256</span>
                  <code>{item.sha256_hash}</code>
                </div>

                <div className="case-meta">
                  <span>Added: {new Date(item.created_at).toLocaleString()}</span>
                  <span>Integrity checks run: {item.verified_count}</span>
                </div>

                {isVerifying && (
                  <div className="verify-drawer">
                    <div className="row-between">
                      <strong>Verify Artifact Against Stored SHA-256</strong>
                      <div className="segmented-tabs small-tabs">
                        <button
                          type="button"
                          className={verifyMode === "file" ? "tab active" : "tab"}
                          onClick={() => setVerifyMode("file")}
                        >
                          File
                        </button>
                        <button
                          type="button"
                          className={verifyMode === "text" ? "tab active" : "tab"}
                          onClick={() => setVerifyMode("text")}
                        >
                          Text
                        </button>
                      </div>
                    </div>

                    {verifyMode === "file" ? (
                      <input
                        type="file"
                        disabled={verifyBusy}
                        onChange={(e) => {
                          const file = e.target.files?.[0];
                          e.target.value = "";
                          runVerifyFile(item.id, file);
                        }}
                      />
                    ) : (
                      <div className="stack-sm">
                        <textarea
                          rows={3}
                          placeholder="Paste exact text to verify against stored SHA-256..."
                          value={verifyTextInput}
                          onChange={(e) => setVerifyTextInput(e.target.value)}
                        />
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={verifyBusy || !verifyTextInput.trim()}
                          onClick={() => runVerifyText(item.id)}
                        >
                          {verifyBusy ? "Verifying..." : "Verify Text Digest"}
                        </button>
                      </div>
                    )}

                    {verifyResult && (
                      <div
                        className={`verify-banner ${
                          verifyResult.matched ? "ok" : "bad"
                        }`}
                      >
                        {verifyResult.matched ? (
                          <CheckCircle2 size={16} />
                        ) : (
                          <ShieldAlert size={16} />
                        )}
                        <div>
                          <strong>{verifyResult.message}</strong>
                          {verifyResult.computed_sha256 && (
                            <code className="block-code">
                              Computed: {verifyResult.computed_sha256}
                            </code>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
