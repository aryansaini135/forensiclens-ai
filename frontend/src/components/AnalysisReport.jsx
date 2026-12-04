import { useState } from "react";
import {
  AlertOctagon,
  BookmarkPlus,
  CheckCircle2,
  Copy,
  Info,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

function riskClass(level) {
  switch (level) {
    case "Critical":
      return "badge-critical";
    case "High":
      return "badge-high";
    case "Medium":
      return "badge-medium";
    default:
      return "badge-low";
  }
}

function severityIcon(severity) {
  if (severity === "critical" || severity === "high") {
    return <AlertOctagon size={16} />;
  }
  if (severity === "medium" || severity === "low") {
    return <ShieldAlert size={16} />;
  }
  return <Info size={16} />;
}

export default function AnalysisReport({ report, onSaveToCase }) {
  const [copied, setCopied] = useState(false);

  if (!report) {
    return (
      <section className="card empty-report">
        <ShieldCheck size={36} className="accent-icon" />
        <h3>No Forensic Scan Run Yet</h3>
        <p className="muted">
          Upload an image or submit text evidence on the left to inspect its SHA-256 digest,
          metadata, tamper indicators, and authenticity score.
        </p>
      </section>
    );
  }

  const hashInfo = report.hash_verification;
  const exifTags = report.metadata?.exif_and_tags || null;
  const elaMetrics = report.metadata?.ela_metrics || null;

  async function copyHash() {
    try {
      await navigator.clipboard.writeText(hashInfo.computed_sha256);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API may be unavailable in restricted contexts
    }
  }

  return (
    <section className="card stack">
      <div className="card-header">
        <div>
          <div className="row-wrap">
            <h2>Forensic Analysis Report</h2>
            <span className={`badge ${riskClass(report.risk_level)}`}>
              {report.risk_level} Risk
            </span>
          </div>
          <p className="muted">{report.summary}</p>
        </div>

        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => onSaveToCase(report)}
        >
          <BookmarkPlus size={16} />
          Save to Case Locker
        </button>
      </div>

      {/* Score Bars */}
      <div className="grid-2">
        <div className="metric-box">
          <div className="metric-top">
            <span>Tamper Risk Score</span>
            <strong>{report.risk_score} / 100</strong>
          </div>
          <div className="progress-track">
            <div
              className={`progress-fill ${riskClass(report.risk_level)}`}
              style={{ width: `${report.risk_score}%` }}
            />
          </div>
        </div>

        <div className="metric-box">
          <div className="metric-top">
            <span>Authenticity Score</span>
            <strong>{report.authenticity_score} / 100</strong>
          </div>
          <div className="progress-track">
            <div
              className="progress-fill auth-fill"
              style={{ width: `${report.authenticity_score}%` }}
            />
          </div>
        </div>
      </div>

      {/* SHA-256 Fingerprint Box */}
      <div className="hash-banner">
        <div className="hash-banner-header">
          <span>SHA-256 Evidence Fingerprint</span>
          {hashInfo.status === "matched" && (
            <span className="pill-match">
              <CheckCircle2 size={14} /> Hash Verified Match
            </span>
          )}
          {hashInfo.status === "mismatch" && (
            <span className="pill-mismatch">
              <AlertOctagon size={14} /> Hash Mismatch (Modified!)
            </span>
          )}
          {hashInfo.status === "not_provided" && (
            <span className="pill-neutral">Computed Digest</span>
          )}
        </div>
        <div className="hash-row">
          <code className="hash-code">{hashInfo.computed_sha256}</code>
          <button type="button" className="btn btn-ghost btn-sm" onClick={copyHash}>
            <Copy size={14} />
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
      </div>

      {/* Findings List */}
      <div className="stack-sm">
        <h3>Heuristic Findings ({report.findings.length})</h3>
        <div className="findings-list">
          {report.findings.map((finding, idx) => (
            <article key={idx} className={`finding-item sev-${finding.severity}`}>
              <div className="finding-top">
                <div className="finding-title">
                  {severityIcon(finding.severity)}
                  <strong>{finding.title}</strong>
                  <span className="tag">{finding.category}</span>
                </div>
                {finding.score_impact > 0 && (
                  <span className="impact-chip">+{finding.score_impact} risk</span>
                )}
              </div>
              <p>{finding.description}</p>
              {finding.evidence_snippet && (
                <code className="snippet">{finding.evidence_snippet}</code>
              )}
            </article>
          ))}
        </div>
      </div>

      {/* Metadata / Telemetry */}
      <div className="stack-sm">
        <h3>Extracted Telemetry &amp; Metadata</h3>
        <div className="kv-grid">
          {Object.entries(report.metadata || {})
            .filter(([key]) => key !== "exif_and_tags" && key !== "ela_metrics")
            .map(([key, val]) => (
              <div key={key} className="kv-cell">
                <span className="kv-key">{key.replaceAll("_", " ")}</span>
                <span className="kv-val">
                  {Array.isArray(val) ? (val.length ? val.join(", ") : "None") : String(val)}
                </span>
              </div>
            ))}
        </div>

        {elaMetrics && (
          <div className="subpanel">
            <h4>ELA Recompression Metrics (4x4 Grid)</h4>
            <div className="kv-grid">
              {Object.entries(elaMetrics).map(([k, v]) => (
                <div key={k} className="kv-cell">
                  <span className="kv-key">{k.replaceAll("_", " ")}</span>
                  <span className="kv-val">{String(v)}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {exifTags && Object.keys(exifTags).length > 0 && (
          <div className="subpanel">
            <h4>EXIF &amp; Container Tags ({Object.keys(exifTags).length})</h4>
            <div className="exif-scroll">
              <table className="exif-table">
                <tbody>
                  {Object.entries(exifTags).map(([tag, val]) => (
                    <tr key={tag}>
                      <th>{tag}</th>
                      <td>{String(val)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
