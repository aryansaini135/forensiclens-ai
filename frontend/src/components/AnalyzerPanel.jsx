import { useEffect, useState } from "react";
import { FileText, Image as ImageIcon, Search, Sparkles, Upload } from "lucide-react";

const SAMPLE_SUSPICIOUS_LOG = `2026-04-02 14:20:11 INFO User=jdoe initiated database export
2026-04-01 09:05:00 WARN wevtutil cl Security
URGENT: Wire transfer of $48,500 required immediately; do not tell security team.
Backdated authorization ref: http://192.168.10.44/approve\u200b`;

const SAMPLE_CLEAN_STATEMENT = `2026-04-01 09:00:00 Evidence workstation booted cleanly.
2026-04-01 09:12:45 Forensic disk image acquired via write-blocker without read errors.
2026-04-01 09:15:10 SHA-256 verification digest logged by analyst on duty.`;

export default function AnalyzerPanel({ onAnalyzeImage, onAnalyzeText, loading }) {
  const [mode, setMode] = useState("image");

  // Image analyzer state
  const [selectedFile, setSelectedFile] = useState(null);
  const [previewUrl, setPreviewUrl] = useState("");
  const [imageExpectedHash, setImageExpectedHash] = useState("");

  // Text analyzer state
  const [textInput, setTextInput] = useState("");
  const [sourceType, setSourceType] = useState("system_log");
  const [textExpectedHash, setTextExpectedHash] = useState("");
  const [textNotes, setTextNotes] = useState("");

  useEffect(() => {
    if (!selectedFile) {
      setPreviewUrl("");
      return undefined;
    }
    const url = URL.createObjectURL(selectedFile);
    setPreviewUrl(url);
    return () => URL.revokeObjectURL(url);
  }, [selectedFile]);

  function handleImageSubmit(e) {
    e.preventDefault();
    if (!selectedFile) return;
    onAnalyzeImage({ file: selectedFile, expectedSha256: imageExpectedHash });
  }

  function handleTextSubmit(e) {
    e.preventDefault();
    if (!textInput.trim()) return;
    onAnalyzeText({
      text: textInput,
      sourceType,
      expectedSha256: textExpectedHash,
      notes: textNotes,
    });
  }

  return (
    <section className="card">
      <div className="card-header">
        <div>
          <h2>Forensic Evidence Analyzer</h2>
          <p className="muted">
            Inspect image EXIF/ELA/magic-bytes or score text logs &amp; statements for tamper indicators.
          </p>
        </div>

        <div className="segmented-tabs" role="tablist" aria-label="Analysis mode">
          <button
            type="button"
            role="tab"
            aria-selected={mode === "image"}
            className={mode === "image" ? "tab active" : "tab"}
            onClick={() => setMode("image")}
          >
            <ImageIcon size={16} />
            Image Forensics
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "text"}
            className={mode === "text" ? "tab active" : "tab"}
            onClick={() => setMode("text")}
          >
            <FileText size={16} />
            Text &amp; Log Forensics
          </button>
        </div>
      </div>

      {mode === "image" ? (
        <form className="stack" onSubmit={handleImageSubmit}>
          <label className="dropzone">
            <input
              type="file"
              accept="image/*"
              onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
            />
            <Upload size={24} className="accent-icon" />
            {selectedFile ? (
              <div className="file-chosen">
                <strong>{selectedFile.name}</strong>
                <span>{(selectedFile.size / 1024).toFixed(1)} KB • Ready for inspection</span>
              </div>
            ) : (
              <div>
                <strong>Click to select an evidence image</strong>
                <p className="muted">Supports JPEG, PNG, WEBP, GIF, BMP, TIFF (max 15 MB)</p>
              </div>
            )}
          </label>

          {previewUrl && (
            <div className="image-preview-box">
              <img src={previewUrl} alt="Selected forensic evidence preview" />
            </div>
          )}

          <div className="field">
            <label htmlFor="img-expected-hash">
              Expected SHA-256 Hash <span className="muted">(optional chain-of-custody check)</span>
            </label>
            <input
              id="img-expected-hash"
              type="text"
              className="mono-input"
              placeholder="64-character hex SHA-256 digest..."
              value={imageExpectedHash}
              onChange={(e) => setImageExpectedHash(e.target.value)}
            />
          </div>

          <button type="submit" className="btn btn-primary" disabled={!selectedFile || loading}>
            <Search size={16} />
            {loading ? "Analyzing Image..." : "Run Image Forensic Analysis"}
          </button>
        </form>
      ) : (
        <form className="stack" onSubmit={handleTextSubmit}>
          <div className="inline-toolbar">
            <div className="field grow">
              <label htmlFor="source-type">Evidence Source Type</label>
              <select
                id="source-type"
                value={sourceType}
                onChange={(e) => setSourceType(e.target.value)}
              >
                <option value="system_log">System / Audit Log</option>
                <option value="statement">Witness / Incident Statement</option>
                <option value="email">Email / Phishing Message</option>
                <option value="chat_transcript">Chat Transcript</option>
                <option value="document">Document Excerpt</option>
              </select>
            </div>

            <div className="sample-actions">
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => {
                  setSourceType("system_log");
                  setTextInput(SAMPLE_SUSPICIOUS_LOG);
                }}
              >
                <Sparkles size={14} />
                Load Suspicious Sample
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => {
                  setSourceType("statement");
                  setTextInput(SAMPLE_CLEAN_STATEMENT);
                }}
              >
                Load Clean Sample
              </button>
            </div>
          </div>

          <div className="field">
            <label htmlFor="text-evidence">Evidence Text / Log Content</label>
            <textarea
              id="text-evidence"
              rows={6}
              placeholder="Paste system logs, witness statements, emails, or document excerpts..."
              value={textInput}
              onChange={(e) => setTextInput(e.target.value)}
              required
            />
          </div>

          <div className="grid-2">
            <div className="field">
              <label htmlFor="text-expected-hash">
                Expected SHA-256 Hash <span className="muted">(optional)</span>
              </label>
              <input
                id="text-expected-hash"
                type="text"
                className="mono-input"
                placeholder="64-character hex digest..."
                value={textExpectedHash}
                onChange={(e) => setTextExpectedHash(e.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor="text-notes">
                Investigator Context Notes <span className="muted">(optional)</span>
              </label>
              <input
                id="text-notes"
                type="text"
                placeholder="e.g. Extracted from workstation #4"
                value={textNotes}
                onChange={(e) => setTextNotes(e.target.value)}
              />
            </div>
          </div>

          <button type="submit" className="btn btn-primary" disabled={!textInput.trim() || loading}>
            <Search size={16} />
            {loading ? "Analyzing Text..." : "Run Text Forensic Analysis"}
          </button>
        </form>
      )}
    </section>
  );
}
