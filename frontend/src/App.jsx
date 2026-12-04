import { useCallback, useEffect, useState } from "react";
import Header from "./components/Header";
import AnalyzerPanel from "./components/AnalyzerPanel";
import AnalysisReport from "./components/AnalysisReport";
import CaseLocker from "./components/CaseLocker";
import {
  analyzeImage,
  analyzeText,
  checkHealth,
  createCaseItem,
  deleteCaseItem,
  fetchCases,
  verifyCaseFile,
  verifyCaseText,
} from "./api/client";

export default function App() {
  const [health, setHealth] = useState(null);
  const [healthLoading, setHealthLoading] = useState(true);

  const [analysisLoading, setAnalysisLoading] = useState(false);
  const [analysisError, setAnalysisError] = useState("");
  const [latestReport, setLatestReport] = useState(null);

  const [cases, setCases] = useState([]);
  const [casesLoading, setCasesLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState("");
  const [prefillCase, setPrefillCase] = useState(null);

  const refreshHealth = useCallback(async () => {
    setHealthLoading(true);
    try {
      const data = await checkHealth();
      setHealth(data);
    } catch {
      setHealth(null);
    } finally {
      setHealthLoading(false);
    }
  }, []);

  const loadCases = useCallback(async (search = "") => {
    setCasesLoading(true);
    try {
      const items = await fetchCases(search);
      setCases(items);
    } catch {
      setCases([]);
    } finally {
      setCasesLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshHealth();
  }, [refreshHealth]);

  useEffect(() => {
    const timer = setTimeout(() => {
      loadCases(searchQuery);
    }, 180);
    return () => clearTimeout(timer);
  }, [searchQuery, loadCases]);

  async function handleAnalyzeImage(payload) {
    setAnalysisLoading(true);
    setAnalysisError("");
    try {
      const report = await analyzeImage(payload);
      setLatestReport(report);
    } catch (err) {
      setAnalysisError(err.message || "Image analysis failed.");
    } finally {
      setAnalysisLoading(false);
    }
  }

  async function handleAnalyzeText(payload) {
    setAnalysisLoading(true);
    setAnalysisError("");
    try {
      const report = await analyzeText(payload);
      setLatestReport(report);
    } catch (err) {
      setAnalysisError(err.message || "Text analysis failed.");
    } finally {
      setAnalysisLoading(false);
    }
  }

  async function handleCreateCase(payload) {
    const created = await createCaseItem(payload);
    setCases((prev) => [created, ...prev]);
    return created;
  }

  async function handleDeleteCase(id) {
    await deleteCaseItem(id);
    setCases((prev) => prev.filter((item) => item.id !== id));
  }

  async function handleVerifyFile(id, file) {
    const result = await verifyCaseFile(id, file);
    await loadCases(searchQuery);
    return result;
  }

  async function handleVerifyText(id, text) {
    const result = await verifyCaseText(id, text);
    await loadCases(searchQuery);
    return result;
  }

  function handleSaveReportToCase(report) {
    const randomSuffix = String(Math.floor(100 + Math.random() * 900));
    setPrefillCase({
      suggestedEvidenceId: `EV-2026-${randomSuffix}`,
      evidenceType: report.analysis_type === "image" ? "Image" : "System Log",
      sha256Hash: report.hash_verification.computed_sha256,
      notes: report.summary,
      riskScore: report.risk_score,
      authenticityScore: report.authenticity_score,
    });
    document.getElementById("case-locker-anchor")?.scrollIntoView({ behavior: "smooth" });
  }

  return (
    <div className="app-shell">
      <Header
        health={health}
        healthLoading={healthLoading}
        onRefreshHealth={refreshHealth}
      />

      <main className="container stack-lg">
        {analysisError && (
          <div className="alert-error" role="alert">
            <strong>Analysis Error:</strong> {analysisError}
          </div>
        )}

        <div className="dashboard-grid">
          <AnalyzerPanel
            onAnalyzeImage={handleAnalyzeImage}
            onAnalyzeText={handleAnalyzeText}
            loading={analysisLoading}
          />
          <AnalysisReport
            report={latestReport}
            onSaveToCase={handleSaveReportToCase}
          />
        </div>

        <div id="case-locker-anchor">
          <CaseLocker
            cases={cases}
            loading={casesLoading}
            searchQuery={searchQuery}
            onSearchChange={setSearchQuery}
            onCreateCase={handleCreateCase}
            onDeleteCase={handleDeleteCase}
            onVerifyFile={handleVerifyFile}
            onVerifyText={handleVerifyText}
            prefillData={prefillCase}
            onClearPrefill={() => setPrefillCase(null)}
          />
        </div>
      </main>
    </div>
  );
}
