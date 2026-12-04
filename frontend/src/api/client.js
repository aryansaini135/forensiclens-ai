/**
 * Centralized REST API client for ForensicLens AI.
 *
 * Reads the backend URL from Vite's build-time environment variable `VITE_API_URL`,
 * falling back to `http://127.0.0.1:8000` for seamless local development.
 */

const rawBaseUrl = (import.meta.env.VITE_API_URL || "").trim() || "http://127.0.0.1:8000";
export const API_BASE_URL = rawBaseUrl.replace(/\/+$/, "");

async function handleResponse(response) {
  if (response.status === 204) {
    return null;
  }
  const text = await response.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { detail: text || "Unexpected server response." };
  }

  if (!response.ok) {
    const message =
      (data && (data.detail || data.message)) ||
      `Request failed with status ${response.status}`;
    throw new Error(typeof message === "string" ? message : JSON.stringify(message));
  }
  return data;
}

export async function checkHealth() {
  const res = await fetch(`${API_BASE_URL}/health`);
  return handleResponse(res);
}

export async function fetchCases(search = "") {
  const query = search.trim() ? `?search=${encodeURIComponent(search.trim())}` : "";
  const res = await fetch(`${API_BASE_URL}/api/cases${query}`);
  return handleResponse(res);
}

export async function createCaseItem(payload) {
  const res = await fetch(`${API_BASE_URL}/api/cases`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return handleResponse(res);
}

export async function deleteCaseItem(id) {
  const res = await fetch(`${API_BASE_URL}/api/cases/${id}`, {
    method: "DELETE",
  });
  return handleResponse(res);
}

export async function verifyCaseFile(id, file) {
  const formData = new FormData();
  formData.append("file", file);
  const res = await fetch(`${API_BASE_URL}/api/cases/${id}/verify-file`, {
    method: "POST",
    body: formData,
  });
  return handleResponse(res);
}

export async function verifyCaseText(id, text) {
  const res = await fetch(`${API_BASE_URL}/api/cases/${id}/verify-text`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text }),
  });
  return handleResponse(res);
}

export async function analyzeImage({ file, expectedSha256 }) {
  const formData = new FormData();
  formData.append("file", file);
  if (expectedSha256 && expectedSha256.trim()) {
    formData.append("expected_sha256", expectedSha256.trim());
  }
  const res = await fetch(`${API_BASE_URL}/api/analyze/image`, {
    method: "POST",
    body: formData,
  });
  return handleResponse(res);
}

export async function analyzeText({ text, sourceType, expectedSha256, notes }) {
  const res = await fetch(`${API_BASE_URL}/api/analyze/text`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      text,
      source_type: sourceType,
      expected_sha256: expectedSha256?.trim() || null,
      notes: notes?.trim() || null,
    }),
  });
  return handleResponse(res);
}
