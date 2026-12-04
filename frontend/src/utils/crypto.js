/**
 * Client-side SHA-256 hashing utility using the browser's Web Crypto API.
 * Lets investigators compute a file's SHA-256 fingerprint locally before upload.
 */
export async function computeFileSha256(file) {
  const arrayBuffer = await file.arrayBuffer();
  const hashBuffer = await crypto.subtle.digest("SHA-256", arrayBuffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}
