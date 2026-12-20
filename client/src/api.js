export async function api(path, options = {}) {
  const res = await fetch(`/api${path}`, {
    headers: { "Content-Type": "application/json" },
    ...options,
    body: options.body ? JSON.stringify(options.body) : undefined
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

/** Start a long job and poll until it finishes. */
export async function runJob(path, body, onProgress) {
  const job = await api(path, { method: "POST", body });
  for (;;) {
    await new Promise((r) => setTimeout(r, 1000));
    const j = await api(`/jobs/${job.id}`);
    onProgress?.(j.progress);
    if (j.status === "done") return j.result;
    if (j.status === "failed") throw new Error(j.error);
  }
}
