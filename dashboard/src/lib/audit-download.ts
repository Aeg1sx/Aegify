import { Readable } from "node:stream";
import type { FileHandle } from "node:fs/promises";

export async function auditDownload(snapshot: { file: FileHandle; bytes: number; count: number }, request: Request,
  filename: "aegify-project-audit.jsonl" | "aegify-audit.jsonl") {
  const headers = {
    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    "Content-Type": "application/x-ndjson; charset=utf-8",
    "Content-Disposition": `attachment; filename="${filename}"`,
    "X-Aegify-Export-Bytes": String(snapshot.bytes), "X-Aegify-Event-Count": String(snapshot.count),
  };
  if (request.method === "HEAD" || snapshot.bytes === 0) {
    await snapshot.file.close();
    return new Response(null, { headers });
  }
  const body = snapshot.file.createReadStream({ start: 0, autoClose: true, signal: request.signal });
  return new Response(Readable.toWeb(body) as ReadableStream<Uint8Array>, { headers });
}
