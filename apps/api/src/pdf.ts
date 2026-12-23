import { Buffer } from "node:buffer";

export function createPdfDocument(title: string, lines: string[]): Buffer {
  const wrapped = [title, ...lines].flatMap((line) => {
    const safe = line.normalize("NFKD").replace(/[^\x20-\x7e]/g, "?");
    const rows: string[] = [];
    for (let offset = 0; offset < safe.length; offset += 92) rows.push(safe.slice(offset, offset + 92));
    return rows.length ? rows : [""];
  });
  const pageRows: string[][] = [];
  for (let index = 0; index < wrapped.length; index += 48) pageRows.push(wrapped.slice(index, index + 48));
  if (!pageRows.length) pageRows.push([title]);
  const objects: string[] = ["<< /Type /Catalog /Pages 2 0 R >>", "", "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"];
  const pageIds: number[] = [];
  pageRows.forEach((rows, pageIndex) => {
    const pageId = 4 + pageIndex * 2;
    const contentId = pageId + 1;
    pageIds.push(pageId);
    objects.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents ${contentId} 0 R >>`);
    const stream = ["BT", "/F1 10 Tf", "50 750 Td", "14 TL", ...rows.flatMap((row, rowIndex) => [`(${escapePdfText(row)}) Tj`, ...(rowIndex < rows.length - 1 ? ["T*"] : [])]), "ET"].join("\n");
    objects.push(`<< /Length ${Buffer.byteLength(stream, "ascii")} >>\nstream\n${stream}\nendstream`);
  });
  objects[1] = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pageIds.length} >>`;
  let document = "%PDF-1.4\n%BugMeter\n";
  const offsets = [0];
  objects.forEach((object, index) => {
    offsets.push(Buffer.byteLength(document, "ascii"));
    document += `${index + 1} 0 obj\n${object}\nendobj\n`;
  });
  const xref = Buffer.byteLength(document, "ascii");
  document += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const offset of offsets.slice(1)) document += `${String(offset).padStart(10, "0")} 00000 n \n`;
  document += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(document, "ascii");
}

function escapePdfText(value: string): string { return value.replaceAll("\\", "\\\\").replaceAll("(", "\\(").replaceAll(")", "\\)"); }
