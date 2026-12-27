"""Line-aware Markdown chunker preserving exact file & line-range citations."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ManualChunk:
    chunk_id: str
    source_file: str
    doc_title: str
    section_title: str
    start_line: int
    end_line: int
    text: str

    @property
    def citation(self) -> str:
        return f"{self.source_file}:L{self.start_line}-L{self.end_line}"


class LineAwareMarkdownChunker:
    """Split Markdown SOP manuals by section headers while keeping exact 1-based line spans."""

    def chunk_file(self, path: Path) -> list[ManualChunk]:
        lines = path.read_text(encoding="utf-8").splitlines()
        if not lines:
            return []

        doc_title = path.stem
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("# "):
                doc_title = stripped[2:].strip()
                break

        sections: list[tuple[str, int, int, list[str]]] = []
        current_title = doc_title
        current_start = 1
        buf: list[str] = []

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("## "):
                if any(item.strip() for item in buf):
                    sections.append((current_title, current_start, idx - 1, buf))
                current_title = stripped[3:].strip()
                current_start = idx
                buf = [line]
            else:
                buf.append(line)

        if any(item.strip() for item in buf):
            sections.append((current_title, current_start, len(lines), buf))

        chunks: list[ManualChunk] = []
        for s_idx, (sec_title, start_line, end_line, sec_lines) in enumerate(sections, start=1):
            body = "\n".join(sec_lines).strip()
            if not body:
                continue
            # Contextual header enrichment: prepend document title when chunk is a subsection
            enriched = body if body.startswith("# ") else f"[{doc_title}]\n{body}"
            chunks.append(
                ManualChunk(
                    chunk_id=f"{path.stem}::sec_{s_idx}",
                    source_file=path.name,
                    doc_title=doc_title,
                    section_title=sec_title,
                    start_line=start_line,
                    end_line=end_line,
                    text=enriched,
                )
            )
        return chunks

    def chunk_directory(self, directory: Path) -> list[ManualChunk]:
        if not directory.exists():
            return []
        chunks: list[ManualChunk] = []
        for md_file in sorted(directory.glob("*.md")):
            chunks.extend(self.chunk_file(md_file))
        return chunks
