import clsx from "clsx";
import { Check, Copy, ExternalLink, FileText } from "lucide-react";
import { useState } from "react";
import type { FindingEvidence } from "../lib/api";

function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  const copy = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
      } else {
        const area = document.createElement("textarea");
        area.value = value;
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        document.execCommand("copy");
        document.body.removeChild(area);
      }
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  return (
    <button type="button" onClick={copy} className="btn-ghost px-1.5 py-1" aria-label={label} title={label}>
      {copied ? <Check size={12} className="text-emerald-400" aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
      <span className="hidden sm:inline">{copied ? "Copied" : label}</span>
    </button>
  );
}

function Block({ title, body }: { title: string; body: string }) {
  return (
    <div className="min-w-0">
      <div className="flex items-center justify-between gap-2 border-b border-line pb-1">
        <span className="text-2xs font-semibold uppercase tracking-wider text-ink-muted">{title}</span>
        <CopyButton value={body} label={`Copy ${title.toLowerCase()}`} />
      </div>
      <pre className="scrollbar-thin mt-1 max-h-64 overflow-auto rounded border border-line bg-canvas p-2 font-mono text-2xs leading-relaxed text-ink-muted">
        {body}
      </pre>
    </div>
  );
}

export function EvidencePanel({ evidence }: { evidence: FindingEvidence[] | undefined }) {
  if (!evidence || evidence.length === 0) {
    return (
      <p className="rounded border border-dashed border-line px-2.5 py-3 text-2xs text-ink-faint">
        No stored evidence for this finding.
      </p>
    );
  }

  return (
    <div className="space-y-3">
      {evidence.map((item, index) => (
        <div key={item.id || `${item.type}-${index}`} className="rounded-md border border-line bg-panel-alt/30 p-2.5">
          <div className="mb-1.5 flex flex-wrap items-center gap-2">
            <span className="chip border-accent/30 bg-accent/10 text-accent">{item.type}</span>
            {item.path && (
              <span className="inline-flex items-center gap-1 font-mono text-2xs text-ink-faint" title={item.path}>
                <FileText size={10} aria-hidden="true" />
                <span className="max-w-[280px] truncate">{item.path}</span>
              </span>
            )}
            {typeof item.meta?.url === "string" && (
              <a
                href={item.meta.url}
                target="_blank"
                rel="noreferrer noopener"
                className="link inline-flex items-center gap-1 text-2xs"
              >
                <ExternalLink size={10} aria-hidden="true" />
                open
              </a>
            )}
          </div>
          <div className={clsx("grid gap-2.5", item.request && item.response ? "lg:grid-cols-2" : "grid-cols-1")}>
            {item.request && <Block title="Request" body={item.request} />}
            {item.response && <Block title="Response" body={item.response} />}
          </div>
          {Object.keys(item.meta ?? {}).length > 0 && (
            <details className="mt-1.5">
              <summary className="cursor-pointer text-2xs text-ink-faint hover:text-ink-muted">Metadata</summary>
              <pre className="scrollbar-thin mt-1 max-h-40 overflow-auto rounded border border-line bg-canvas p-2 font-mono text-2xs text-ink-muted">
                {JSON.stringify(item.meta, null, 2)}
              </pre>
            </details>
          )}
        </div>
      ))}
    </div>
  );
}

export { CopyButton };
