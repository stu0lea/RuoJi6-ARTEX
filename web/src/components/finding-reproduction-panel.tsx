"use client";
import * as React from "react";

import { useRouter } from "next/navigation";

import { ChevronDownIcon, ChevronRightIcon, LoaderCircleIcon } from "lucide-react";
import { toast } from "sonner";

import { HttpCodeBlock } from "@/components/http-code-block";
import { Markdown } from "@/components/markdown";
import { headersFromReqHead, requestFromEvidence } from "@/components/repeater/repeater-http";
import { seedFromEvidence } from "@/components/repeater/repeater-store";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { Finding, FindingTrafficBinding, FindingTrafficDetail } from "@/lib/types";

type ReproductionStep = {
  number: number;
  title: string;
  body: string;
  residual: string;
  images: string;
  after: string;
  bindingIds: string[];
  rawBody?: string;
  rawResidual?: string;
  rawImages?: string;
  rawAfter?: string;
};

function extractSection(report: string) {
  const match = report.match(/^##\s+(?:复现步骤|测试过程|复现过程)\s*$/im);
  if (!match || match.index === undefined) return "";
  const start = match.index + match[0].length;
  const tail = report.slice(start);
  const end = tail.search(/^##\s+/m);
  return (end >= 0 ? tail.slice(0, end) : tail).trim();
}

const imageLine = /^\s*!\[[^\]]*\]\([^)\s]+(?:\s+"[^"]*")?\)\s*$/;
const captionLine = /^[-*]\s+\*\*[^\n]*\*\*[^\n]*$/;
const httpLeadIn = /^(?:真实)?(?:请求|响应)(?:报文|包|头|体|行)?(?:[（(][^）)]*[）)])?\s*[：:]$/;
const evidenceLine = /\*\*证据来源[^*\n]*\*\*[^\n]*/;
const evidenceLineGlobal = /\*\*证据来源[^*\n]*\*\*[^\n]*/g;

function withoutPacket(text: string) {
  // The binding disclosures already render the captured raw HTTP transcript.
  // Keep the report's own commands and payload snippets, but drop fenced
  // ```http blocks together with the short caption that introduced them.
  // Otherwise a caption such as 「真实响应（binding 38，节选）：」 is left
  // dangling in front of the next section.
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    const marker = fenceMarker(trimmed);
    if (!marker) {
      out.push(lines[i]);
      continue;
    }
    const info = trimmed.slice(marker.length).trim().toLowerCase();
    if (!info.startsWith("http")) {
      out.push(lines[i]);
      for (i++; i < lines.length; i++) {
        out.push(lines[i]);
        const close = lines[i].trim();
        if (close.startsWith(marker) && close.slice(marker.length).trim() === "") break;
      }
      continue;
    }

    let last = out.length - 1;
    while (last >= 0 && out[last].trim() === "") last--;
    if (last >= 0 && httpLeadIn.test(out[last].trim())) {
      out.length = last;
      while (out.length > 0 && out[out.length - 1].trim() === "") out.pop();
    }
    for (i++; i < lines.length; i++) {
      const close = lines[i].trim();
      if (close.startsWith(marker) && close.slice(marker.length).trim() === "") break;
    }
  }
  return out.join("\n").trim();
}

function isScreenshotCaption(line: string) {
  if (!captionLine.test(line.trim())) return false;
  return !/(证据来源|操作|输入|预期结果|实际结果|结论)/.test(line);
}

const boldCaption = /^[-*]\s+\*\*(.+?)\*\*(.*)$/;

function screenshotCaption(line: string) {
  const match = line.trim().match(boldCaption);
  if (!match) return "- **截图**：";
  const desc = (match[1] + match[2]).replace(/[：:\s]+$/, "");
  return desc ? `- **截图**：${desc}` : "- **截图**：";
}

// Mirrors normalizeScreenshotCaptions in report/step_packets.go: every
// screenshot gets the same 「截图」 field, keeping a custom caption as its text.
function normalizeScreenshotCaptions(text: string) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const out: string[] = [];
  let fence = "";
  let lastNonBlank = -1;
  for (const line of lines) {
    const trimmed = line.trim();
    const marker = fenceMarker(trimmed);
    if (marker) {
      if (!fence) fence = marker;
      else if (trimmed.startsWith(fence) && trimmed.slice(fence.length).trim() === "") fence = "";
      out.push(line);
      lastNonBlank = out.length - 1;
      continue;
    }
    if (!fence && imageLine.test(line)) {
      if (lastNonBlank < 0) {
        out.push("- **截图**：");
        lastNonBlank = out.length - 1;
      } else {
        const prev = out[lastNonBlank].trim();
        if (isScreenshotCaption(prev)) {
          if (!prev.includes("截图")) out[lastNonBlank] = screenshotCaption(prev);
        } else {
          out.push("- **截图**：");
          lastNonBlank = out.length - 1;
        }
      }
      out.push(line);
      lastNonBlank = out.length - 1;
      continue;
    }
    out.push(line);
    if (trimmed !== "") lastNonBlank = out.length - 1;
  }
  return out.join("\n");
}

// Split at the first screenshot so the bound-packet disclosure can render
// immediately before it. A short bold caption such as "- **截图**：" stays
// with the image; analysis that follows the image remains in `after` and
// keeps its order.
function splitAtScreenshot(text: string) {
  const normalized = text.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  const img = lines.findIndex((line) => imageLine.test(line));
  if (img < 0) return { body: normalized.trim(), images: "", after: "" };

  let start = img;
  let prev = img - 1;
  while (prev >= 0 && lines[prev].trim() === "") prev--;
  if (prev >= 0 && isScreenshotCaption(lines[prev])) start = prev;

  return {
    body: lines.slice(0, start).join("\n").trim(),
    images: lines
      .slice(start, img + 1)
      .join("\n")
      .trim(),
    after: lines
      .slice(img + 1)
      .join("\n")
      .trim(),
  };
}

function fenceMarker(trimmed: string) {
  const match = trimmed.match(/^(`{3,}|~{3,})/);
  return match ? match[1] : "";
}

// Keep only the 「证据来源」 line from the evidence group. Once the binding
// resolves, the captured packets are authoritative; the agent's notes,
// deserialised excerpts and copied transcripts below this line are redundant.
function splitAfterEvidence(text: string) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const index = lines.findIndex((line) => evidenceLine.test(line));
  if (index < 0) return { before: text.trim(), after: "" };
  return {
    before: lines.slice(0, index + 1).join("\n").trim(),
    after: "",
  };
}

function bindingIdsFromText(text: string): string[] {
  // Prefer the step's explicit evidence declaration. Otherwise a comparison
  // sentence such as "与 binding 39/40 逐字节一致" would attach #39 to a step
  // that actually uses #40 and #42.
  const declared = [...text.matchAll(/本步骤(?:使用|绑定|引用)[^\n]*/g)].map((match) => match[0]);
  const evidenceLines = [...text.matchAll(evidenceLineGlobal)].map((match) => match[0]);
  const source = declared.length > 0 ? declared.join("\n") : evidenceLines.length > 0 ? evidenceLines.join("\n") : text;

  const ids: string[] = [];
  // Reports explicitly cite bound packets, e.g. "binding 39" or
  // "binding 39/40". Never infer a step from binding order: capture order and
  // report order are independent, so only the step's own prose is authoritative.
  const groups = source.matchAll(/\bbinding\s*#?\s*(\d+(?:\s*[/、,，]\s*#?\d+)*)/gi);
  for (const group of groups) {
    for (const part of group[1].split(/[/、,，]/)) {
      const id = part.replace(/#/g, "").trim();
      if (id && !ids.includes(id)) ids.push(id);
    }
  }
  return ids;
}

// Mirrors canonicalEvidenceSource in report/step_packets.go: the finding page
// renders the same 证据来源 line as Markdown/Word, built from the resolved
// bindings instead of the agent's bracket decoration.
function canonicalEvidenceSource(bindingIds: string[], bindings?: FindingTrafficBinding[]): string {
  if (!bindings || bindingIds.length === 0) return "";
  const parts: string[] = [];
  for (const id of bindingIds) {
    const binding = bindings.find((item) => item.id === id);
    if (!binding) return "";
    let part = `证据ID ${id}`;
    const trafficId = (binding.snapshot?.source_traffic_id ?? "").trim();
    if (trafficId) part += ` / 流量ID ${trafficId}`;
    const role = evidenceRoleLabel(binding.role);
    if (role) part += ` / 用途：${role}`;
    parts.push(part);
  }
  return `**证据来源**：已绑定真实流量（${parts.join("；")}）`;
}

function evidenceRoleLabel(role?: string): string {
  switch ((role ?? "").trim().toLowerCase()) {
    case "":
      return "";
    case "baseline":
      return "对照基线";
    case "proof":
      return "漏洞证明";
    case "supporting":
      return "辅助证据";
    case "verification":
      return "复验";
    default:
      return (role ?? "").trim();
  }
}

function localizeEvidenceTerms(text: string): string {
  return text
    .replace(/\bbinding\s*#?\s*(\d+(?:\s*[/、,，]\s*#?\d+)*)/gi, "证据ID $1")
    .replace(/\btraffic_id\b/gi, "流量ID")
    .replace(/\brole\s*=\s*([a-z_-]+)/gi, (_match, role: string) => `用途：${evidenceRoleLabel(role)}`);
}

function rewriteEvidenceSource(text: string, canonical: string): string {
  if (!canonical) return text;
  return text.replace(evidenceLine, canonical);
}

// splitStep cleans the agent's raw transcripts only when the step declares
// bindings that can stand in for them. Steps without bindings keep the report
// text untouched; the panel re-checks resolution after the traffic list loads
// and falls back to the original split when a binding is missing.
function splitStep(text: string): Omit<ReproductionStep, "number" | "title"> {
  const raw = normalizeScreenshotCaptions(text);
  const bindingIds = bindingIdsFromText(raw);
  const shown = splitAtScreenshot(bindingIds.length > 0 ? withoutPacket(raw) : raw);
  const original = splitAtScreenshot(raw);
  const shownParts = bindingIds.length > 0 ? splitAfterEvidence(shown.body) : { before: shown.body, after: "" };
  return {
    body: localizeEvidenceTerms(shownParts.before),
    residual: localizeEvidenceTerms(shownParts.after),
    images: shown.images,
    after: localizeEvidenceTerms(shown.after),
    rawBody: original.body,
    rawResidual: "",
    rawImages: original.images,
    rawAfter: original.after,
    bindingIds,
  };
}

function parseSteps(report: string, fallback: string, ui: UITranslate): ReproductionStep[] {
  const section = extractSection(report);
  if (!section) {
    return [
      {
        number: 1,
        title: ui("screen.e481346b5979a5"),
        ...splitStep(fallback.trim() || ui("screen.30041138cebbff")),
      },
    ];
  }

  // Prefer the canonical "### 步骤 N" headings. Only fall back to loose numbered
  // lines when a legacy report has no canonical headings, otherwise ordinary
  // numbered prose inside a step can be mistaken for a new step.
  let markers = [...section.matchAll(/^\s*###\s*步骤\s*(\d+)\s*[：:、.．]\s*(.+)$/gim)];
  if (markers.length === 0) {
    markers = [...section.matchAll(/^\s*(?:###\s*)?(?:步骤\s*)?(\d+)[.、:：)）]\s*(.+)$/gim)];
  }
  if (markers.length === 0) {
    return [{ number: 1, title: ui("screen.95454d7e6d0dea"), ...splitStep(section) }];
  }

  return markers.map((marker, index) => {
    const start = marker.index ?? 0;
    const end = markers[index + 1]?.index ?? section.length;
    const raw = section.slice(start, end).trim();
    const firstLine = marker[2].trim();
    const rest = raw.slice(marker[0].length).trim();
    return {
      number: Number(marker[1]),
      title: firstLine,
      ...splitStep(rest),
    };
  });
}

function reportSection(report: string, headings: string[]) {
  const headingPattern = headings.join("|");
  const match = report.match(new RegExp(`^##\\s+(?:${headingPattern})\\s*$`, "im"));
  if (!match || match.index === undefined) return "";
  const tail = report.slice(match.index + match[0].length);
  const end = tail.search(/^##\s+/m);
  return (end >= 0 ? tail.slice(0, end) : tail).trim();
}

function packetText(detail: FindingTrafficDetail, side: "request" | "response") {
  const head = side === "request" ? detail.binding.snapshot.req_head : detail.binding.snapshot.resp_head;
  const body = detail[side].content;
  return [head, body].filter(Boolean).join("\n\n").trim();
}

function formatCapturedAt(value: number | string | null | undefined, ui: UITranslate) {
  if (value === null || value === undefined || value === "") return "";
  const numeric = typeof value === "number" ? value : Number(value);
  const date = Number.isFinite(numeric)
    ? new Date(numeric < 10_000_000_000 ? numeric * 1000 : numeric)
    : new Date(String(value));
  if (Number.isNaN(date.getTime())) return "";
  return new Intl.DateTimeFormat(ui("screen.91610255157661"), {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(date);
}

function BindingPacket({
  findingId,
  bindingId,
  binding,
  contextTask,
}: {
  findingId: string;
  bindingId: string;
  binding?: FindingTrafficBinding;
  contextTask?: string;
}) {
  const { ui } = useUITranslation();

  const [open, setOpen] = React.useState(false);
  const [detail, setDetail] = React.useState<FindingTrafficDetail | null>(null);
  const [error, setError] = React.useState("");
  const [repeaterBusy, setRepeaterBusy] = React.useState(false);
  const [loadingMore, setLoadingMore] = React.useState(false);
  const router = useRouter();

  React.useEffect(() => {
    if (!open || !bindingId || detail) return;
    let active = true;
    setError("");
    api
      .findingTrafficDetail(findingId, bindingId, contextTask)
      .then((value) => {
        if (active) setDetail(value);
      })
      .catch((e: Error) => {
        if (active) setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [bindingId, contextTask, detail, findingId, open]);

  async function sendToRepeater() {
    if (!detail) return;
    setRepeaterBusy(true);
    try {
      if (detail.request.binary) toast.info(ui("screen.eb861990fec8a3"));
      else if (detail.request.truncated) toast.info(ui("screen.428e2bfcf2ec39"));
      seedFromEvidence(
        requestFromEvidence(
          {
            method: detail.binding.snapshot.method || "GET",
            url: detail.binding.snapshot.url || "",
            headersText: headersFromReqHead(detail.binding.snapshot.req_head),
            body: detail.request.binary ? "" : detail.request.content || "",
          },
          detail.binding.snapshot.req_head,
        ),
        { findingId, bindingId: detail.binding.id },
      );
      router.push("/function/repeater");
    } catch (e) {
      toast.error(ui("screen.3d521b08d3127e", { v0: (e as Error).message }));
    } finally {
      setRepeaterBusy(false);
    }
  }

  async function loadMore(side: "request" | "response") {
    if (!detail || !bindingId) return;
    setLoadingMore(true);
    try {
      const next = await api.findingTrafficBody(findingId, bindingId, side, detail[side].next_offset, contextTask);
      setDetail((prev) =>
        prev?.binding.id === bindingId
          ? { ...prev, [side]: { ...next, content: prev[side].content + next.content } }
          : prev,
      );
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoadingMore(false);
    }
  }

  return (
    <div className="rounded-md border bg-background/60 px-3 py-2.5">
      <div className="flex flex-wrap gap-2">
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="h-7 gap-1.5 text-xs"
          aria-expanded={open}
          onClick={() => setOpen((current) => !current)}
        >
          {open ? <ChevronDownIcon /> : <ChevronRightIcon />}
          {open ? ui("screen.fe18eeee986d6a") : ui("screen.99a9b4decc0e7c")}（证据ID {bindingId}）
        </Button>
        {binding ? <Badge variant="secondary">{evidenceRoleLabel(binding.role)}</Badge> : null}
        {open && detail ? (
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-7 text-xs"
            disabled={repeaterBusy}
            onClick={() => void sendToRepeater()}
          >
            {repeaterBusy ? ui("screen.871be265486972") : ui("screen.f69052b85f5594")}
          </Button>
        ) : null}
      </div>
      {open ? (
        <div className="mt-3 rounded-lg border bg-muted/20 p-3">
          {error ? (
            <p className="text-destructive text-xs">
              {ui("screen.c1a4738ffaf24c")}
              {error}
            </p>
          ) : null}
          {!error && bindingId && !detail ? (
            <div className="flex items-center gap-2 text-muted-foreground text-xs">
              <LoaderCircleIcon className="size-3.5 animate-spin" /> {ui("screen.a993c010d63607")}
            </div>
          ) : null}
          {detail ? (
            <div className="space-y-3">
              <div className="flex min-w-0 items-center gap-2 text-xs">
                <Badge variant="secondary">{detail.binding.snapshot.method}</Badge>
                <Badge variant="outline">{detail.binding.snapshot.status}</Badge>
                <span className="min-w-0 flex-1 break-all text-muted-foreground">{detail.binding.snapshot.url}</span>
                <span className="shrink-0 whitespace-nowrap text-muted-foreground">
                  {formatCapturedAt(detail.binding.snapshot.captured_at, ui) || ui("screen.664939a1fa2ef7")}
                </span>
              </div>
              {(["request", "response"] as const).map((side) => (
                <div key={side} className="space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-[11px] text-muted-foreground">
                      {side === "request" ? ui("screen.719dd828ca88c8") : ui("screen.946902266aa212")}
                      {detail[side].truncated ? ui("screen.941cfd217649c4") : ""}
                    </p>
                    {detail[side].truncated && !detail[side].binary ? (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        className="h-6 text-[11px]"
                        disabled={loadingMore}
                        onClick={() => void loadMore(side)}
                      >
                        {ui("screen.0cf86a8078ea27")}
                      </Button>
                    ) : null}
                  </div>
                  <HttpCodeBlock raw={packetText(detail, side)} />
                </div>
              ))}
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

function PacketDisclosure({
  findingId,
  bindingIds,
  bindings,
  contextTask,
}: {
  findingId: string;
  bindingIds: string[];
  bindings?: FindingTrafficBinding[];
  contextTask?: string;
}) {
  const { ui } = useUITranslation();

  if (!bindings) {
    return (
      <div className="mt-3 flex items-center gap-2 text-muted-foreground text-xs">
        <LoaderCircleIcon className="size-3.5 animate-spin" />
        {ui("screen.a993c010d63607")}
      </div>
    );
  }

  if (bindingIds.length === 0) {
    return <p className="mt-3 text-muted-foreground text-xs">{ui("screen.8aa9c9a7dc4c02")}</p>;
  }

  return (
    <div className="mt-3 space-y-2">
      {bindingIds.map((bindingId) => (
        <BindingPacket
          key={bindingId}
          findingId={findingId}
          bindingId={bindingId}
          binding={bindings.find((item) => item.id === bindingId)}
          contextTask={contextTask}
        />
      ))}
    </div>
  );
}

function StepScreenshots({ text }: { text: string }) {
  const lines = text
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
  const captions = lines.filter((line) => !imageLine.test(line));
  const images = lines.filter((line) => imageLine.test(line));
  return (
    <div className="mt-2">
      {captions.length > 0 ? <Markdown text={captions.join("\n")} /> : null}
      {images.length > 0 ? (
        <div className="mt-2 space-y-3">
          {images.map((image) => (
            <Markdown key={image} text={image} />
          ))}
        </div>
      ) : null}
    </div>
  );
}

export function FindingReproductionPanel({ finding, contextTask }: { finding: Finding; contextTask?: string }) {
  const { ui } = useUITranslation();

  const steps = React.useMemo(
    () => parseSteps(finding.report ?? "", finding.evidence || finding.summary, ui),
    [finding.evidence, finding.report, finding.summary, ui],
  );
  const [traffic, setTraffic] = React.useState<FindingTrafficBinding[] | undefined>(undefined);
  const overviewSections = ["概述", "影响与危害", "受影响范围"]
    .map((heading) => ({ heading, content: reportSection(finding.report ?? "", [heading]) }))
    .filter((item) => item.content);
  const outcome = reportSection(finding.report ?? "", ["最终结果"]);
  const rootCause = reportSection(finding.report ?? "", ["根因分析"]);
  const remediation = reportSection(finding.report ?? "", ["修复建议"]);

  React.useEffect(() => {
    let active = true;
    api
      .findingTraffic(finding.id, contextTask)
      .then((value) => {
        if (active) setTraffic(value.bindings);
      })
      .catch(() => {
        if (active) setTraffic([]);
      });
    return () => {
      active = false;
    };
  }, [contextTask, finding.id]);

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle>{ui("screen.ce3597f37f1263")}</CardTitle>
            <CardDescription>{ui("screen.cc01d0c4b560bb")}</CardDescription>
          </div>
          <Badge variant={steps.length > 0 ? "secondary" : "outline"}>
            {steps.length} {ui("screen.d446e6c5c34aad")}
            {traffic?.length ?? finding.traffic_count ?? 0} {ui("screen.b1829a69fb6eb7")}
          </Badge>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        {overviewSections.map((section) => (
          <div key={section.heading} className="rounded-lg bg-muted/30 px-3 py-2.5 text-sm">
            <Markdown text={`## ${section.heading}\n\n${section.content}`} />
          </div>
        ))}
        {steps.map((step) => {
          const missingBinding =
            traffic !== undefined &&
            step.bindingIds.length > 0 &&
            step.bindingIds.some((id) => !traffic.some((item) => item.id === id));
          const bodyText = missingBinding
            ? (step.rawBody ?? step.body)
            : rewriteEvidenceSource(step.body, canonicalEvidenceSource(step.bindingIds, traffic));
          const residualText = missingBinding ? (step.rawResidual ?? "") : step.residual;
          const imagesText = missingBinding ? (step.rawImages ?? step.images) : step.images;
          const afterText = missingBinding ? (step.rawAfter ?? step.after) : step.after;
          return (
            <div key={`${step.number}-${step.title}`} className="relative rounded-lg border bg-background p-4">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <Badge variant="outline" className="shrink-0 font-medium">
                      {ui("screen.4ec7d4554df93e")}
                      {step.number}
                    </Badge>
                    <h3 className="min-w-0 break-words font-semibold text-sm leading-5">{step.title}</h3>
                  </div>
                </div>
                {bodyText ? <Markdown text={bodyText} /> : null}
                <PacketDisclosure
                  findingId={finding.id}
                  bindingIds={step.bindingIds}
                  bindings={traffic}
                  contextTask={contextTask}
                />
                {residualText ? <Markdown text={residualText} /> : null}
                {imagesText ? <StepScreenshots text={imagesText} /> : null}
                {afterText ? <Markdown text={afterText} /> : null}
              </div>
            </div>
          );
        })}
        {outcome || rootCause || remediation ? (
          <div className="space-y-3 border-t pt-3">
            {outcome ? <Markdown text={`## 最终结果\n\n${outcome}`} /> : null}
            {rootCause ? <Markdown text={`## 根因分析\n\n${rootCause}`} /> : null}
            {remediation ? <Markdown text={`## 修复建议\n\n${remediation}`} /> : null}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
