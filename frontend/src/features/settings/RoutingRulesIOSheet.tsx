// ============================================================
// features/settings/RoutingRulesIOSheet.tsx
// Import / export of one block's routing rules (JSON), modelled on the Backup sheet:
// copy / QR / download to export, paste / scan QR with merge / replace to import.
// ============================================================

import { lazy, Suspense, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  Btn,
  confirm,
  Field,
  ruleOrderKey,
  SectionLabel,
  Sheet,
  useListWrite,
} from "../../components";
import type { RoutingRule } from "../../generated/bindings";
import { useT } from "../../i18n";
import { linkInputText } from "../../lib/add-input";
import { bridge } from "../../lib/bridge-provider";
import { nativeDialogsAvailable, openTextFile, saveTextFile } from "../../lib/native-dialog";
import { errorCode, errorMessage, ReportedError } from "../../store/errors";
import { useAppStore } from "../../store/useAppStore";
import { useLinkInput } from "../add/useLinkInput";
import { copyText } from "../profiles/clipboard";

const JSON_FILTER = [{ name: "JSON", extensions: ["json"] }];

const QrCodeSheet = lazy(() =>
  import("../../components/QrCodeSheet").then((module) => ({ default: module.QrCodeSheet })),
);
const QrScannerSheet = lazy(() =>
  import("../../components/QrScannerSheet").then((module) => ({ default: module.QrScannerSheet })),
);

const NO_RULES: RoutingRule[] = [];

export function RoutingRulesIOSheet({
  open,
  blockId,
  onClose,
}: {
  open: boolean;
  blockId: string;
  onClose: () => void;
}) {
  const routingRules = useAppStore(
    (s) => s.ruleBlocks.find((b) => b.id === blockId)?.rules ?? NO_RULES,
  );
  const importRoutingRules = useAppStore((s) => s.importRoutingRules);
  const [revision, setRevision] = useState(() => useAppStore.getState().stateRevision);
  const rulesWrite = useListWrite(ruleOrderKey(blockId));
  const notify = useAppStore((s) => s.notify);
  const t = useT();

  const exportJson = useMemo(() => JSON.stringify(routingRules, null, 2), [routingRules]);
  const [importText, setImportText] = useState("");
  const [fileReading, setFileReading] = useState(false);
  // Mirrors for callbacks that outlive the render that created them (a file
  // read or QR decode started before the import lock was taken).
  const lockedRef = useRef(rulesWrite.locked);
  const textRef = useRef(importText);
  useLayoutEffect(() => {
    lockedRef.current = rulesWrite.locked;
    textRef.current = importText;
  });
  const [qrOpen, setQrOpen] = useState(false);
  const [scannerOpen, setScannerOpen] = useState(false);
  const hasRules = routingRules.length > 0;
  const link = useLinkInput(importText);

  const [parsed, setParsed] = useState<{
    ok: boolean;
    rules: RoutingRule[];
    hint: string;
  }>({
    ok: false,
    rules: [],
    hint: t("rulesIo.importLabel"),
  });

  useEffect(() => {
    let active = true;
    if (!importText.trim()) {
      setParsed({ ok: false, rules: [], hint: t("rulesIo.importLabel") });
      return;
    }
    setParsed((p) => (p.ok ? { ok: false, rules: [], hint: p.hint } : p));
    const timer = setTimeout(() => {
      bridge
        .parseRoutingRules(importText)
        .then((rules) => {
          if (!active) return;
          if (rules.length > 0) {
            setParsed({ ok: true, rules, hint: t("rulesIo.summary", { count: rules.length }) });
            return;
          }
          const hint = link === undefined ? "" : t(link ? linkInputText(link) : "rulesIo.invalid");
          setParsed({ ok: false, rules: [], hint });
        })
        .catch(() => {
          if (!active) return;
          const hint = link === undefined ? "" : t(link ? linkInputText(link) : "rulesIo.invalid");
          setParsed({ ok: false, rules: [], hint });
        });
    }, 150);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [importText, link, t]);

  // A delayed completion closes only this sheet instance (see RuleBlockSheet).
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const doImport = (mode: "merge" | "replace") => {
    const submittedText = importText;
    rulesWrite.run(async () => {
      try {
        await importRoutingRules(blockId, parsed.rules, mode, revision);
      } catch (e: unknown) {
        // A definite conflict keeps the text for an explicitly reviewed
        // retry against the fresh canonical revision; ambiguous outcomes
        // never re-legitimize the same submission.
        if (errorCode(e instanceof ReportedError ? e.cause : e) === "revisionConflict") {
          setRevision(useAppStore.getState().stateRevision);
        }
        throw e;
      }
      notify(t("rulesIo.summary", { count: parsed.rules.length }));
      // Close only when the text is still what was submitted: a late file
      // read or scan result that landed meanwhile stays for the next import.
      if (mountedRef.current && textRef.current === submittedText) onClose();
    });
  };

  return (
    <Sheet open={open} title={t("rulesIo.title")} onClose={onClose}>
      <SectionLabel>{t("rulesIo.export")}</SectionLabel>
      <Field
        label={t("rulesIo.exportLabel")}
        value={exportJson}
        onChange={() => {}}
        area
        mono
        hint={t("rulesIo.summary", { count: routingRules.length })}
      />
      <div style={{ display: "flex", gap: 10, marginBottom: 12, flexWrap: "wrap" }}>
        <Btn
          variant="tonal"
          disabled={!hasRules}
          onClick={async () =>
            notify((await copyText(exportJson)) ? t("rulesIo.copied") : t("backup.copyFailed"))
          }
        >
          {t("backup.copyJson")}
        </Btn>
        <Btn
          variant="outline"
          icon="qr_code_2"
          disabled={!hasRules}
          onClick={() => setQrOpen(true)}
        >
          {t("backup.showQr")}
        </Btn>
        <Btn
          variant="outline"
          icon="download"
          disabled={!hasRules}
          onClick={async () => {
            const name = `kasumi-proxy-routing-${new Date().toISOString().slice(0, 10)}.json`;
            if (nativeDialogsAvailable()) {
              try {
                await saveTextFile({
                  contents: exportJson,
                  defaultName: name,
                  filters: JSON_FILTER,
                });
              } catch (e) {
                notify(t("common.saveFileFailed", { error: errorMessage(e) }));
              }
              return;
            }
            const blob = new Blob([exportJson], { type: "application/json" });
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = name;
            a.click();
            URL.revokeObjectURL(url);
          }}
        >
          {t("backup.download")}
        </Btn>
      </div>

      <SectionLabel>{t("rulesIo.import")}</SectionLabel>
      <Field
        label={t("rulesIo.importLabel")}
        readOnly={rulesWrite.locked}
        value={importText}
        onChange={setImportText}
        area
        mono={false}
        hint={parsed.hint}
      />
      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        {nativeDialogsAvailable() && (
          <Btn
            variant="outline"
            icon="folder_open"
            disabled={rulesWrite.locked || fileReading}
            onClick={async () => {
              setFileReading(true);
              try {
                const text = await openTextFile({ filters: JSON_FILTER });
                if (text !== null && !lockedRef.current) setImportText(text);
              } catch (e) {
                notify(t("common.openFileFailed", { error: errorMessage(e) }));
              } finally {
                setFileReading(false);
              }
            }}
          >
            {t("common.openFile")}
          </Btn>
        )}
        <Btn
          variant="outline"
          icon="qr_code_scanner"
          disabled={rulesWrite.locked}
          onClick={() => setScannerOpen(true)}
        >
          {t("backup.scanQr")}
        </Btn>
        <Btn
          variant="outline"
          disabled={!parsed.ok || rulesWrite.locked || fileReading}
          onClick={() => doImport("merge")}
        >
          {t("backup.merge")}
        </Btn>
        <Btn
          variant="error"
          disabled={!parsed.ok || rulesWrite.locked || fileReading}
          onClick={async () => {
            const ok =
              !hasRules ||
              (await confirm({
                title: t("confirm.rulesReplace.title", { count: routingRules.length }),
                body: t("confirm.rulesReplace.body"),
                confirmLabel: t("backup.replace"),
              }));
            if (ok) doImport("replace");
          }}
        >
          {t("backup.replace")}
        </Btn>
      </div>
      <div
        style={{
          marginTop: 10,
          fontSize: 12.5,
          color: "var(--on-surface-variant)",
          lineHeight: 1.5,
        }}
      >
        {t("rulesIo.mergeHint")}
      </div>

      {scannerOpen && (
        <Suspense fallback={null}>
          <QrScannerSheet
            open={scannerOpen}
            title={t("qr.scan.title")}
            onClose={() => setScannerOpen(false)}
            onResult={(text) => {
              if (!lockedRef.current) setImportText(text);
            }}
          />
        </Suspense>
      )}

      {qrOpen && (
        <Suspense fallback={null}>
          <QrCodeSheet
            open={qrOpen}
            title={t("rulesIo.qrTitle")}
            text={exportJson}
            onClose={() => setQrOpen(false)}
          />
        </Suspense>
      )}
    </Sheet>
  );
}
