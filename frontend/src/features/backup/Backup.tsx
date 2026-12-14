// ============================================================
// features/backup/Backup.tsx
// Canonical AppState backup / restore.
// ============================================================

import { lazy, Suspense, useMemo, useState } from "react";
import { Btn, confirm, Field, SectionLabel, Sheet } from "../../components";
import { SCHEMA_VERSION } from "../../generated/defaults";
import { useT } from "../../i18n";
import { linkInputText } from "../../lib/add-input";
import { BackupSchema } from "../../lib/backup-schema";
import { nativeDialogsAvailable, openTextFile, saveTextFile } from "../../lib/native-dialog";
import { errorMessage } from "../../store/errors";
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

export default function Backup({ onClose }: { onClose: () => void }) {
  const groups = useAppStore((s) => s.groups);
  const subscriptions = useAppStore((s) => s.subscriptions);
  const allProfiles = useAppStore((s) => s.profiles);
  const ruleBlocks = useAppStore((s) => s.ruleBlocks);
  const routes = useAppStore((s) => s.routes);
  const assetFiles = useAppStore((s) => s.assetFiles);
  // Profiles a subscription brings are fetched again after a restore; the ones
  // made by hand (or pasted) exist nowhere else, so they go in the backup.
  const profiles = useMemo(() => allProfiles.filter((p) => !p.meta.subId), [allProfiles]);
  const settings = useAppStore((s) => s.settings);
  const activeId = useAppStore((s) => s.activeId);
  const activeTarget = useAppStore((s) => s.activeTarget);
  const proxyGroups = useAppStore((s) => s.proxyGroups) ?? [];
  const importBackup = useAppStore((s) => s.importBackup);
  const notify = useAppStore((s) => s.notify);
  const t = useT();

  const backupJson = useMemo(
    () =>
      JSON.stringify(
        {
          schemaVersion: SCHEMA_VERSION,
          profiles,
          groups,
          subscriptions,
          ruleBlocks,
          routes,
          assetFiles,
          settings,
          activeId,
          activeTarget,
          proxyGroups,
        },
        null,
        2,
      ),
    [
      profiles,
      groups,
      subscriptions,
      ruleBlocks,
      routes,
      assetFiles,
      settings,
      activeId,
      activeTarget,
      proxyGroups,
    ],
  );
  const [importText, setImportText] = useState("");
  const [qrOpen, setQrOpen] = useState(false);
  const [scannerOpen, setScannerOpen] = useState(false);
  const link = useLinkInput(importText);

  const importValidation = useMemo(() => {
    try {
      const data = JSON.parse(importText || "{}");
      const parsed = BackupSchema.safeParse(data);
      return parsed.success
        ? {
            ok: true as const,
            hint: t("backup.summary", {
              groups: data.groups?.length ?? 0,
              profiles: data.profiles?.length ?? 0,
              subscriptions: data.subscriptions?.length ?? 0,
            }),
          }
        : { ok: false as const, hint: t("backup.invalidStructure") };
    } catch {
      const hint = link === undefined ? "" : t(link ? linkInputText(link) : "backup.invalidJson");
      return { ok: false as const, hint };
    }
  }, [importText, link, t]);

  return (
    <Sheet open title={t("backup.title")} onClose={onClose}>
      <SectionLabel>{t("backup.export")}</SectionLabel>
      <Field
        label={t("backup.exportLabel")}
        value={backupJson}
        onChange={() => {}}
        area
        mono
        hint={t("backup.summary", {
          groups: groups.length,
          profiles: profiles.length,
          subscriptions: subscriptions.length,
        })}
      />
      {proxyGroups.length > 0 && (
        <div className="hint" style={{ margin: "0 0 10px" }}>
          {t("backup.proxyGroupsCount", { count: proxyGroups.length })}
        </div>
      )}
      <div style={{ display: "flex", gap: 10, marginBottom: 12, flexWrap: "wrap" }}>
        <Btn
          variant="tonal"
          onClick={async () =>
            notify((await copyText(backupJson)) ? t("backup.copied") : t("backup.copyFailed"))
          }
        >
          {t("backup.copyJson")}
        </Btn>
        <Btn variant="outline" icon="qr_code_2" onClick={() => setQrOpen(true)}>
          {t("backup.showQr")}
        </Btn>
        <Btn
          variant="outline"
          onClick={async () => {
            const name = `kasumi-proxy-backup-${new Date().toISOString().slice(0, 10)}.json`;
            if (nativeDialogsAvailable()) {
              try {
                await saveTextFile({
                  contents: backupJson,
                  defaultName: name,
                  filters: JSON_FILTER,
                });
              } catch (e) {
                notify(t("common.saveFileFailed", { error: errorMessage(e) }));
              }
              return;
            }
            const blob = new Blob([backupJson], { type: "application/json" });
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

      <SectionLabel>{t("backup.import")}</SectionLabel>
      <Field
        label={t("backup.importLabel")}
        value={importText}
        onChange={setImportText}
        area
        mono={false}
        hint={importValidation.hint}
      />
      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        {nativeDialogsAvailable() && (
          <Btn
            variant="outline"
            icon="folder_open"
            onClick={async () => {
              try {
                const text = await openTextFile({ filters: JSON_FILTER });
                if (text !== null) setImportText(text);
              } catch (e) {
                notify(t("common.openFileFailed", { error: errorMessage(e) }));
              }
            }}
          >
            {t("common.openFile")}
          </Btn>
        )}
        <Btn variant="outline" icon="qr_code_scanner" onClick={() => setScannerOpen(true)}>
          {t("backup.scanQr")}
        </Btn>
        <Btn
          variant="outline"
          disabled={!importText.trim() || !importValidation.ok}
          onClick={() => void importBackup(importText, "merge")}
        >
          {t("backup.merge")}
        </Btn>
        <Btn
          variant="error"
          disabled={!importText.trim() || !importValidation.ok}
          onClick={async () => {
            const ok = await confirm({
              title: t("confirm.backupReplace.title"),
              body: t("confirm.backupReplace.body"),
              confirmLabel: t("backup.replace"),
            });
            if (ok) await importBackup(importText, "replace");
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
        {t("backup.mergeHint")}
      </div>

      {scannerOpen && (
        <Suspense fallback={null}>
          <QrScannerSheet
            open={scannerOpen}
            title={t("qr.scan.title")}
            onClose={() => setScannerOpen(false)}
            onResult={(text) => {
              setImportText(text);
            }}
          />
        </Suspense>
      )}

      {qrOpen && (
        <Suspense fallback={null}>
          <QrCodeSheet
            open={qrOpen}
            title={t("backup.qrTitle")}
            text={backupJson}
            onClose={() => setQrOpen(false)}
          />
        </Suspense>
      )}
    </Sheet>
  );
}
