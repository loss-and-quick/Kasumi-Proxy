// ============================================================
// features/editor/Editor.tsx
// Validated profile create/edit form for all protocols. The draft is a nested
// `Profile`; each section binds to one sub-object (meta/endpoint/tls/transport)
// or the protocol-root credential fields and writes nested paths. Validation
// runs against the per-protocol Zod schema on save.
// ============================================================

import { useEffect, useRef, useState } from "react";
import { Btn, confirm, Sheet } from "../../components";
import type {
  CoreResolution,
  Endpoint,
  Meta,
  Profile,
  Protocol,
  Tls,
  Transport,
} from "../../generated/bindings";
import { useT } from "../../i18n";
import { bridge } from "../../lib/bridge-provider";
import { coreConflictText } from "../../lib/core-conflict";
import { type GroupChoice, groupChoiceReady } from "../../lib/groups";
import { emptyProfile, isProviderCustom, translateIssue } from "../../lib/profile-utils";
import { isDefaultRoute, routeEnabled, routeGroups, routeProfiles } from "../../lib/routes";
import { wasReported } from "../../store/errors";
import { useAppStore } from "../../store/useAppStore";
import { routeName } from "../routes/labels";
import { BasicsSection } from "./sections/BasicsSection";
import { CredentialsSection } from "./sections/CredentialsSection";
import { RawConfigSection } from "./sections/RawConfigSection";
import { SecuritySection } from "./sections/SecuritySection";
import { SharePreview } from "./sections/SharePreview";
import { TransportSection } from "./sections/TransportSection";
import type { FieldErrors } from "./types";

const NO_PROTOCOLS: readonly Protocol[] = [];

/** How a new profile opens: blank or on a draft (a pasted link the backend read),
 *  the group it starts in, and who hears that it was saved. */
export type NewProfile = {
  draft?: Profile;
  group?: GroupChoice;
  onSaved?: () => void;
};

export default function Editor({
  profileId,
  newProfile = {},
  onClose,
}: {
  profileId: string | "new";
  newProfile?: NewProfile;
  onClose: () => void;
}) {
  const groups = useAppStore((s) => s.groups);
  const unavailable = useAppStore((s) => s.caps?.unavailableProtocols) ?? NO_PROTOCOLS;
  const existing = useAppStore((s) => s.profiles.find((p) => p.meta.id === profileId));
  const upsert = useAppStore((s) => s.upsertProfile);
  const resolveGroup = useAppStore((s) => s.resolveGroup);
  const routes = useAppStore((s) => s.routes);
  const setProfileRoute = useAppStore((s) => s.setProfileRoute);
  const t = useT();

  const startGroup = newProfile.group;
  const [draft, setDraft] = useState<Profile>(
    () =>
      existing ??
      newProfile.draft ??
      emptyProfile(
        "vless",
        startGroup && "id" in startGroup ? startGroup.id : (groups[0]?.id ?? "g-main"),
      ),
  );
  const [errors, setErrors] = useState<FieldErrors>({});
  // The group is picked apart from the draft: a new one is only created on save.
  const [group, setGroup] = useState<GroupChoice>(() => startGroup ?? { id: draft.meta.groupId });
  // The route that lists this profile itself; "" follows its group's route.
  const [listedRoute] = useState(
    () => routes.find((r) => routeProfiles(r).includes(draft.meta.id))?.id ?? "",
  );
  const [route, setRoute] = useState(listedRoute);
  const [saving, setSaving] = useState(false);
  const notify = useAppStore((s) => s.notify);
  // What the form opened with, to tell whether closing would lose anything.
  const opened = useRef(JSON.stringify([draft, group, route]));
  const dirty = () => JSON.stringify([draft, group, route]) !== opened.current;

  // Every way out (swipe, scrim, Escape, ✕, Cancel) asks first when there are
  // unsaved changes.
  const mayClose = async () =>
    !dirty() ||
    confirm({
      icon: "edit_note",
      title: t("editor.discard.title"),
      body: t("editor.discard.body"),
      confirmLabel: t("editor.discard.action"),
    });

  const setMeta = (patch: Partial<Meta>) =>
    setDraft((d) => ({ ...d, meta: { ...d.meta, ...patch } }));
  const setEndpoint = (patch: Partial<Endpoint>) =>
    setDraft((d) => ("endpoint" in d ? { ...d, endpoint: { ...d.endpoint, ...patch } } : d));
  const setTls = (patch: Partial<Tls>) =>
    setDraft((d) => ("tls" in d && d.tls ? { ...d, tls: { ...d.tls, ...patch } } : d));
  const setTransport = (next: Transport) =>
    setDraft((d) => ("transport" in d ? { ...d, transport: next } : d));
  const setRoot = (patch: Record<string, unknown>) =>
    setDraft((d) => ({ ...d, ...patch }) as Profile);

  const switchSeqRef = useRef(0);
  const changeProtocol = (proto: Protocol) => {
    const seq = ++switchSeqRef.current;
    const typedPort = "endpoint" in draft && draft.endpoint ? draft.endpoint.port : undefined;
    const portOk =
      Number.isInteger(Number(typedPort)) && Number(typedPort) >= 0 && Number(typedPort) <= 65535;
    const sent =
      "endpoint" in draft && draft.endpoint && !portOk
        ? ({ ...draft, endpoint: { ...draft.endpoint, port: 0 } } as Profile)
        : draft;
    bridge
      .switchProfileProtocol(sent, proto)
      .then((next) => {
        if (seq === switchSeqRef.current) {
          setDraft(
            !portOk && typedPort !== undefined && "endpoint" in next && next.endpoint
              ? ({ ...next, endpoint: { ...next.endpoint, port: typedPort } } as Profile)
              : next,
          );
        }
      })
      .catch((e: unknown) => {
        if (!wasReported(e)) {
          notify(t("store.service.error", { error: e instanceof Error ? e.message : String(e) }));
        }
      });
  };

  // The canonical share-link build lives in Rust; render the preview through the
  // bridge command (async) instead of a flat frontend builder.
  const [sharePreview, setSharePreview] = useState("");
  useEffect(() => {
    let alive = true;
    bridge
      .buildShareLink(draft)
      .then((link) => alive && setSharePreview(link))
      .catch(() => alive && setSharePreview(""));
    return () => {
      alive = false;
    };
  }, [draft]);

  // The core-resolution matrix lives in Rust too; resolve the draft's engine
  // through the bridge on every edit (same pattern as the share preview). `null`
  // until the first reply lands, which just hides the engine hint.
  const [resolvedDraft, setResolvedDraft] = useState<{
    draft: Profile;
    resolution: CoreResolution;
  } | null>(null);
  const coreResolution = resolvedDraft?.draft === draft ? resolvedDraft.resolution : null;
  useEffect(() => {
    let alive = true;
    bridge
      .resolveCores([draft])
      .then(([resolution]) => {
        if (alive) setResolvedDraft(resolution ? { draft, resolution } : null);
      })
      .catch(() => alive && setResolvedDraft(null));
    return () => {
      alive = false;
    };
  }, [draft]);

  // Which profiles the draft may dial through is a backend answer (the same chain
  // check the config builders make), re-asked on every edit like the engine.
  const [viaCandidates, setViaCandidates] = useState<ReadonlySet<string>>(() => new Set());
  useEffect(() => {
    let alive = true;
    bridge
      .chainCandidates(draft)
      .then((ids) => alive && setViaCandidates(new Set(ids)))
      .catch(() => alive && setViaCandidates(new Set()));
    return () => {
      alive = false;
    };
  }, [draft]);

  // The candidates whose own core need clashes with the draft's chain stay listed
  // but unpickable, with the backend's reason.
  const [viaConflicts, setViaConflicts] = useState<ReadonlyMap<string, string>>(() => new Map());
  useEffect(() => {
    let alive = true;
    bridge
      .chainConflicts(draft)
      .then(
        (found) =>
          alive &&
          setViaConflicts(
            new Map(
              found.map(({ id, conflict }) => [
                id,
                conflict.kind === "chainCoreConflict"
                  ? t("editor.viaConflict", { xray: conflict.xray, singBox: conflict.singBox })
                  : coreConflictText(t, conflict),
              ]),
            ),
          ),
      )
      .catch(() => alive && setViaConflicts(new Map()));
    return () => {
      alive = false;
    };
  }, [draft, t]);

  const save = async () => {
    const next: FieldErrors = {};
    if ("endpoint" in draft && draft.endpoint) {
      const p = Number(draft.endpoint.port);
      if (!Number.isInteger(p) || p < 1 || p > 65535) {
        next.port = t("editor.validation.port");
      }
    }
    if (!groupChoiceReady(group)) next.group = t("groups.picker.needName");

    setSaving(true);
    try {
      // Validate via backend only if port is a valid number (so u16 deserialization succeeds).
      if (!next.port) {
        const issues = await bridge.validateProfile(draft);
        for (const issue of issues) {
          next[issue.field] = translateIssue(issue.issue, t);
        }
      }

      if (Object.keys(next).length) {
        setErrors(next);
        // The offending field may be scrolled out of view.
        notify(t("editor.validation.fix"));
        return;
      }

      const profile = draft;
      const groupId = await resolveGroup(group, "");
      await upsert({ ...profile, meta: { ...profile.meta, groupId } });
      if (route !== listedRoute) await setProfileRoute(profile.meta.id, route || null);
      if (!existing) newProfile.onSaved?.();
      onClose();
    } catch (e) {
      // Keep the form open so nothing typed is lost.
      if (!wasReported(e))
        notify(t("store.service.error", { error: e instanceof Error ? e.message : String(e) }));
    } finally {
      setSaving(false);
    }
  };

  // Without a route of its own the profile runs with its group's (or the default).
  const groupId = "id" in group ? group.id : null;
  const groupRoute =
    routes.find((r) => routeEnabled(r) && groupId !== null && routeGroups(r).includes(groupId)) ??
    routes.find(isDefaultRoute);
  // Pinning to the default route matters only against a group route of its own.
  const defaultRoute = routes.find(isDefaultRoute);
  const pinDefault =
    defaultRoute &&
    (route === defaultRoute.id || (groupRoute !== undefined && !isDefaultRoute(groupRoute)));
  const routeOpts =
    routes.length > 1
      ? [
          {
            value: "",
            label: t("editor.routeFollow", { route: groupRoute ? routeName(groupRoute, t) : "" }),
          },
          ...(pinDefault
            ? [
                {
                  value: defaultRoute.id,
                  label: t("editor.routePinDefault", { route: routeName(defaultRoute, t) }),
                },
              ]
            : []),
          ...routes
            .filter((r) => !isDefaultRoute(r))
            .map((r) => ({
              value: r.id,
              label: routeEnabled(r) ? r.name : `${r.name} · ${t("routes.off")}`,
            })),
        ]
      : [];

  const proto = draft.protocol;
  const security = "tls" in draft && draft.tls ? (draft.tls.security ?? "none") : "none";
  const isReality = security === "reality";
  const isTls = security === "tls";
  const isQuic = proto === "hysteria2" || proto === "tuic";
  const network = "transport" in draft && draft.transport ? draft.transport.kind : "tcp";
  const isQuicTransport =
    network === "quic" ||
    network === "kcp" ||
    (proto === "naive" && "naiveQuic" in draft && !!draft.naiveQuic);
  const resolvedEngine = coreResolution?.resolved ?? null;
  const canProbe = resolvedEngine !== null && !coreResolution?.conflict && !isQuicTransport;
  // The name the core sends when the profile leaves SNI blank: sing-box falls back
  // to gRPC's authority, then the transport's Host, then the endpoint address.
  // Xray falls back to the transport's Host (empty for gRPC), then the endpoint address
  // — it does not use gRPC authority for TLS serverName. Resolved here using the
  // draft's resolved engine so the certificate probe asks for the same name the
  // connection will use.
  const transportName = (() => {
    if (!("transport" in draft) || !draft.transport) return "";
    const t = draft.transport;
    const host = "host" in t && typeof t.host === "string" ? t.host : "";
    if (resolvedEngine === "xray") {
      return host.trim();
    }
    const authority = "authority" in t && typeof t.authority === "string" ? t.authority : "";
    return authority.trim() || host.trim();
  })();
  const needsHostPath = ["ws", "grpc", "httpupgrade", "xhttp", "h2"].includes(network);
  const engineForced = coreResolution?.forced ?? null;
  const forcedByHop = coreResolution?.forcedByHop ?? null;
  const conflict = coreResolution?.conflict ?? null;
  const engineError = conflict ? coreConflictText(t, conflict) : "";
  const engineHint = conflict
    ? ""
    : engineForced && forcedByHop
      ? t("editor.engineForcedByHop", { hop: forcedByHop, core: engineForced })
      : engineForced
        ? t("editor.engineForced", { core: engineForced })
        : coreResolution
          ? t("editor.engineResolved", { core: coreResolution.resolved })
          : "";
  const mux = "muxEnabled" in draft ? !!draft.muxEnabled : false;

  return (
    <Sheet
      open
      title={existing ? t("editor.editTitle") : t("editor.newTitle")}
      onClose={onClose}
      beforeClose={mayClose}
      headRight={
        <Btn variant="filled" sm icon="check" disabled={saving} onClick={() => void save()}>
          {t("editor.save")}
        </Btn>
      }
    >
      <BasicsSection
        draft={draft}
        setMeta={setMeta}
        unavailable={unavailable}
        setEndpoint={setEndpoint}
        errors={errors}
        groups={groups}
        group={group}
        setGroup={setGroup}
        viaCandidates={viaCandidates}
        viaConflicts={viaConflicts}
        changeProtocol={changeProtocol}
        engineForced={engineForced}
        engineHint={engineHint}
        engineError={engineError}
        route={route}
        routeOpts={routeOpts}
        setRoute={setRoute}
      />

      <CredentialsSection draft={draft} setRoot={setRoot} errors={errors} />

      {proto === "custom" && (
        <RawConfigSection
          raw={proto === "custom" ? (draft.raw ?? "") : ""}
          onChange={(value) => setRoot({ raw: value })}
          errors={errors}
          provider={isProviderCustom(draft)}
        />
      )}

      {"transport" in draft && draft.transport && (
        <TransportSection
          transport={draft.transport}
          setTransport={setTransport}
          mux={mux}
          setMux={(value) => setRoot({ muxEnabled: value })}
          errors={errors}
          needsHostPath={needsHostPath}
        />
      )}

      {"tls" in draft && draft.tls && (
        <SecuritySection
          tls={draft.tls}
          setTls={setTls}
          errors={errors}
          isTls={isTls}
          isReality={isReality}
          isQuic={isQuic}
          canProbe={canProbe}
          probeDisableSni={resolvedEngine === "sing-box" && !!draft.tls.disableSni}
          endpoint={"endpoint" in draft && draft.endpoint ? draft.endpoint : undefined}
          transportName={transportName}
        />
      )}

      {sharePreview && <SharePreview shareText={sharePreview} />}

      <div style={{ display: "flex", gap: 10, marginTop: 18 }}>
        <Btn
          variant="outline"
          block
          onClick={async () => {
            if (await mayClose()) onClose();
          }}
        >
          {t("editor.cancel")}
        </Btn>
        <Btn variant="filled" block onClick={() => void save()}>
          {t("editor.save")}
        </Btn>
      </div>
    </Sheet>
  );
}
