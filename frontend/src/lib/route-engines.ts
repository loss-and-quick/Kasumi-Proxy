import { useEffect, useRef, useState } from "react";
import type { CoreEngine } from "../generated/bindings";
import { bridge } from "./bridge-provider";

type RouteEngines = {
  engines: ReadonlySet<CoreEngine>;
  loading: boolean;
  failed: boolean;
};

const EMPTY_ENGINES: ReadonlySet<CoreEngine> = new Set();

export function useRouteEngines(routeIds?: readonly string[]): RouteEngines {
  const key = JSON.stringify(routeIds ?? []);
  const routeIdsRef = useRef(routeIds);
  routeIdsRef.current = routeIds;
  const [result, setResult] = useState<{
    key: string;
    engines: ReadonlySet<CoreEngine>;
    failed: boolean;
  } | null>(null);

  useEffect(() => {
    let active = true;
    setResult(null);
    const ids = routeIdsRef.current;
    bridge.routeRootEngines(ids ? [...ids] : undefined).then(
      (engines) => {
        if (active) setResult({ key, engines: new Set(engines), failed: false });
      },
      () => {
        if (active) setResult({ key, engines: EMPTY_ENGINES, failed: true });
      },
    );
    return () => {
      active = false;
    };
  }, [key]);

  if (result?.key !== key) return { engines: EMPTY_ENGINES, loading: true, failed: false };
  return { engines: result.engines, loading: false, failed: result.failed };
}
